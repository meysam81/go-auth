package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

// transport is a mail server of a test.
type transport func(ctx context.Context, to, title, text string) error

func (f transport) Send(ctx context.Context, to, title, text string) error {
	return f(ctx, to, title, text)
}

// stopped sets the clock of the instance and returns what moves it. Nothing else does.
func (w *world) stopped() (advance func(time.Duration)) {
	at := w.now().UTC().Truncate(time.Microsecond)
	w.app.now = func() time.Time { return at }
	return func(d time.Duration) { at = at.Add(d) }
}

// hits is what was taken from every budget together.
func (w *world) hits() int {
	w.t.Helper()
	var n int
	if err := w.app.db.QueryRowContext(w.t.Context(), `SELECT COALESCE(SUM(n), 0) FROM goauth_attempts`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// queueStepUp signs in past the ceiling, from an address no other call has, and leaves the
// letter in the queue.
func (a *account) queueStepUp() {
	a.w.t.Helper()
	b := a.w.browser()
	b.client = someClient(a.w.t).String() + ":1"
	if got := into[signedIn](a.password(b).want(http.StatusOK)); got.CheckMail == "" {
		a.w.t.Fatalf("past the ceiling a sign-in answers %+v", got)
	}
}

func (w *world) givenUp() []string {
	var out []string
	for line := range strings.Lines(w.shared.log.String()) {
		if strings.Contains(line, "a message was given up") {
			out = append(out, line)
		}
	}
	return out
}

// Whoever types a stranger's address causes one message. When it cannot be sent, that is a
// few attempts and not one a second for good.
func TestMail_OneRequestCausesBoundedMail_CWE799(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.LinkRecipient = attempt.Limit{Max: 2, Window: 24 * time.Hour} }))
	advance := w.stopped()
	const stranger = "stranger@example.test"
	signUp := func() {
		w.browser().post("/signup", signUpBody{Address: stranger, Typed: nextInput}).want(http.StatusAccepted)
	}
	signUp()
	spent, sends := w.hits(), 0
	w.app.mail = transport(func(context.Context, string, string, string) error { sends++; return errInjected })
	const most = 5
	for range 3 * most {
		if err := w.app.work(t.Context()); err != nil && !errors.Is(err, errInjected) {
			t.Fatal(err)
		}
		advance(time.Hour)
	}
	if n := w.count("goauth_tokens"); sends != most || n != most {
		t.Errorf("one request: %d messages and %d tokens, want %d", sends, n, most)
	}
	if n := w.count("mail_queue"); n != 0 {
		t.Errorf("%d rows stay queued", n)
	}
	if got := w.givenUp(); len(got) != 1 || strings.Contains(got[0], stranger) || !strings.Contains(got[0], "attempts=5") {
		t.Errorf("the log says %q, want one line without the address", got)
	}
	if w.hits() != spent {
		t.Errorf("the attempts took %d from a budget", w.hits()-spent)
	}
	signUp() // the second of the budget of two
	signUp()
	if n := w.count("mail_queue WHERE send = 1"); n != 1 {
		t.Errorf("%d messages are queued after two more requests, want 1: the first message is one of the two", n)
	}
}

// Each wait is four times the one before, to the microsecond.
func TestMail_NotBeforeDecides(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	advance := w.stopped()
	a := w.account()
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	sends := 0
	w.app.mail = transport(func(context.Context, string, string, string) error { sends++; return errInjected })
	attempted := func(want int, when string) {
		t.Helper()
		if err := w.app.work(t.Context()); err != nil && !errors.Is(err, errInjected) {
			t.Fatal(err)
		}
		if sends != want {
			t.Fatalf("%s: %d attempts, want %d", when, sends, want)
		}
	}
	attempted(1, "at once")
	for i, wait := range []time.Duration{30 * time.Second, 2 * time.Minute, 8 * time.Minute, 32 * time.Minute} {
		attempted(i+1, "right after an attempt")
		advance(-time.Hour) // a clock that was set back: the letter waits
		attempted(i+1, "an hour before")
		advance(time.Hour + wait - time.Microsecond)
		attempted(i+1, "a microsecond before "+wait.String())
		advance(time.Microsecond)
		attempted(i+2, "after "+wait.String())
	}
	if n := w.count("mail_queue"); n != 0 {
		t.Errorf("%d rows are queued after the last attempt", n)
	}
}

// Two instances read one letter before either claims it. One sends it.
func TestMail_TwoWorkersClaimOneLetter(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a, rival := w.account(), w.another()
	w.climb(a.address, w.app.cfg.Limits.Identifier.Ceiling)
	a.queueStepUp()
	spent := w.hits()
	meet(t, w.past("FROM mail_queue"), rival.past("FROM mail_queue"))
	one := started(func() answer { return answered(w.app.work(t.Context())) })
	two := started(func() answer { return answered(rival.app.work(t.Context())) })
	for _, r := range []*running{one, two} {
		if got := r.join(t); got.status != http.StatusOK {
			t.Errorf("a worker failed: %s", got.body)
		}
	}
	if sent, issued := w.shared.out.take(), w.count("goauth_tokens"); len(sent) != 1 || issued != 1 || w.hits() != spent+1 {
		t.Errorf("one letter: %d messages, %d tokens, %d of the budget, want one of each", len(sent), issued, w.hits()-spent)
	}
	if n := w.count("mail_queue"); n != 0 {
		t.Errorf("%d rows stay queued", n)
	}
}

// A worker that read a letter and comes back to it late claims nothing: another has tried it
// since, or it is not due.
func TestMail_LateClaimGetsNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	advance := w.stopped()
	a := w.account()
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	sends := 0
	w.app.mail = transport(func(context.Context, string, string, string) error { sends++; return errInjected })
	read := func() letter {
		t.Helper()
		l, err := w.app.letters(t.Context())
		if err != nil || len(l) != 1 {
			t.Fatalf("%d letters, %v", len(l), err)
		}
		return l[0]
	}
	nothing := func(l letter, when string) { //nolint:gocritic // hugeParam: each worker has read it for itself
		t.Helper()
		before := sends
		if err := w.app.deliver(t.Context(), &l); err != nil || sends != before {
			t.Errorf("%s: %d messages, %v", when, sends-before, err)
		}
	}
	stale := read()
	if err := w.app.work(t.Context()); !errors.Is(err, errInjected) {
		t.Fatalf("work: %v", err)
	}
	advance(time.Hour)
	nothing(stale, "after an attempt of another")
	due := read()
	advance(-2 * time.Hour)
	nothing(due, "before it is due")
}

// More letters than a round reads wait for their next attempt. They hide none that is due.
func TestMail_WaitingLettersHideNoneThatIsDue(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range lettersPerRound {
		l := letter{Kind: mailNotice, Address: fmt.Sprintf("waiting-%d@example.test", i), Send: true}
		if err := w.app.enqueue(t.Context(), w.app.db, l, facts{Notice: noticeChanged}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE mail_queue SET not_before = $1`, w.now().Add(time.Hour).UnixMicro()); err != nil {
		t.Fatal(err)
	}
	const due = "due@example.test"
	if err := w.app.enqueue(t.Context(), w.app.db, letter{Kind: mailNotice, Address: due, Send: true}, facts{Notice: noticeChanged}); err != nil {
		t.Fatal(err)
	}
	if sent := w.mails(); len(sent) != 1 || sent[0].To != due {
		t.Errorf("%d messages were sent, want the one that is due", len(sent))
	}
}

// An outage of the mail server does not use up the budget of the account: what was asked for
// arrives, and so does the next one.
func TestMail_StepUpBudgetIsSpentOncePerLetter(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling), withLimits(func(l *limits) { l.StepUpMail = attempt.Limit{Max: 2, Window: 24 * time.Hour} }))
	a := w.account()
	w.climb(a.address, w.app.cfg.Limits.Identifier.Ceiling)
	a.queueStepUp()
	w.shared.out.err = errInjected
	for range w.app.cfg.Limits.SendAttempts - 1 {
		if err := w.app.work(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("a send that fails answers %v", err)
		}
		w.shared.clock.advance(time.Hour)
	}
	w.shared.out.err = nil
	if got := w.mails(); len(got) != 1 {
		t.Fatalf("after the outage %q arrives, want the step-up", titles(got))
	}
	a.queueStepUp()
	if got := w.mails(); len(got) != 1 {
		t.Errorf("the second step-up sends %q", titles(got))
	}
	a.queueStepUp()
	if got := w.mails(); len(got) != 0 {
		t.Errorf("over the budget %q arrives", titles(got))
	}
}

// A budget that cannot be read allows nothing (CWE-636).
func TestMail_UnreadableBudgetSendsNothing_CWE636(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	w.climb(a.address, w.app.cfg.Limits.Identifier.Ceiling)
	a.queueStepUp()
	spent := w.hits()
	undo := w.fail("INSERT INTO goauth_attempts", errInjected)
	if err := w.app.work(t.Context()); !errors.Is(err, errInjected) {
		t.Errorf("work: %v", err)
	}
	undo()
	if sent := w.shared.out.take(); len(sent) != 0 || w.count("goauth_tokens") != 0 {
		t.Errorf("with a budget that cannot be read %q was sent", titles(sent))
	}
	w.shared.clock.advance(time.Hour)
	if sent := w.mails(); len(sent) != 1 || w.hits() != spent+1 {
		t.Errorf("the next attempt sends %q and takes %d", titles(sent), w.hits()-spent)
	}
}

func TestMail_EverySendHasADeadlineBelowTheLease(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	l := w.app.cfg.Limits
	if l.SendLease <= l.SendDeadline+clockSkew {
		t.Errorf("a lease of %v ends while another instance may still send for %v", l.SendLease, l.SendDeadline)
	}
	a := w.account()
	if err := w.app.notify(t.Context(), w.app.db, &user{ID: a.id, Address: a.address}, noticeChanged); err != nil {
		t.Fatal(err)
	}
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	sends := 0
	w.app.mail = transport(func(ctx context.Context, _, title, _ string) error {
		sends++
		if at, ok := ctx.Deadline(); !ok || time.Until(at) > l.SendDeadline {
			t.Errorf("%q is sent with the deadline %v, %t", title, at, ok)
		}
		return nil
	})
	if err := w.app.work(t.Context()); err != nil || sends != 2 {
		t.Fatalf("%d messages, want 2: %v", sends, err)
	}
}

// The worker that sends also revokes what is owed, erases and sweeps. A mail server that
// answers nobody holds it up for one deadline, not for one per letter (CWE-1088).
func TestWorker_HungSendDelaysNothingElse_CWE1088(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions, withLimits(func(l *limits) { l.SendDeadline = 20 * time.Millisecond }))
	a, other := w.account(), w.another()
	for _, address := range []string{"first@example.test", "second@example.test"} {
		w.browser().post("/signup", signUpBody{Address: address, Typed: nextInput}).want(http.StatusAccepted)
	}
	sends := 0
	w.app.mail = transport(func(ctx context.Context, _, _, _ string) error {
		sends++
		// While it hangs, somebody's revoke becomes owed.
		if _, err := other.app.db.ExecContext(context.WithoutCancel(ctx), `INSERT INTO owed_revokes (subject, keep, epoch) VALUES ($1, '', 2)`, a.id); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if err := w.app.work(t.Context()); !errors.Is(err, errSlowSend) {
		t.Errorf("work: %v", err)
	}
	if sends != 1 || w.count("owed_revokes") != 1 {
		t.Fatalf("a round makes %d sends to a server that hangs, want 1", sends)
	}
	w.app.mail = &w.shared.out
	if sent := w.mails(); len(sent) != 1 || sent[0].To != "second@example.test" {
		t.Errorf("the next round sends %+v, want the letter that was not reached", sent)
	}
	if n := w.count("owed_revokes"); n != 0 {
		t.Errorf("%d revokes are still owed after the next round", n)
	}
}

// gate is a mail server that holds its first message until it is told, and then answers err.
// The others go on to next.
type gate struct {
	entered, resume chan struct{}
	used            atomic.Bool
	err             error
	next            mailer
}

// holdSend lets another instance work until it stands inside its first send. finish lets that
// send return and waits for the round to end.
func (w *world) holdSend(err error) (finish func()) {
	w.t.Helper()
	worker := w.another()
	g := &gate{entered: make(chan struct{}), resume: make(chan struct{}), err: err, next: &w.shared.out}
	worker.app.mail = g
	r := started(func() answer { return answered(worker.app.work(context.WithoutCancel(w.t.Context()))) })
	var ended atomic.Bool
	finish = func() {
		if ended.CompareAndSwap(false, true) {
			close(g.resume)
			r.join(w.t)
		}
	}
	w.t.Cleanup(finish)
	wait(w.t, g.entered, overlapLimit, "the worker never sent")
	return finish
}

// The deadline of its context is left out: an instance that was killed does not end either.
func (g *gate) Send(ctx context.Context, to, title, text string) error {
	if !g.used.CompareAndSwap(false, true) {
		return g.next.Send(ctx, to, title, text)
	}
	close(g.entered)
	<-g.resume
	return g.err
}

// An instance that dies while it sends takes no message with it.
func TestMail_NoticeOutlivesAKilledWorker(t *testing.T) {
	t.Parallel()
	afterAChange := func(t *testing.T) *world {
		t.Helper()
		w := newWorld(t)
		a := w.account()
		a.signedIn().post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
		return w
	}
	t.Run("another sends it", func(t *testing.T) {
		t.Parallel()
		w := afterAChange(t)
		finish := w.holdSend(errInjected)
		if got := w.mails(); len(got) != 0 {
			t.Errorf("during the lease another instance sends %q", titles(got))
		}
		w.shared.clock.advance(w.app.cfg.Limits.SendLease)
		if got := titles(w.mails()); len(got) != 1 || got[0] != noticeChanged.Title {
			t.Errorf("after the lease the other instance sends %q, want %q", got, noticeChanged.Title)
		}
		finish() // it was not dead after all, and says that it failed
		if n := w.count("mail_queue"); n != 0 {
			t.Errorf("%d rows are back in the queue", n)
		}
	})
	t.Run("the claim of another is left alone", func(t *testing.T) {
		t.Parallel()
		w := afterAChange(t)
		finish := w.holdSend(nil)
		w.shared.clock.advance(w.app.cfg.Limits.SendLease)
		w.shared.out.err = errInjected
		if err := w.app.work(t.Context()); !errors.Is(err, errInjected) {
			t.Fatalf("work: %v", err)
		}
		finish()
		if n := w.count("mail_queue WHERE attempts = 2"); n != 1 {
			t.Errorf("%d rows of the second claim, want 1", n)
		}
	})
}

// The last attempt never came back, so the letter is dropped and not tried once more.
func TestMail_GivenUpAfterAKillInTheLastAttempt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	if err := w.app.notify(t.Context(), w.app.db, &user{ID: a.id, Address: a.address}, noticeChanged); err != nil {
		t.Fatal(err)
	}
	last := w.app.cfg.Limits.SendAttempts
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE mail_queue SET attempts = $1, not_before = $2`, last, w.now().Add(time.Minute).UnixMicro()); err != nil {
		t.Fatal(err)
	}
	if sent := w.mails(); len(sent) != 0 || w.count("mail_queue") != 1 {
		t.Errorf("during the lease %q is sent, and %d rows are left", titles(sent), w.count("mail_queue"))
	}
	w.shared.clock.advance(time.Hour)
	if sent := w.mails(); len(sent) != 0 {
		t.Errorf("%q is sent after the last attempt", titles(sent))
	}
	if n := w.count("mail_queue"); n != 0 {
		t.Errorf("%d rows stay queued", n)
	}
	if got := w.givenUp(); len(got) != 1 || !strings.Contains(got[0], "subject="+a.id) || strings.Contains(got[0], a.address) {
		t.Errorf("the log says %q", got)
	}
}

// A letter that this program cannot read is given up like one that cannot be sent.
func TestMail_UnreadableLetterIsGivenUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := w.app.enqueue(t.Context(), w.app.db, letter{Kind: mailNotice, Address: "somebody@example.test", Send: true}, facts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE mail_queue SET facts = 'x'`); err != nil {
		t.Fatal(err)
	}
	for i := range w.app.cfg.Limits.SendAttempts {
		if n := w.count("mail_queue"); n != 1 {
			t.Fatalf("%d rows before attempt %d", n, i+1)
		}
		if err := w.app.work(t.Context()); err == nil {
			t.Fatal("a letter that does not decode is no error")
		}
		w.shared.clock.advance(time.Hour)
	}
	if n := w.count("mail_queue"); n != 0 || len(w.givenUp()) != 1 {
		t.Errorf("%d rows after the last attempt, and the log says %q", n, w.givenUp())
	}
}

// A message is being sent while its account is erased, and fails. The erasure has removed its
// row, and nothing writes it again: afterwards the queue holds nothing about the account but
// the message that it was deleted (CWE-459).
func TestErase_LeavesNoQueuedLetter_CWE459(t *testing.T) {
	t.Parallel()
	for name, queue := range map[string]func(a *account, b *browser){
		"a notice": func(a *account, b *browser) {
			b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
			a.typed = nextInput
		},
		"a link asked for by address": func(a *account, b *browser) {
			b.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account()
			b := a.signedIn()
			queue(a, b)
			finish := w.holdSend(errInjected)
			b.post("/account/delete", stepUpBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
			finish()
			if n := w.count("mail_queue WHERE subject = '" + a.id + "' OR address = '" + a.address + "' AND kind <> 'notice'"); n != 0 {
				t.Errorf("%d queued letters outlive the account", n)
			}
			w.shared.clock.advance(time.Hour)
			if got := titles(w.mails()); len(got) != 1 || got[0] != noticeDeleted.Title {
				t.Errorf("after the erasure %q is sent, want %q alone", got, noticeDeleted.Title)
			}
		})
	}
}

// The account goes after its letter was claimed and before the link exists. That is a letter
// for nobody: no token, no message and no error that is repeated.
func TestMail_AccountErasedBeforeTheLink(t *testing.T) {
	t.Parallel()
	for name, after := range map[string]string{
		"before the account is read": "UPDATE mail_queue SET attempts",
		"before the token is made":   "FROM users WHERE address",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a, rival := w.account(), w.another()
			w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
			w.after(after, func() {
				if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET disabled = $1 WHERE id = $2`, erasing, a.id); err != nil {
					t.Error(err)
				}
				if err := rival.app.erase(t.Context(), a.id); err != nil {
					t.Error(err)
				}
			})
			if err := w.app.work(t.Context()); err != nil {
				t.Errorf("work: %v", err)
			}
			if sent := w.shared.out.take(); len(sent) != 0 || w.count("goauth_tokens") != 0 {
				t.Errorf("%q was sent, with %d tokens", titles(sent), w.count("goauth_tokens"))
			}
			if n := w.count("mail_queue WHERE kind = 'reset'"); n != 0 {
				t.Errorf("%d letters stay queued", n)
			}
		})
	}
}
