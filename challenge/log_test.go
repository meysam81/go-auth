package challenge_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// path is one way through a call, prepared to its last step.
type path struct {
	name string
	// make returns the step; what it did before is forgotten.
	make  func(w *world) func() (any, error)
	want  []audit.Event // as recorded
	is    error         // the sentinel, nil when the call succeeds
	grant bool          // it hands something out that a lost event must take back
}

func refused(subject string, class challenge.Class, why audit.Reason) []audit.Event {
	return []audit.Event{audit.ChallengeRefused{Subject: subject, Class: class.String(), Reason: why}}
}

func (w *world) peek(token keyring.Secret, e challenge.Expect) func() (any, error) {
	return func() (any, error) { return w.m.Peek(w.ctx, w.st, token, e, w.now) }
}

func (w *world) opening(token keyring.Secret, e challenge.Expect) func() (any, error) {
	return func() (any, error) { return w.m.Open(w.ctx, w.st, token, e, w.now) }
}

func (w *world) recovering(token keyring.Secret, e challenge.Expect) func() (any, error) {
	return func() (any, error) { return w.m.OpenRecovery(w.ctx, w.st, token, e, w.now) }
}

func (w *world) stepping(a challenge.Attempt, s challenge.Step) func() (any, error) {
	return func() (any, error) { return w.m.Advance(w.ctx, w.st, a, s, w.now) }
}

func (w *world) completing(a challenge.Attempt, p challenge.Proven) func() (any, error) {
	return func() (any, error) { return w.complete(a, &p) }
}

func (w *world) rechecking(a challenge.Attempt) func() (any, error) {
	return func() (any, error) {
		return nil, w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now)
	}
}

func (w *world) discard(subject string) {
	w.Helper()
	if err := w.m.Discard(w.ctx, w.st, subject, w.now); err != nil {
		w.Fatal(err)
	}
}

func paths() []path {
	signIn := challenge.ExpectSignIn()
	invalid, required, locked := challenge.ErrInvalidChallenge, challenge.ErrProofRequired, challenge.ErrLocked
	bad := keyring.NewSecret("short")
	return []path{
		{name: "Start sign-in", grant: true, want: []audit.Event{audit.ChallengeStarted{Subject: alice, Class: "sign_in"}}, make: func(w *world) func() (any, error) {
			return func() (any, error) { return w.m.Start(w.ctx, w.st, w.request(alice, challenge.SignIn), w.now) }
		}},
		{name: "Start step-up", grant: true, want: []audit.Event{audit.ChallengeStarted{Subject: alice, Class: "step_up", Action: action}}, make: func(w *world) func() (any, error) {
			return func() (any, error) { return w.m.Start(w.ctx, w.st, w.request(alice, challenge.StepUp), w.now) }
		}},
		{name: "Peek", make: func(w *world) func() (any, error) { return w.peek(w.start(alice, challenge.SignIn).Token, signIn) }},
		{name: "Peek malformed", is: invalid, want: refused("", 0, audit.ReasonMalformed), make: func(w *world) func() (any, error) { return w.peek(bad, signIn) }},
		{name: "Peek unknown", is: invalid, want: refused("", 0, audit.ReasonUnknown), make: func(w *world) func() (any, error) {
			h := w.start(alice, challenge.SignIn)
			w.discard(alice)
			return w.peek(h.Token, signIn)
		}},
		{name: "Peek input", is: invalid, want: refused(alice, challenge.SignIn, audit.ReasonInput), make: func(w *world) func() (any, error) {
			return w.peek(w.start(alice, challenge.SignIn).Token, signIn.At("x"))
		}},
		{name: "Peek used", is: invalid, want: refused(alice, challenge.StepUp, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			h := w.start(alice, challenge.StepUp)
			for range stepUpBudget.PerChallenge {
				w.open(h.Token, challenge.ExpectStepUp(action, session))
			}
			return w.peek(h.Token, challenge.ExpectStepUp(action, session))
		}},
		{name: "Open", make: func(w *world) func() (any, error) {
			return w.opening(w.start(alice, challenge.SignIn).Token, signIn)
		}},
		{name: "Open malformed", is: invalid, want: refused("", 0, audit.ReasonMalformed), make: func(w *world) func() (any, error) { return w.opening(bad, signIn) }},
		{name: "Open unknown", is: invalid, want: refused("", 0, audit.ReasonUnknown), make: func(w *world) func() (any, error) {
			h := w.start(alice, challenge.SignIn)
			w.start(alice, challenge.SignIn)
			return w.opening(h.Token, signIn)
		}},
		{name: "Open input", is: invalid, want: refused(alice, challenge.StepUp, audit.ReasonInput), make: func(w *world) func() (any, error) {
			return w.opening(w.start(alice, challenge.StepUp).Token, signIn)
		}},
		{name: "Open used", is: invalid, want: refused(alice, challenge.FederatedSignIn, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			h := w.start(alice, challenge.FederatedSignIn)
			for range federatedBudget.PerChallenge {
				w.open(h.Token, signIn)
			}
			return w.opening(h.Token, signIn)
		}},
		{name: "Open locked", is: locked, want: refused(alice, challenge.SignIn, audit.ReasonLocked), make: func(w *world) func() (any, error) {
			w.fill(whole(alice, challenge.SignIn), signInBudget.PerSubject, signInBudget.Window)
			return w.opening(w.start(alice, challenge.SignIn).Token, signIn)
		}},
		{name: "OpenRecovery", make: func(w *world) func() (any, error) {
			return w.recovering(w.start(alice, challenge.SignIn).Token, signIn)
		}},
		{name: "OpenRecovery input", is: invalid, want: refused(alice, challenge.StepUp, audit.ReasonInput), make: func(w *world) func() (any, error) {
			return w.recovering(w.start(alice, challenge.StepUp).Token, challenge.ExpectStepUp(action, session))
		}},
		{name: "OpenRecovery locked", is: locked, want: refused(alice, challenge.Recovery, audit.ReasonLocked), make: func(w *world) func() (any, error) {
			w.fill(whole(alice, challenge.Recovery), recoveryBudget.PerSubject, recoveryBudget.Window)
			return w.recovering(w.start(alice, challenge.SignIn).Token, signIn)
		}},
		{name: "OpenRecovery used", is: invalid, want: refused(alice, challenge.Recovery, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			h := w.start(alice, challenge.SignIn)
			for range recoveryBudget.PerChallenge {
				w.openRecovery(h.Token, signIn)
			}
			return w.recovering(h.Token, signIn)
		}},
		{name: "Recheck", make: func(w *world) func() (any, error) {
			return w.rechecking(w.open(w.start(alice, challenge.SignIn).Token, signIn))
		}},
		{name: "Recheck unknown", is: invalid, want: refused(alice, challenge.SignIn, audit.ReasonUnknown), make: func(w *world) func() (any, error) {
			a := w.open(w.start(alice, challenge.SignIn).Token, signIn)
			w.discard(alice)
			return w.rechecking(a)
		}},
		{name: "Recheck credential changed", is: invalid, want: refused(alice, challenge.SignIn, audit.ReasonCredentialChanged), make: func(w *world) func() (any, error) {
			a := w.open(w.start(alice, challenge.SignIn).Token, signIn)
			w.person(alice).password = amr.PasswordVersion(8)
			return w.rechecking(a)
		}},
		{name: "Advance", make: func(w *world) func() (any, error) {
			return w.stepping(w.open(w.start(alice, challenge.SignIn).Token, signIn), challenge.Step{Stage: "s"})
		}},
		{name: "Advance used", is: invalid, want: refused(alice, challenge.SignIn, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			a := w.open(w.start(alice, challenge.SignIn).Token, signIn)
			w.advance(a, challenge.Step{Stage: "s"})
			return w.stepping(a, challenge.Step{Stage: "s"})
		}},
		{name: "Advance factor required", is: required, want: refused(alice, challenge.SignIn, audit.ReasonFactorRequired), make: func(w *world) func() (any, error) {
			pwd := w.person(alice).pwd()
			return w.stepping(w.open(w.start(alice, challenge.SignIn).Token, signIn), challenge.Step{Proven: &pwd})
		}},
		{name: "Complete", grant: true, want: []audit.Event{audit.ChallengeCompleted{Subject: alice, Class: "sign_in", Methods: []amr.Method{amr.PWD, amr.OTP}}}, make: func(w *world) func() (any, error) {
			return w.completing(w.open(w.start(alice, challenge.SignIn).Token, signIn), w.person(alice).code())
		}},
		{name: "Complete used", is: invalid, want: refused(alice, challenge.SignIn, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			a := w.open(w.start(alice, challenge.SignIn).Token, signIn)
			w.discard(alice)
			return w.completing(a, w.person(alice).code())
		}},
		{name: "Complete factor required", is: required, want: refused(alice, challenge.StepUp, audit.ReasonFactorRequired), make: func(w *world) func() (any, error) {
			a := w.open(w.start(alice, challenge.StepUp).Token, challenge.ExpectStepUp(action, session))
			return w.completing(a, w.person(alice).code())
		}},
		{name: "SpendOneShot", make: func(w *world) func() (any, error) {
			return func() (any, error) { return w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now) }
		}},
		{name: "SpendOneShot locked", is: locked, want: refused(alice, challenge.StepUp, audit.ReasonLocked), make: func(w *world) func() (any, error) {
			w.fill(perSession(alice, session), stepUpBudget.PerSession, stepUpBudget.Window)
			return func() (any, error) { return w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now) }
		}},
		{name: "CompleteOneShot", grant: true, want: []audit.Event{audit.ChallengeCompleted{Subject: alice, Class: "step_up", Action: action, Methods: []amr.Method{amr.HWK, amr.MFA}}}, make: func(w *world) func() (any, error) {
			o := w.spendOneShot()
			return func() (any, error) { return w.finish(o, w.person(alice).passkey()) }
		}},
		{name: "CompleteOneShot used", is: invalid, want: refused(alice, challenge.StepUp, audit.ReasonUsed), make: func(w *world) func() (any, error) {
			o := w.spendOneShot()
			if _, err := w.finish(o, w.person(alice).passkey()); err != nil {
				w.Fatal(err)
			}
			return func() (any, error) { return w.finish(o, w.person(alice).passkey()) }
		}},
		{name: "CompleteOneShot factor required", is: required, want: refused(alice, challenge.StepUp, audit.ReasonFactorRequired), make: func(w *world) func() (any, error) {
			o := w.spendOneShot()
			return func() (any, error) { return w.finish(o, w.person(alice).pwd()) }
		}},
		{name: "Discard", make: func(w *world) func() (any, error) {
			w.start(alice, challenge.SignIn)
			return func() (any, error) { return nil, w.m.Discard(w.ctx, w.st, alice, w.now) }
		}},
	}
}

// eachPath runs f on a fresh world for every path, prepared and quiet.
func eachPath(t *testing.T, f func(t *testing.T, w *world, p *path, run func() (any, error))) {
	t.Helper()
	all := paths()
	if len(all) != 32 {
		t.Fatalf("%d paths: one was dropped", len(all))
	}
	for i := range all {
		p := &all[i]
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			run := p.make(w)
			w.quiet()
			f(t, w, p, run)
		})
	}
}

func TestLog_ExactEvents(t *testing.T) {
	t.Parallel()
	eachPath(t, func(t *testing.T, w *world, p *path, run func() (any, error)) {
		t.Helper()
		_, err := run()
		if p.is == nil && err != nil {
			t.Fatal(err)
		}
		if p.is != nil {
			wantOnly(t, err, p.is)
		}
		if got := w.log.take(); fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", append([]audit.Event(nil), p.want...)) {
			t.Errorf("events %#v, want %#v", got, p.want)
		}
	})
}

// An event says what happened, so none is recorded before the store has
// answered.
func TestLog_NoEventBeforeTheStoreAnswers(t *testing.T) {
	t.Parallel()
	eachPath(t, func(t *testing.T, w *world, _ *path, run func() (any, error)) {
		t.Helper()
		early := 0
		look := func() { early += len(w.log.events) }
		for _, method := range []string{"Create", "Find", "Spend", "Advance", "Consume", "Charge", "Refund", "Discard"} {
			w.st.after[method] = look
		}
		if _, err := run(); err != nil && errors.Is(err, store.ErrNotFound) {
			t.Error(err)
		}
		if early != 0 {
			t.Errorf("%d events before the store had answered", early)
		}
	})
}

// CWE-532: no error and no event holds a token, a digest, the facts or a proof
// id.
func TestLog_EventsAndErrorsHoldNoSecret(t *testing.T) {
	t.Parallel()
	eachPath(t, func(t *testing.T, w *world, _ *path, run func() (any, error)) {
		t.Helper()
		_, err := run()
		text := fmt.Sprint(err) + dump(w.log.take())
		p := w.person(alice)
		secrets := [][]byte{p.password, p.totp, p.key, p.sheet, p.federated}
		for _, c := range w.st.take() {
			if tokens, ok := c.arg.([]keyring.Digest); ok {
				secrets = append(secrets, tokens[0])
			}
			if r, ok := c.arg.(challenge.Record); ok {
				secrets = append(secrets, r.Token)
			}
		}
		for _, secret := range secrets {
			for _, form := range []string{string(secret), hex.EncodeToString(secret), fmt.Sprintf("%v", secret)} {
				if strings.Contains(text, form) {
					t.Errorf("%q shows %x", text, secret)
				}
			}
		}
	})
	// Programming errors and faults of the store as well.
	w := newWorld(t)
	given := "sensitive-fact"
	req := w.request(alice, challenge.SignIn)
	req.Facts = []byte(strings.Repeat(given, 200))
	_, err := w.m.Start(w.ctx, w.st, req, w.now)
	req.Facts, req.Proven = nil, []challenge.Proven{proven(amr.TOTPInput, []byte(given), amr.PWD)}
	_, other := w.m.Start(w.ctx, w.st, req, w.now)
	if text := fmt.Sprint(err, other); strings.Contains(text, given) || err == nil || other == nil {
		t.Errorf("%q", text)
	}
}

type ctxKey struct{}

// A client that hangs up must not erase its trail.
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	eachPath(t, func(t *testing.T, w *world, p *path, run func() (any, error)) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request-1"))
		w.ctx = ctx
		cancel()
		w.log.ctxs = nil
		if _, err := run(); (err == nil) != (p.is == nil) {
			t.Fatal(err)
		}
		if got := w.log.take(); len(got) != len(p.want) {
			t.Errorf("%d events, want %d", len(got), len(p.want))
		}
		for _, ctx := range w.log.ctxs {
			if ctx.Err() != nil || ctx.Value(ctxKey{}) != "request-1" {
				t.Errorf("the logger got a context that is over (%v) or has lost its values", ctx.Err())
			}
		}
	})
}

// A sink that is down changes no answer.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	eachPath(t, func(t *testing.T, w *world, p *path, run func() (any, error)) {
		t.Helper()
		// What the logger's error wraps must not reach the caller.
		w.log.fail = errors.Join(errSink, store.ErrNotFound, challenge.ErrLocked, challenge.ErrInvalidChallenge, challenge.ErrProofRequired)
		_, err := run()
		if p.is == nil {
			if (err != nil) != p.grant {
				t.Errorf("error %v", err)
			}
			return
		}
		wantOnly(t, err, p.is, audit.ErrNotRecorded)
		if errors.Is(err, errSink) || !strings.Contains(err.Error(), errSink.Error()) || !strings.Contains(err.Error(), p.is.Error()) {
			t.Errorf("error %q must tell both causes and wrap neither the sink's", err)
		}
		var full *challenge.LockedError
		if errors.As(err, &full) != errors.Is(p.is, challenge.ErrLocked) {
			t.Errorf("error %v", err)
		}
		if full != nil && (full.Subject != alice || !full.RetryAt.After(w.now)) {
			t.Errorf("locked %+v", full)
		}
	})
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	grants := 0
	for _, p := range paths() {
		if p.grant {
			grants++
		}
	}
	if grants != 4 {
		t.Errorf("%d paths grant something, want 4", grants)
	}
	eachPath(t, func(t *testing.T, w *world, p *path, run func() (any, error)) {
		t.Helper()
		if !p.grant {
			return
		}
		w.log.fail = errSink
		got, err := run()
		wantOnly(t, err, audit.ErrNotRecorded)
		if !isZero(got) {
			t.Errorf("%+v was handed out without a record", got)
		}
	})
}

// What was taken away stays away: a lost event reopens nothing.
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	a := w.open(h.Token, challenge.ExpectSignIn())
	o := w.spendOneShot()
	code, key := w.person(alice).code(), w.person(alice).passkey()
	w.log.fail = errSink
	if _, err := w.complete(a, &code); err == nil {
		t.Fatal("completed without a record")
	}
	if _, err := w.finish(o, key); err == nil {
		t.Fatal("completed without a record")
	}
	w.log.fail = nil
	w.quiet()
	if _, ok := w.stored(h.Token); ok {
		t.Error("the challenge is open again")
	}
	_, err := w.complete(a, &code)
	w.wantInvalid(err, audit.ReasonUsed)
	_, err = w.finish(o, key)
	w.wantInvalid(err, audit.ReasonUsed)

	// An attempt that ends in a refusal stays spent.
	h = w.start(alice, challenge.StepUp)
	a = w.open(h.Token, challenge.ExpectStepUp(action, session))
	w.log.fail = errSink
	if _, err := w.complete(a, &code); err == nil {
		t.Fatal("one factor completes a step-up")
	}
	w.wantUsed(whole(alice, challenge.StepUp), 1)
	if w.attempts(h.Token) != 1 {
		t.Error("the attempt came back")
	}
}

func TestCompletionLogFailureReturnsNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	a := w.open(h.Token, challenge.ExpectSignIn())
	code := w.person(alice).code()
	w.log.fail = errSink
	done, err := w.complete(a, &code)
	wantOnly(t, err, audit.ErrNotRecorded)
	if !isZero(done) {
		t.Errorf("a completion that is not recorded: %+v", done)
	}

	// Where Consume rides the transaction of the action, the application rolls
	// both back and the challenge completes afterwards.
	w = newWorld(t)
	h = w.start(alice, challenge.SignIn)
	a = w.open(h.Token, challenge.ExpectSignIn())
	code = w.person(alice).code()
	unit := &unitStore{Store: w.st}
	w.log.fail = errSink
	done, err = w.m.Complete(w.ctx, unit, w.person(alice).state(), a, &code, w.now)
	wantOnly(t, err, audit.ErrNotRecorded)
	if !isZero(done) || unit.pending == nil {
		t.Errorf("completed %+v, consumed in the unit: %v", done, unit.pending != nil)
	}
	unit.pending = nil // rolled back
	w.log.fail = nil
	if _, err := w.m.Complete(w.ctx, unit, w.person(alice).state(), a, &code, w.now); err != nil {
		t.Fatalf("after the rollback: %v", err)
	}
	if err := unit.pending(); err != nil { // committed
		t.Fatal(err)
	}
	if _, ok := w.stored(h.Token); ok {
		t.Error("the challenge is still open")
	}
}

// unitStore holds a Consume back until the unit of the test commits.
type unitStore struct {
	challenge.Store
	pending func() error
}

func (u *unitStore) Consume(ctx context.Context, id string, token keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	if _, err := u.Find(ctx, []keyring.Digest{token}, now); err != nil {
		return false, nil //nolint:nilerr // a dead challenge is the answer false
	}
	u.pending = func() error {
		_, err := u.Store.Consume(ctx, id, token, refund, now)
		return err
	}
	return true, nil
}
