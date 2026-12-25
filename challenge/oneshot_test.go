package challenge_test

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

func (w *world) spendOneShot() challenge.OneShot {
	w.Helper()
	o, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
	if err != nil {
		w.Fatal(err)
	}
	return o
}

func (w *world) finish(o challenge.OneShot, set ...challenge.Proven) (challenge.Completion, error) {
	return w.m.CompleteOneShot(w.ctx, w.st, w.person(alice).state(), o, set, w.now)
}

// An empty session would be the subject's own counter, an empty subject one
// counter for everybody, an empty action a proof for nothing in particular.
func TestSpendOneShotRefusesEmptyFields(t *testing.T) {
	t.Parallel()
	edits := map[string]func(*challenge.OneShotRequest){
		"no action":   func(r *challenge.OneShotRequest) { r.Action = "" },
		"action over": func(r *challenge.OneShotRequest) { r.Action = strings.Repeat("a", 129) },
	}
	for name, id := range unstorable() {
		edits["subject "+name] = func(r *challenge.OneShotRequest) { r.Subject = id }
		edits["session "+name] = func(r *challenge.OneShotRequest) { r.Session = id }
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			req := w.oneShot(alice)
			edit(&req)
			o, err := w.m.SpendOneShot(w.ctx, w.st, req, w.now)
			w.wantUntouched(err)
			if !isZero(o) {
				t.Error("a one-shot beside an error")
			}
		})
	}
	w := newWorld(t)
	long := strings.Repeat("s", 255)
	if _, err := w.m.SpendOneShot(w.ctx, w.st, challenge.OneShotRequest{Subject: long, Session: long, Action: strings.Repeat("a", 128)}, w.now); err != nil {
		t.Errorf("at the bounds, without Since: %v", err)
	}
}

func TestOneShotCompletesOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	w.spendOneShot()
	o := w.spendOneShot()
	twin := o
	_, ends := w.used(perSession(alice, session))
	w.quiet()
	done, err := w.finish(o, p.known(), p.code())
	if err != nil {
		t.Fatal(err)
	}
	if done.Subject != alice || done.Class != challenge.StepUp || done.Action != action || done.Session != session || done.Since != "since-1" || done.Facts != nil ||
		!slices.Equal(done.Methods, []amr.Method{amr.PWD, amr.OTP}) || len(done.Proofs) != 2 {
		t.Errorf("CompleteOneShot = %+v", done)
	}
	if got := argument[[]challenge.Receipt](w, "Refund"); !slices.Equal(got, []challenge.Receipt{
		{Counter: perSession(alice, session), WindowEnds: ends}, {Counter: whole(alice, challenge.StepUp), WindowEnds: ends},
	}) {
		t.Errorf("gave back %+v", got)
	}
	w.quiet()
	for name, again := range map[string]challenge.OneShot{"the same": o, "a copy": twin} {
		for _, set := range [][]challenge.Proven{{p.known(), p.code()}, {p.known()}, {p.code(), p.code()}} { // whatever it brings
			_, err := w.finish(again, set...)
			if e := w.wantInvalid(err, audit.ReasonUsed); e.Subject != alice || e.Class != "step_up" {
				t.Errorf("%s: event %+v", name, e)
			}
		}
	}
	if calls := w.st.take(); len(calls) != 0 {
		t.Errorf("a used one-shot called %s", names(calls))
	}
	w.wantUsed(perSession(alice, session), 1)
	w.wantUsed(whole(alice, challenge.StepUp), 1)
}

func TestOneShot_OnlyOneOfManyCopiesCompletes(t *testing.T) {
	t.Parallel()
	for range 50 { // the copies overlap in some rounds only
		oneOfManyCopies(t)
	}
}

func oneOfManyCopies(t *testing.T) {
	t.Helper()
	w := newWorld(t)
	p := w.person(alice)
	for range 3 {
		w.spendOneShot()
	}
	o := w.spendOneShot()
	w.quiet()
	errs := make([]error, 32)
	var wg sync.WaitGroup
	begin := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-begin
			_, errs[i] = w.finish(o, p.known(), p.code())
		})
	}
	close(begin)
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, challenge.ErrInvalidChallenge) {
			t.Error(err)
		}
	}
	if won != 1 || names(w.st.take()) != "Refund" {
		t.Errorf("%d completions of one attempt, or more than one refund", won)
	}
	w.wantOneCompletion(31)
	w.wantUsed(whole(alice, challenge.StepUp), 3)
}

// Two copies that both passed the first look at the mark: the one that comes
// second to the store must not get there.
func TestOneShot_CopyInsideTheRefund(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	o := w.spendOneShot()
	var inside error
	w.st.before["Refund"] = func() { _, inside = w.finish(o, p.known(), p.code()) }
	if _, err := w.finish(o, p.known(), p.code()); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, inside, challenge.ErrInvalidChallenge)
}

func TestOneShotSurvivesProofRequired(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	o := w.spendOneShot()
	w.quiet()
	done, err := w.finish(o, p.known())
	w.wantProofRequired(err)
	if !isZero(done) {
		t.Error("a completion beside an error")
	}
	if calls := w.st.take(); len(calls) != 0 {
		t.Errorf("a refused completion called %s", names(calls))
	}
	w.wantUsed(whole(alice, challenge.StepUp), 1)
	if _, err := w.finish(o, p.known(), p.code()); err != nil {
		t.Fatal(err)
	}
	w.wantUsed(whole(alice, challenge.StepUp), 0)
}

func TestCompleteOneShotRefusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	o := w.spendOneShot()
	w.quiet()
	_, err := w.finish(o)
	w.wantUntouched(err)
	_, err = w.finish(challenge.OneShot{}, p.known(), p.code())
	w.wantUntouched(err)
	for _, bad := range badProven {
		_, err := w.finish(o, append([]challenge.Proven{p.known()}, bad.of(p)...)...)
		w.wantUntouched(err)
		_, err = w.finish(o, append(bad.of(p), p.known())...)
		w.wantUntouched(err)
	}
	if _, err := w.finish(o, p.known(), p.code()); err != nil {
		t.Errorf("a programming error used it up: %v", err)
	}
}

func TestRefundOutsideItsWindowDoesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.person(alice)
	ends := start.Add(stepUpBudget.Window)
	late := w.spendOneShot()
	later := w.spendOneShot()
	w.at(ends)
	if _, err := w.finish(late, p.known(), p.code()); err != nil {
		t.Errorf("after the window: %v", err)
	}
	if n, open := w.used(whole(alice, challenge.StepUp)); n != 0 || !open.IsZero() {
		t.Errorf("a refund opened a window: %d until %v", n, open)
	}
	w.spendOneShot()
	w.at(ends.Add(time.Second))
	w.spendOneShot()
	if _, err := w.finish(later, p.known(), p.code()); err != nil {
		t.Errorf("in the next window: %v", err)
	}
	w.wantUsed(whole(alice, challenge.StepUp), 2)
	w.wantUsed(perSession(alice, session), 2)
}

// A step-up takes the application's own factors: whoever controls the account at
// an identity provider would otherwise confirm an action with it.
func TestStepUpRefusesAFederatedProof(t *testing.T) {
	t.Parallel()
	w, a := newWorldAt(t, challenge.StepUp)
	p := w.person(alice)
	for name, err := range w.both(a, p.fed()) {
		if err == nil {
			t.Fatalf("%s accepts it", name)
		}
		w.wantUntouched(err)
	}
	o := w.spendOneShot()
	for name, set := range map[string][]challenge.Proven{
		"alone": {p.fed()}, "before a code": {p.fed(), p.code()}, "after enough": {p.known(), p.code(), p.fed()},
	} {
		w.quiet()
		_, err := w.finish(o, set...)
		if err == nil {
			t.Fatalf("a one-shot completed with it %s", name)
		}
		w.wantUntouched(err)
	}
	if _, err := w.finish(o, p.known(), p.code()); err != nil {
		t.Errorf("the refusal used the one-shot up: %v", err)
	}
}
