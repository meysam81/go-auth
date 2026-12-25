package challenge_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// scene is one state of an exchange: the token that sees it, and two attempts
// that were spent just before it was entered.
type scene struct {
	*world
	handle     keyring.Secret
	expect     challenge.Expect
	a          challenge.Attempt // of the call that serves the class
	byRecovery challenge.Attempt // of OpenRecovery, where that is another
}

// sceneOf starts a world at a fresh challenge with both attempts spent.
func sceneOf(t *testing.T, class challenge.Class, stage string, edits ...func(*challenge.Config)) *scene {
	t.Helper()
	w := newWorld(t, edits...)
	w.person(alice).key = nil // a password and an authenticator
	s := &scene{world: w}
	if class == challenge.Recovery {
		s.handle, s.expect = w.startRecovery(alice).Token, challenge.ExpectSignIn().At("mailed")
	} else {
		req := w.request(alice, class)
		req.Stage = stage
		s.handle, s.expect = w.startWith(req).Token, challenge.ExpectSignIn().At(stage)
		if class == challenge.StepUp {
			s.expect = challenge.ExpectStepUp(action, session).At(stage)
		}
	}
	s.spend(class)
	return s
}

func (s *scene) spend(class challenge.Class) {
	s.Helper()
	a, err := s.world.spend(class, s.handle, s.expect)
	if err != nil {
		s.Fatal(err)
	}
	s.a, s.byRecovery = a, a
	if class == challenge.SignIn || class == challenge.FederatedSignIn {
		s.byRecovery = s.openRecovery(s.handle, s.expect)
	}
}

// state is a row of the table. The cells answer Peek, Open, OpenRecovery,
// Recheck, Advance with a proof, Advance with a stage, Complete with a proof and
// Complete with none, and then Advance with a recovery code on the attempt of
// Open and on that of OpenRecovery, and with a one-time code on the latter.
//
//	ok  answered
//	u   ErrInvalidChallenge, reason unknown
//	i   ErrInvalidChallenge, reason input
//	x   ErrInvalidChallenge, reason used
//	c   ErrInvalidChallenge, reason credential_changed
//	p   ErrProofRequired
//	!   a plain error, without a call of the store and without an event
type state struct {
	name  string
	enter func(t *testing.T) *scene
	cells string
}

var states = []state{
	{"sign-in, no stage", func(t *testing.T) *scene { return sceneOf(t, challenge.SignIn, "") }, "ok ok ok ok ok ok ok ! ! ok !"},
	{"federated sign-in, no stage", func(t *testing.T) *scene { return sceneOf(t, challenge.FederatedSignIn, "") }, "ok ok ok ok ok ok ok ! ! ok !"},
	{"sign-in, at a stage", func(t *testing.T) *scene { return sceneOf(t, challenge.SignIn, "one") }, "ok ok ok ok ok ok ok p ! ok !"},
	{"federated sign-in, at a stage", func(t *testing.T) *scene { return sceneOf(t, challenge.FederatedSignIn, "one") }, "ok ok ok ok ok ok ok p ! ok !"},
	{"recovery, method unclassed", func(t *testing.T) *scene { return sceneOf(t, challenge.Recovery, "") }, "ok i ok ok ok ok ok p p p ok"},
	{"recovery, method classed as possession", func(t *testing.T) *scene { return sceneOf(t, challenge.Recovery, "", possession) }, "ok i ok ok ok ok ok ok p p ok"},
	{"step-up, no proof recorded", func(t *testing.T) *scene { return sceneOf(t, challenge.StepUp, "") }, "ok ok i c ok ok p ! ok ok ok"},
	{"step-up, password recorded, at a stage", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.StepUp, "")
		known := s.person(alice).known()
		s.handle = s.advance(s.a, challenge.Step{Proven: &known, Stage: "second"}).Token
		s.expect = challenge.ExpectStepUp(action, session).At("second")
		s.spend(challenge.StepUp)
		return s
	}, "ok ok i ok ok ok ok p ok ok ok"},
	{"exhausted", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		for range signInBudget.PerChallenge - 2 {
			s.a = s.open(s.handle, s.expect)
		}
		for range recoveryBudget.PerChallenge - signInBudget.PerChallenge {
			s.byRecovery = s.openRecovery(s.handle, s.expect)
		}
		return s
	}, "x x x ok ok ok ok ! ! ok !"},
	{"superseded by a new start", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		s.start(alice, challenge.SignIn)
		return s
	}, "u u u u x x x ! ! x !"},
	{"advanced, the old token", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		s.advance(s.a, challenge.Step{Stage: "next"})
		return s
	}, "u u u u x x x ! ! x !"},
	{"recovery replaced by another recovery", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.Recovery, "", possession)
		s.startRecovery(alice)
		return s
	}, "u u u u x x x x p p x"},
	{"completed", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		code := s.person(alice).code()
		if _, err := s.complete(s.open(s.handle, s.expect), &code); err != nil {
			t.Fatal(err)
		}
		return s
	}, "u u u u x x x ! ! x !"},
	{"discarded", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		if err := s.m.Discard(s.ctx, s.st, alice, s.now); err != nil {
			t.Fatal(err)
		}
		return s
	}, "u u u u x x x ! ! x !"},
	{"expired", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.SignIn, "")
		s.at(start.Add(ttl))
		return s
	}, "u u u u x x x ! ! x !"},
	{"at the hard expiry, after steps", func(t *testing.T) *scene {
		s := sceneOf(t, challenge.Recovery, "", possession)
		for i := range 20 {
			stage := fmt.Sprint(i)
			next := s.advance(s.a, challenge.Step{Stage: stage})
			s.handle, s.expect = next.Token, challenge.ExpectSignIn().At(stage)
			s.spend(challenge.Recovery)
			if next.ExpiresAt.Equal(start.Add(hardTTL)) {
				s.at(next.ExpiresAt)
				return s
			}
			s.at(next.ExpiresAt.Add(-tick))
		}
		t.Fatal("the steps never reach the hard expiry")
		return nil
	}, "u u u u x x x x p p x"},
	{"never issued", func(t *testing.T) *scene {
		w := newWorld(t)
		s := &scene{world: w, handle: newWorld(t).start(alice, challenge.SignIn).Token, expect: challenge.ExpectSignIn()}
		w.person(alice).key = nil
		return s
	}, "u u u ! ! ! ! ! ! ! !"},
}

// event is a column. change is what an answered one does to the exchange.
type event struct {
	name   string
	run    func(s *scene) (any, error)
	change func(s *scene, before, after *view)
}

// view is what the store holds of the exchange.
type view struct {
	record challenge.Record
	live   bool
	used   map[challenge.Counter]int
}

func (s *scene) view(handle keyring.Secret) *view {
	s.Helper()
	v := &view{used: map[challenge.Counter]int{}}
	v.record, v.live = s.stored(handle)
	for _, class := range classes {
		v.used[whole(alice, class)], _ = s.used(whole(alice, class))
	}
	v.used[perSession(alice, session)], _ = s.used(perSession(alice, session))
	return v
}

// moved requires the counters to have changed by delta and by nothing else.
func (s *scene) moved(before, after *view, delta int, counters ...challenge.Counter) {
	s.Helper()
	want := map[challenge.Counter]int{}
	for c, n := range before.used {
		want[c] = n
	}
	for _, c := range counters {
		want[c] += delta
	}
	for c, n := range after.used {
		if n != want[c] {
			s.Errorf("%v counts %d, want %d", c, n, want[c])
		}
	}
}

// countersOf are the counters of the budget table for a call.
func countersOf(class challenge.Class) []challenge.Counter {
	if class == challenge.StepUp {
		return []challenge.Counter{perSession(alice, session), whole(alice, class)}
	}
	return []challenge.Counter{whole(alice, class)}
}

func (s *scene) spentOne(before, after *view, class challenge.Class) {
	s.Helper()
	s.moved(before, after, 1, countersOf(class)...)
	if after.record.Attempts != before.record.Attempts+1 {
		s.Errorf("the challenge counts %d after %d", after.record.Attempts, before.record.Attempts)
	}
}

func nothingChanged(s *scene, before, after *view) {
	s.Helper()
	s.moved(before, after, 0)
	if fmt.Sprintf("%+v", after.record) != fmt.Sprintf("%+v", before.record) || after.live != before.live {
		s.Errorf("the record changed from %+v to %+v", before.record, after.record)
	}
}

// step is an Advance; its result leads to the view of the new token.
func step(a func(s *scene) challenge.Attempt, of func(s *scene) challenge.Step) func(s *scene) (any, error) {
	return func(s *scene) (any, error) { return s.m.Advance(s.ctx, s.st, a(s), of(s), s.now) }
}

func theAttempt(s *scene) challenge.Attempt      { return s.a }
func recoveryAttempt(s *scene) challenge.Attempt { return s.byRecovery }

func withCode(s *scene) challenge.Step {
	p := s.person(alice).code()
	return challenge.Step{Proven: &p}
}

func withSheet(s *scene) challenge.Step {
	p := s.person(alice).sheetCode()
	return challenge.Step{Proven: &p, Stage: "code spent"}
}

// proofStep is what a step with a proof does: the attempt goes back and the
// count starts again.
func proofStep(counters func(s *scene, class challenge.Class) challenge.Class) func(s *scene, before, after *view) {
	return func(s *scene, before, after *view) {
		s.Helper()
		s.moved(before, after, -1, countersOf(counters(s, before.record.Class))...)
		if !after.live || after.record.Attempts != 0 || after.record.ID != before.record.ID || len(after.record.Methods) != len(before.record.Methods)+1 {
			s.Errorf("the step left %+v", after.record)
		}
	}
}

func itsOwn(_ *scene, class challenge.Class) challenge.Class { return class }

var stateEvents = []event{
	{"Peek", func(s *scene) (any, error) { return s.m.Peek(s.ctx, s.st, s.handle, s.expect, s.now) }, nothingChanged},
	{"Open", func(s *scene) (any, error) { return s.m.Open(s.ctx, s.st, s.handle, s.expect, s.now) }, func(s *scene, before, after *view) {
		s.Helper()
		s.spentOne(before, after, before.record.Class)
	}},
	{"OpenRecovery", func(s *scene) (any, error) { return s.m.OpenRecovery(s.ctx, s.st, s.handle, s.expect, s.now) }, func(s *scene, before, after *view) {
		s.Helper()
		s.spentOne(before, after, challenge.Recovery)
	}},
	{"Recheck", func(s *scene) (any, error) {
		return nil, s.m.Recheck(s.ctx, s.st, s.person(alice).state(), s.a, s.now)
	}, nothingChanged},
	{"Advance, proof", step(theAttempt, withCode), proofStep(itsOwn)},
	{"Advance, stage only", step(theAttempt, func(*scene) challenge.Step { return challenge.Step{Stage: "further"} }), func(s *scene, before, after *view) {
		s.Helper()
		s.moved(before, after, 0)
		if after.record.Attempts != before.record.Attempts || after.record.Stage != "further" || after.record.Class != before.record.Class {
			s.Errorf("the step left %+v", after.record)
		}
	}},
	{"Complete, proof", func(s *scene) (any, error) {
		code := s.person(alice).code()
		return s.complete(s.a, &code)
	}, func(s *scene, before, after *view) {
		s.Helper()
		s.moved(before, after, -1, countersOf(before.record.Class)...)
		if after.live {
			s.Error("the challenge is still open")
		}
	}},
	{"Complete, nil", func(s *scene) (any, error) {
		return s.m.Complete(s.ctx, s.st, s.person(alice).state(), s.a, nil, s.now)
	}, func(s *scene, before, after *view) {
		s.Helper()
		s.moved(before, after, 0)
		if after.live {
			s.Error("the challenge is still open")
		}
	}},
	{"Advance, recovery code by Open", step(theAttempt, withSheet), stayedOrMoved},
	{"Advance, recovery code by OpenRecovery", step(recoveryAttempt, withSheet), stayedOrMoved},
	{"Advance, one-time code by OpenRecovery", step(recoveryAttempt, withCode), proofStep(itsOwn)},
}

// stayedOrMoved is a step with a recovery code: a sign-in becomes a recovery, a
// step-up stays one.
func stayedOrMoved(s *scene, before, after *view) {
	s.Helper()
	want := challenge.Recovery
	if before.record.Class == challenge.StepUp {
		want = challenge.StepUp
	}
	proofStep(func(*scene, challenge.Class) challenge.Class { return want })(s, before, after)
	if after.record.Class != want {
		s.Errorf("the step left class %v, want %v", after.record.Class, want)
	}
}

func TestState_EveryEventInEveryState(t *testing.T) {
	t.Parallel()
	if len(states) != 17 || len(stateEvents) != 11 {
		t.Fatalf("%d states and %d events: a row or a column was dropped", len(states), len(stateEvents))
	}
	for _, st := range states {
		cells := strings.Fields(st.cells)
		if len(cells) != len(stateEvents) {
			t.Fatalf("%s: %d cells", st.name, len(cells))
		}
		for i, ev := range stateEvents {
			t.Run(st.name+"/"+ev.name, func(t *testing.T) {
				t.Parallel()
				s := st.enter(t)
				before := s.view(s.handle)
				all := s.snapshot(s.handle)
				s.quiet()
				got, err := ev.run(s)
				if cells[i] != "ok" {
					if !isZero(got) {
						t.Errorf("a result beside the refusal: %+v", got)
					}
					s.wantCell(cells[i], err)
					if after := s.snapshot(s.handle); after != all {
						t.Errorf("a refused event wrote:\n%s\n%s", all, after)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				seen := s.handle
				if next, ok := got.(challenge.Handoff); ok {
					seen = next.Token
				}
				ev.change(s, before, s.view(seen))
			})
		}
	}
}

func (w *world) wantCell(cell string, err error) {
	w.Helper()
	switch reason := map[string]audit.Reason{
		"u": audit.ReasonUnknown, "i": audit.ReasonInput, "x": audit.ReasonUsed, "c": audit.ReasonCredentialChanged,
	}[cell]; {
	case cell == "!":
		w.wantUntouched(err)
	case cell == "p":
		w.wantProofRequired(err)
	case reason != "":
		w.wantInvalid(err, reason)
	default:
		w.Fatalf("no cell %q", cell)
	}
}

func TestState_EveryOrderOfTwoCalls(t *testing.T) {
	t.Parallel()
	type order struct {
		name string
		run  func(s *scene) error
		ends bool // it ends the token
		dead string
		back bool // it gives an attempt back
		took bool // it takes one of the sign-in budget
	}
	calls := []order{
		{name: "Open", dead: "u", took: true, run: func(s *scene) error { _, err := s.m.Open(s.ctx, s.st, s.handle, s.expect, s.now); return err }},
		{name: "OpenRecovery", dead: "u", run: func(s *scene) error { _, err := s.m.OpenRecovery(s.ctx, s.st, s.handle, s.expect, s.now); return err }},
		{name: "Recheck", dead: "u", run: func(s *scene) error {
			return s.m.Recheck(s.ctx, s.st, s.person(alice).state(), s.a, s.now)
		}},
		{name: "Advance with a proof", dead: "x", ends: true, back: true, run: func(s *scene) error {
			_, err := step(theAttempt, withCode)(s)
			return err
		}},
		{name: "Advance with a stage", dead: "x", ends: true, run: func(s *scene) error {
			_, err := s.m.Advance(s.ctx, s.st, s.a, challenge.Step{Stage: "next"}, s.now)
			return err
		}},
		{name: "Complete", dead: "x", ends: true, back: true, run: func(s *scene) error {
			code := s.person(alice).code()
			_, err := s.complete(s.a, &code)
			return err
		}},
		{name: "Start", dead: "ok", ends: true, run: func(s *scene) error {
			_, err := s.m.Start(s.ctx, s.st, s.request(alice, challenge.SignIn), s.now)
			return err
		}},
		{name: "Discard", dead: "ok", ends: true, run: func(s *scene) error { return s.m.Discard(s.ctx, s.st, alice, s.now) }},
	}
	rows := 0
	for _, first := range calls {
		for _, second := range calls {
			rows++
			t.Run(first.name+" then "+second.name, func(t *testing.T) {
				t.Parallel()
				s := sceneOf(t, challenge.SignIn, "")
				used, _ := s.used(whole(alice, challenge.SignIn))
				s.quiet()
				if err := first.run(s); err != nil {
					t.Fatal(err)
				}
				completed := s.completions()
				err := second.run(s)
				refused := first.ends && second.dead != "ok"
				if refused {
					s.wantCell(second.dead, err)
				} else {
					if err != nil {
						t.Error(err)
					}
					completed += s.completions()
				}
				want := used
				for i, c := range []order{first, second} {
					if i == 1 && refused {
						break
					}
					if c.took {
						want++
					}
					if c.back {
						want--
					}
				}
				s.wantUsed(whole(alice, challenge.SignIn), want)
				if completed > 1 {
					t.Errorf("%d completions of one exchange", completed)
				}
			})
		}
	}
	if rows != 64 {
		t.Errorf("%d orders, want 64", rows)
	}
}

// completions counts and forgets the completed events.
func (w *world) completions() (n int) {
	for _, e := range w.log.take() {
		if _, ok := e.(audit.ChallengeCompleted); ok {
			n++
		}
	}
	return n
}
