package challenge_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

// A clock that was set back must not revive what has ended nor forget what was
// counted.
func TestClock_StepsBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.SignIn)
	w.at(base.Add(-time.Hour))
	a := w.open(h.Token, challenge.ExpectSignIn())
	if n, ends := w.used(whole(alice, challenge.SignIn)); n != 1 || !ends.Equal(start.Add(-time.Hour).Add(signInBudget.Window)) {
		t.Errorf("%d until %v", n, ends)
	}
	next := w.advance(a, challenge.Step{Stage: "next"})
	b := w.open(next.Token, challenge.ExpectSignIn().At("next"))
	code := w.person(alice).code()
	if _, err := w.complete(b, &code); err != nil {
		t.Fatal(err)
	}
	for _, back := range []time.Duration{0, time.Minute, 24 * time.Hour} {
		w.at(base.Add(-time.Hour - back)).quiet()
		w.wantDead(h.Token, a, challenge.ExpectSignIn(), audit.ReasonUnknown)
		w.wantDead(next.Token, b, challenge.ExpectSignIn().At("next"), audit.ReasonUnknown)
	}

	// Inside a window that has begun later, an earlier instant counts on.
	w = newWorld(t)
	w.fill(whole(alice, challenge.SignIn), signInBudget.PerSubject-1, signInBudget.Window)
	h = w.start(alice, challenge.SignIn)
	w.at(base.Add(-time.Hour))
	w.open(h.Token, challenge.ExpectSignIn())
	if n, ends := w.used(whole(alice, challenge.SignIn)); n != signInBudget.PerSubject || !ends.Equal(start.Add(signInBudget.Window)) {
		t.Errorf("%d until %v", n, ends)
	}
	w.quiet()
	_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	w.wantLocked(err, alice, challenge.SignIn, start.Add(signInBudget.Window))
	// An expired challenge is judged by the instant it is asked at, and a
	// superseded one stays dead at every instant.
	w = newWorld(t)
	old := w.start(alice, challenge.SignIn)
	w.at(base.Add(-time.Hour)).start(alice, challenge.SignIn)
	w.quiet()
	_, err = w.m.Open(w.ctx, w.st, old.Token, challenge.ExpectSignIn(), w.now)
	w.wantInvalid(err, audit.ReasonUnknown)
}

// Two instances whose clocks disagree: each judges by its own, and the budget
// holds for both together.
func TestClock_TwoInstances(t *testing.T) {
	t.Parallel()
	const skew = 30 * time.Second
	w := newWorld(t)
	other := newManager(t, w.cfg)
	open := func(m *challenge.Manager, h challenge.Handoff, now time.Time) error {
		_, err := m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), now)
		return err
	}
	h := w.start(alice, challenge.SignIn)
	edge := start.Add(ttl - skew/2)
	if err := open(w.m, h, edge); err != nil {
		t.Errorf("the slow instance: %v", err)
	}
	w.quiet()
	w.wantInvalid(open(other, h, edge.Add(skew)), audit.ReasonUnknown)
	if err := open(w.m, h, edge); err != nil {
		t.Errorf("the slow instance after the fast one: %v", err)
	}

	w = newWorld(t)
	other = newManager(t, w.cfg)
	for i := range signInBudget.PerSubject {
		h := w.start(alice, challenge.SignIn)
		m, now := w.m, base
		if i%2 == 1 {
			m, now = other, base.Add(skew)
		}
		if err := open(m, h, now); err != nil {
			t.Fatal(err)
		}
	}
	ends := start.Add(signInBudget.Window)
	late := w.at(ends.Add(-time.Minute)).start(alice, challenge.SignIn)
	w.quiet()
	w.wantLocked(open(w.m, late, ends.Add(-skew)), alice, challenge.SignIn, ends)
	w.wantLocked(open(other, late, ends.Add(-tick)), alice, challenge.SignIn, ends)
	if err := open(other, late, ends); err != nil { // the fast one opens the next window
		t.Errorf("at its end: %v", err)
	}
	if err := open(w.m, late, ends.Add(-skew)); err != nil { // and the slow one counts in it
		t.Errorf("in the next window: %v", err)
	}
	w.at(ends).wantUsed(whole(alice, challenge.SignIn), 2)
}

// Stores keep microseconds. An instant with a remainder would come back as
// another one, and a receipt would name a window that does not exist.
func TestClock_InstantsAreMicroseconds(t *testing.T) {
	t.Parallel()
	odd := func(c *challenge.Config) {
		c.TTL += 7
		c.StageTTL += 11
		c.HardTTL += 13
		for _, b := range []*challenge.Budget{&c.SignIn, &c.FederatedSignIn, &c.StepUp, &c.Recovery} {
			b.Window += 17
		}
	}
	whole := func(t *testing.T, what string, at time.Time) {
		t.Helper()
		if !at.Equal(at.Truncate(tick)) {
			t.Errorf("%s has a remainder: %v", what, at)
		}
	}
	results := map[string]bool{}
	zones := map[string]time.Time{"utc": base, "west": base.In(time.FixedZone("-12", -12*3600)), "east": base.In(time.FixedZone("+14", 14*3600)), "exact": start}
	for name, now := range zones { //nolint:paralleltest // the results are compared below
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, odd)
			w.at(now)
			h := w.startRecovery(alice)
			whole(t, "the hand-off", h.ExpiresAt)
			a := w.openRecovery(h.Token, challenge.ExpectSignIn().At("mailed"))
			if err := w.m.Recheck(w.ctx, w.st, w.person(alice).state(), a, w.now); err != nil {
				t.Fatal(err)
			}
			code := w.person(alice).code()
			if _, err := w.complete(a, &code); err != nil {
				t.Fatal(err)
			}
			o := w.spendOneShot()
			if _, err := w.finish(o, w.person(alice).passkey()); err != nil {
				t.Fatal(err)
			}
			if err := w.m.Discard(w.ctx, w.st, alice, w.now); err != nil {
				t.Fatal(err)
			}
			calls := w.st.take()
			for _, c := range calls {
				whole(t, "now of "+c.method, c.now)
				if !c.now.Equal(start) {
					t.Errorf("%s was given %v", c.method, c.now)
				}
				switch arg := c.arg.(type) {
				case challenge.Record:
					whole(t, "CreatedAt", arg.CreatedAt)
					whole(t, "ExpiresAt", arg.ExpiresAt)
					whole(t, "HardExpiresAt", arg.HardExpiresAt)
				case challenge.Advance:
					whole(t, "ExpiresAt of a step", arg.ExpiresAt)
				case challenge.SpendRequest:
					for _, charge := range arg.Charges {
						if charge.Window%tick != 0 {
							t.Errorf("a window of %v", charge.Window)
						}
					}
				case []challenge.Charge:
					for _, charge := range arg {
						if charge.Window%tick != 0 {
							t.Errorf("a window of %v", charge.Window)
						}
					}
				}
			}
			results[names(calls)+" "+h.ExpiresAt.UTC().String()] = true
		})
	}
	if len(results) != 1 {
		t.Errorf("the zone or the remainder decides: %v", results)
	}
	// The monotonic reading of a real clock does not reach the store either.
	w := newWorld(t)
	w.at(time.Now()).start(alice, challenge.SignIn)
	if at := argument[challenge.Record](w, "Create").CreatedAt; at != at.Round(0) { //nolint:revive // the two differ in the monotonic reading only
		t.Error("CreatedAt carries a monotonic reading")
	}
}
