package challenge_test

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

// wantSpend requires the one Spend since the last quiet to ask for exactly this.
func (w *world) wantSpend(h challenge.Handoff, perChallenge int, charges ...challenge.Charge) {
	w.Helper()
	got := argument[challenge.SpendRequest](w, "Spend")
	r, _ := w.stored(h.Token)
	want := challenge.SpendRequest{ID: h.ID, Token: r.Token, PerChallenge: perChallenge, Charges: charges}
	if at := roundtrip.Diff(got, want); at != "" {
		w.Errorf("%s: Spend was asked %+v, want %+v", at, got, want)
	}
}

func chargeOf(c challenge.Counter) challenge.Charge {
	b := budgetOf(c.Class)
	limit := b.PerSubject
	if c.Session != "" {
		limit = b.PerSession
	}
	return challenge.Charge{Counter: c, Limit: limit, Window: b.Window}
}

func TestOpenChargesTheClassBudget(t *testing.T) {
	t.Parallel()
	for _, class := range classes[:2] {
		w := newWorld(t)
		h := w.start(alice, class)
		w.quiet()
		w.open(h.Token, challenge.ExpectSignIn())
		w.wantSpend(h, budgetOf(class).PerChallenge, chargeOf(whole(alice, class)))
		for _, c := range classes {
			want := 0
			if c == class {
				want = 1
			}
			w.wantUsed(whole(alice, c), want)
		}
	}
}

func TestStepUpChargesSessionThenSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	h := w.start(alice, challenge.StepUp)
	w.quiet()
	w.open(h.Token, challenge.ExpectStepUp(action, session))
	w.wantSpend(h, stepUpBudget.PerChallenge, chargeOf(perSession(alice, session)), chargeOf(whole(alice, challenge.StepUp)))
	w.wantUsed(perSession(alice, session), 1)
	w.wantUsed(whole(alice, challenge.StepUp), 1)
	w.wantUsed(perSession(alice, other), 0)
}

func TestOpenRecoveryChargesOnlyRecovery(t *testing.T) {
	t.Parallel()
	for _, class := range []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.Recovery} {
		w := newWorld(t)
		h, e := w.begin(alice, class)
		inUse, _ := w.used(whole(alice, challenge.Recovery))
		w.quiet()
		w.openRecovery(h.Token, e)
		w.wantSpend(h, recoveryBudget.PerChallenge, chargeOf(whole(alice, challenge.Recovery)))
		w.wantUsed(whole(alice, challenge.Recovery), inUse+1)
		w.wantUsed(whole(alice, challenge.SignIn), 0)
		w.wantUsed(whole(alice, challenge.FederatedSignIn), 0)
	}
}

func TestOneShotChargesSessionThenSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now); err != nil {
		t.Fatal(err)
	}
	got := argument[[]challenge.Charge](w, "Charge")
	if want := []challenge.Charge{chargeOf(perSession(alice, session)), chargeOf(whole(alice, challenge.StepUp))}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("charged %+v, want %+v", got, want)
	}
	w.wantUsed(perSession(alice, session), 1)
	w.wantUsed(whole(alice, challenge.StepUp), 1)
}

// There is one count per challenge; the call decides which limit it is held to.
func TestPerChallenge_IsThatOfTheCall(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ signIn, recovery int }{{2, 4}, {4, 2}} {
		w := newWorld(t, func(c *challenge.Config) {
			c.SignIn.PerChallenge, c.Recovery.PerChallenge = tc.signIn, tc.recovery
		})
		h := w.start(alice, challenge.SignIn)
		for range min(tc.signIn, tc.recovery) {
			w.open(h.Token, challenge.ExpectSignIn())
		}
		w.quiet()
		_, open := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		openEvents := w.log.take()
		_, recovery := w.m.OpenRecovery(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
		if (open == nil) != (tc.signIn > tc.recovery) || (recovery == nil) != (tc.recovery > tc.signIn) {
			t.Errorf("limits %+v: Open %v, OpenRecovery %v", tc, open, recovery)
		}
		refused, events, budget := open, openEvents, challenge.SignIn
		if open == nil {
			refused, events, budget = recovery, w.log.take(), challenge.Recovery
		}
		wantOnly(t, refused, challenge.ErrInvalidChallenge)
		if want := (audit.ChallengeRefused{Subject: alice, Class: budget.String(), Reason: audit.ReasonUsed}); len(events) != 1 || events[0] != want {
			t.Errorf("events %+v, want %+v", events, want)
		}
	}
}

// Every limit of every budget, on both sides, and every window at its end.
func TestBudgets_EveryBoundary(t *testing.T) {
	t.Parallel()
	const window = 17 * time.Minute
	budget := func(cfg *challenge.Config, class challenge.Class, b challenge.Budget) {
		*map[challenge.Class]*challenge.Budget{
			challenge.SignIn: &cfg.SignIn, challenge.FederatedSignIn: &cfg.FederatedSignIn,
			challenge.StepUp: &cfg.StepUp, challenge.Recovery: &cfg.Recovery,
		}[class] = b
	}
	// spendNew opens a new challenge of class, so its own count never refuses.
	spendNew := func(w *world, class challenge.Class) error {
		var h challenge.Handoff
		e := challenge.ExpectSignIn()
		switch class {
		case challenge.StepUp:
			h, e = w.start(alice, class), challenge.ExpectStepUp(action, w.of)
		case challenge.Recovery:
			h = w.start(alice, challenge.SignIn)
		default:
			h = w.start(alice, class)
		}
		w.quiet()
		_, err := w.spend(class, h.Token, e)
		return err
	}
	for _, class := range classes {
		for _, limit := range []int{1, 2, 10} {
			t.Run(fmt.Sprintf("%v PerChallenge %d", class, limit), func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, func(c *challenge.Config) {
					b := challenge.Budget{PerChallenge: limit, PerSubject: 100, Window: window}
					if class == challenge.StepUp {
						b.PerSession = 99
					}
					budget(c, class, b)
				})
				h, e := w.begin(alice, class)
				for i := range limit {
					if _, err := w.spend(class, h.Token, e); err != nil {
						t.Fatalf("attempt %d of %d: %v", i+1, limit, err)
					}
				}
				before := w.snapshot(h.Token)
				w.quiet()
				_, err := w.spend(class, h.Token, e)
				w.wantInvalid(err, audit.ReasonUsed)
				if after := w.snapshot(h.Token); after != before {
					t.Error("an exhausted challenge took something")
				}
			})
		}
		limits := []int{1, 2, 100}
		if class == challenge.StepUp {
			limits = []int{2, 100} // PerSession lies below
		}
		for _, limit := range limits {
			t.Run(fmt.Sprintf("%v PerSubject %d", class, limit), func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, func(c *challenge.Config) {
					b := challenge.Budget{PerChallenge: 1, PerSubject: limit, Window: window}
					if class == challenge.StepUp {
						b.PerSession = 1
					}
					budget(c, class, b)
				})
				c := whole(alice, class)
				// All but the last come from elsewhere: for a step-up, from another
				// session.
				w.fill(c, limit-1, window)
				if err := spendNew(w, class); err != nil {
					t.Fatalf("the last of %d: %v", limit, err)
				}
				if class == challenge.StepUp { // or the session is full first
					w.of = other
				}
				ends := start.Add(window)
				w.wantUsed(c, limit)
				w.at(ends.Add(-tick))
				w.wantLocked(spendNew(w, class), alice, class, ends)
				w.wantUsed(c, limit)
				w.at(ends)
				if err := spendNew(w, class); err != nil {
					t.Fatalf("at the end of the window: %v", err)
				}
				if n, next := w.used(c); n != 1 || !next.Equal(ends.Add(window)) {
					t.Errorf("the new window counts %d until %v", n, next)
				}
				if limit > 1 {
					if class == challenge.StepUp {
						w.of = "family-3"
					}
					if err := spendNew(w.at(ends.Add(tick)), class); err != nil {
						t.Errorf("after the end: %v", err)
					}
				}
			})
		}
	}
	for _, limit := range []int{1, 2, 99} {
		t.Run(fmt.Sprintf("PerSession %d", limit), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, func(c *challenge.Config) {
				c.StepUp = challenge.Budget{PerChallenge: 1, PerSubject: 100, PerSession: limit, Window: window}
			})
			c := perSession(alice, session)
			w.fill(c, limit-1, window)
			if err := spendNew(w, challenge.StepUp); err != nil {
				t.Fatalf("the last of %d: %v", limit, err)
			}
			ends := start.Add(window)
			w.at(ends.Add(-tick))
			w.wantLocked(spendNew(w, challenge.StepUp), alice, challenge.StepUp, ends)
			_, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
			w.wantLocked(err, alice, challenge.StepUp, ends)
			w.wantUsed(whole(alice, challenge.StepUp), 1)
			if err := spendNew(w.at(ends), challenge.StepUp); err != nil {
				t.Errorf("at the end of the window: %v", err)
			}
		})
	}
}

func TestWindow_FixedAndPerBudget(t *testing.T) {
	t.Parallel()
	for _, class := range classes {
		w := newWorld(t)
		h, e := w.begin(alice, class)
		inUse, _ := w.used(whole(alice, class))
		for i := range 2 {
			w.at(base.Add(time.Duration(i) * time.Minute))
			if _, err := w.spend(class, h.Token, e); err != nil {
				t.Fatal(err)
			}
		}
		if n, ends := w.used(whole(alice, class)); n != inUse+2 || !ends.Equal(start.Add(budgetOf(class).Window)) {
			t.Errorf("%v: %d attempts until %v, want the window of the first one", class, n, ends)
		}
	}
	// Of two full counters the later end counts: before it nothing can succeed.
	for _, sessionFirst := range []bool{true, false} {
		w := newWorld(t)
		counters := []challenge.Counter{perSession(alice, session), whole(alice, challenge.StepUp)}
		if !sessionFirst {
			counters[0], counters[1] = counters[1], counters[0]
		}
		w.fill(counters[0], chargeOf(counters[0]).Limit, 2*time.Minute)
		w.fill(counters[1], chargeOf(counters[1]).Limit, 3*time.Minute)
		_, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
		w.wantLocked(err, alice, challenge.StepUp, start.Add(3*time.Minute))
	}
}

// RFC 4226 section 7.3: a throttle that counts per challenge lets an attacker
// who holds the password open many and guess in all of them at once.
func TestParallelSignInsCannotExceedSubjectBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	req := w.request(alice, challenge.SignIn)
	var spent, locked atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for range 1000 { // until the budget is full
				h, err := w.m.Start(w.ctx, w.st, req, w.now)
				if err != nil {
					t.Error(err)
					return
				}
				switch _, err = w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now); {
				case err == nil:
					spent.Add(1)
				case errors.Is(err, challenge.ErrLocked):
					locked.Add(1)
					return
				case !errors.Is(err, challenge.ErrInvalidChallenge): // superseded by another start
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	w.wantUsed(whole(alice, challenge.SignIn), signInBudget.PerSubject)
	if int(spent.Load()) != signInBudget.PerSubject || locked.Load() != 64 {
		t.Errorf("%d guesses were allowed, want %d; %d of 64 were locked", spent.Load(), signInBudget.PerSubject, locked.Load())
	}
}

func TestSecondSignInDoesNotResetBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range signInBudget.PerSubject {
		if i == signInBudget.PerSubject/2 {
			if err := w.m.Discard(w.ctx, w.st, alice, w.now); err != nil {
				t.Fatal(err)
			}
		}
		w.open(w.start(alice, challenge.SignIn).Token, challenge.ExpectSignIn())
	}
	h := w.start(alice, challenge.SignIn)
	w.quiet()
	_, err := w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	w.wantLocked(err, alice, challenge.SignIn, start.Add(signInBudget.Window))
	w.open(w.start(bob, challenge.SignIn).Token, challenge.ExpectSignIn())
}

// Whoever controls the account at an identity provider must not close the
// password path.
func TestFederatedHandoffCannotDrainPasswordBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.fillBy(challenge.FederatedSignIn)
	w.open(w.start(alice, challenge.SignIn).Token, challenge.ExpectSignIn())
	w.wantUsed(whole(alice, challenge.SignIn), 1)
}

// fillBy spends the whole subject budget of a class through new challenges.
func (w *world) fillBy(class challenge.Class) {
	w.Helper()
	for range budgetOf(class).PerSubject + 1 {
		of := class
		if class == challenge.Recovery {
			of = challenge.SignIn
		}
		h := w.start(alice, of)
		_, err := w.spend(class, h.Token, challenge.ExpectSignIn())
		if errors.Is(err, challenge.ErrLocked) {
			w.quiet()
			w.wantUsed(whole(alice, class), budgetOf(class).PerSubject)
			return
		}
		if err != nil {
			w.Fatal(err)
		}
	}
	w.Fatalf("the %v budget is never full", class)
}

func TestFullSignInBudgetLeavesRecoveryOpen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.fillBy(challenge.SignIn)
	h := w.start(alice, challenge.SignIn)
	w.openRecovery(h.Token, challenge.ExpectSignIn())
	w = newWorld(t)
	w.fillBy(challenge.Recovery)
	h = w.start(alice, challenge.SignIn)
	w.open(h.Token, challenge.ExpectSignIn())
	w.quiet()
	_, err := w.m.OpenRecovery(w.ctx, w.st, h.Token, challenge.ExpectSignIn(), w.now)
	w.wantLocked(err, alice, challenge.Recovery, start.Add(recoveryBudget.Window))
}

func TestStolenSessionCannotDrainOwnersStepUpBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	stolen := w.oneShot(alice)
	stolen.Session = other
	ofStolen := w.request(alice, challenge.StepUp)
	ofStolen.Session = other
	h := w.startWith(ofStolen)
	for range 2 {
		w.open(h.Token, challenge.ExpectStepUp(action, other))
	}
	for range stepUpBudget.PerSession - 2 {
		if _, err := w.m.SpendOneShot(w.ctx, w.st, stolen, w.now); err != nil {
			t.Fatal(err)
		}
	}
	w.quiet()
	_, err := w.m.SpendOneShot(w.ctx, w.st, stolen, w.now)
	w.wantLocked(err, alice, challenge.StepUp, start.Add(stepUpBudget.Window))
	_, err = w.m.Open(w.ctx, w.st, h.Token, challenge.ExpectStepUp(action, other), w.now)
	w.wantLocked(err, alice, challenge.StepUp, start.Add(stepUpBudget.Window))
	w.wantUsed(whole(alice, challenge.StepUp), stepUpBudget.PerSession)
	for range stepUpBudget.PerSubject - stepUpBudget.PerSession { // the owner's session
		if _, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnusedBudgetRefused(t *testing.T) {
	t.Parallel()
	unused := map[challenge.Class]func(*challenge.Config){
		challenge.SignIn:          func(c *challenge.Config) { c.SignIn = challenge.Unused() },
		challenge.FederatedSignIn: func(c *challenge.Config) { c.FederatedSignIn = challenge.Unused() },
		challenge.StepUp:          func(c *challenge.Config) { c.StepUp = challenge.Unused() },
		challenge.Recovery:        func(c *challenge.Config) { c.Recovery = challenge.Unused() },
	}
	for class, edit := range unused {
		t.Run(class.String(), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h, e := w.begin(alice, class) // by a release that uses the class
			ofSignIn := w.start(bob, challenge.SignIn)
			before := w.snapshot(h.Token)
			cfg := w.cfg
			edit(&cfg)
			w.m = newManager(t, cfg)
			w.quiet()
			switch class {
			case challenge.Recovery:
				_, err := w.m.OpenRecovery(w.ctx, w.st, ofSignIn.Token, challenge.ExpectSignIn(), w.now)
				w.wantUntouched(err)
				_, err = w.m.OpenRecovery(w.ctx, w.st, h.Token, e, w.now)
				w.wantUntouched(err)
			case challenge.StepUp:
				_, err := w.m.SpendOneShot(w.ctx, w.st, w.oneShot(alice), w.now)
				w.wantUntouched(err)
				fallthrough
			default:
				_, err := w.m.Start(w.ctx, w.st, w.request(alice, class), w.now)
				w.wantUntouched(err)
				_, err = w.m.Open(w.ctx, w.st, h.Token, e, w.now)
				w.wantInvalid(err, audit.ReasonInput)
				_, err = w.m.OpenRecovery(w.ctx, w.st, h.Token, e, w.now)
				w.wantInvalid(err, audit.ReasonInput)
			}
			_, err := w.m.Peek(w.ctx, w.st, h.Token, e, w.now)
			w.wantInvalid(err, audit.ReasonInput)
			if after := w.snapshot(h.Token); after != before {
				t.Error("something was spent")
			}
		})
	}
}
