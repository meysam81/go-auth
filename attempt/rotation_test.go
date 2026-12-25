package attempt_test

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// instance is a guard that one deployment of a rotation runs.
func (r *guardRig) instance(t *testing.T, ring *keyring.Ring) *attempt.PasswordGuard {
	t.Helper()
	return newGuard(t, passwordConfig(ring, r.log))
}

func (r *guardRig) beginOn(t *testing.T, g *attempt.PasswordGuard, i int, now time.Time) attempt.Decision {
	t.Helper()
	gate, err := g.Begin(t.Context(), r.store, r.store, who, source(i), now)
	if err != nil {
		t.Fatal(err)
	}
	return gate.Decision
}

// The attack: wait for the change of keys, and find the step-up of an account
// gone with the old one.
func TestBegin_MarkFollowsKeyPromotion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		between bool // an attempt while both keys are in the ring
		want    attempt.Decision
	}{
		{"with an attempt under both keys", true, attempt.Ceiling},
		// Removing a ring key orphans the marks still under it.
		{"without one", false, attempt.Proceed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			phase1 := r.instance(t, r.rings.phase1)
			for i := range 11 {
				r.beginOn(t, phase1, i, future)
			}
			if tc.between {
				if d := r.beginOn(t, r.instance(t, r.rings.phase2), 20, future); d != attempt.Ceiling {
					t.Errorf("after the promotion: decision %d, want Ceiling", d)
				}
			}
			if d := r.beginOn(t, r.instance(t, r.rings.after), 21, future); d != tc.want {
				t.Errorf("after the old key is gone: decision %d, want %d", d, tc.want)
			}
		})
	}
}

func TestBegin_MarkSurvivesRollback(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	phase2 := r.instance(t, r.rings.phase2)
	for i := range 11 {
		r.beginOn(t, phase2, i, future)
	}
	if d := r.beginOn(t, r.instance(t, r.rings.phase1), 20, future); d != attempt.Ceiling {
		t.Errorf("after the rollback: decision %d, want Ceiling", d)
	}
}

// While a ring key is promoted, instances with either active key count one
// identifier under two keys. A completed step-up frees it on all of them: with
// the count under the other key left above the ceiling, the next attempt there
// would mark the identifier again, for every instance.
func TestLift_DuringKeyPromotionStaysLifted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		liftOnNext bool // the step-up completes on an instance with the new active key
	}{
		{"lifted under the new key", true},
		{"lifted under the old key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			lifter, other := r.instance(t, r.rings.phase1), r.instance(t, r.rings.phase2)
			if tc.liftOnNext {
				lifter, other = other, lifter
			}
			both := map[string]*attempt.PasswordGuard{"the lifting instance": lifter, "the other instance": other}
			for name, g := range both {
				for range 5 { // the pair of the owner's network is used up
					r.beginOn(t, g, 0, future)
				}
				for i := range 6 { // and the identifier is one above the ceiling
					r.beginOn(t, g, 1+i, future)
				}
				if d := r.beginOn(t, g, 0, future); d != attempt.Blocked {
					t.Fatalf("%s before the lift: decision %d, want Blocked", name, d)
				}
			}
			if err := lifter.Lift(t.Context(), r.store, r.store, who, source(0)); err != nil {
				t.Fatal(err)
			}
			for name, g := range both {
				if d := r.beginOn(t, g, 0, future); d != attempt.Proceed {
					t.Errorf("%s after a completed Lift: decision %d, want Proceed", name, d)
				}
			}
		})
	}
}

// A promoted key makes new counter keys. While instances with either active key
// run, a client has two budgets and never more; afterwards it has one.
func TestGuard_PromotionResetsEachBudgetOnce(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	limit := attempt.Limit{Max: 5, Window: time.Hour}
	type deployment struct {
		guard   *attempt.PasswordGuard
		limiter *attempt.Limiter
	}
	deploy := func(ring *keyring.Ring) deployment {
		return deployment{r.instance(t, ring), newLimiter(t, attempt.Config{Ring: ring, Audit: audit.Discard(), Name: "mail", Limit: limit})}
	}
	passed := func(store *probeStore, running ...deployment) (guard, limiter int) {
		for i := range 60 {
			d := running[i%len(running)]
			gate, err := d.guard.Begin(t.Context(), store, store, who, four, future)
			if err != nil {
				t.Fatal(err)
			}
			if gate.Decision != attempt.Blocked {
				guard++
			}
			switch _, err := d.limiter.Hit(t.Context(), store, keyOf(t, d.limiter, who), future); {
			case err == nil:
				limiter++
			case !errors.Is(err, attempt.ErrExceeded):
				t.Fatal(err)
			}
		}
		return guard, limiter
	}
	one, two := deploy(r.rings.phase1), deploy(r.rings.phase2)
	if g, l := passed(r.store, one); g != 5 || l != 5 {
		t.Errorf("before the promotion %d and %d passed, want 5 of each", g, l)
	}
	if g, l := passed(r.store, one, two); g != 5 || l != 5 {
		t.Errorf("during the promotion %d and %d more passed, want 5 of each", g, l)
	}
	if g, l := passed(r.store, two, deploy(r.rings.phase2)); g != 0 || l != 0 {
		t.Errorf("after the promotion %d and %d more passed, want none", g, l)
	}
	if g, l := passed(&probeStore{}, two, deploy(r.rings.phase2)); g != 5 || l != 5 {
		t.Errorf("two instances on one ring passed %d and %d, want 5 of each", g, l)
	}
}

// A Lift that cannot reset a count under one of the ring keys says so and stops.
// A swallowed fault would leave that count above the ceiling, and the next
// attempt on an instance with that key active would mark the identifier again.
func TestLift_FaultUnderAnyRingKeyIsReported(t *testing.T) {
	t.Parallel()
	for i, step := range []string{
		"Unmark",
		"the identifier, active key", "the identifier, other key",
		"the pair, active key", "the pair, other key",
	} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			g := r.instance(t, r.rings.phase1)
			r.store.fail = failCall(i, errStore)
			if err := g.Lift(t.Context(), r.store, r.store, who, four); !errors.Is(err, errStore) {
				t.Errorf("error = %v, want %v", err, errStore)
			}
			if made := r.store.made(); len(made) != i+1 {
				t.Errorf("%d store calls, want %d: nothing follows the first failure", len(made), i+1)
			}
		})
	}
}

// The attack: a budget that anyone can spend or reset, one for mail say, shares
// its name and so its rows with the sign-in guard. Anonymous requests would then
// mark an account, and a Reset would refill the guessing budget.
func TestLimiterAndGuard_EqualNamesGiveDifferentKeys(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	guard := func(name string) *attempt.PasswordGuard {
		cfg := passwordConfig(r.rings.old, r.log)
		cfg.Name = name
		return newGuard(t, cfg)
	}
	// written returns the keys that do writes or reads.
	written := func(do func(store *probeStore) error) map[string]bool {
		store := &probeStore{}
		if err := do(store); err != nil {
			t.Fatal(err)
		}
		keys := make(map[string]bool)
		for _, c := range store.made() {
			for _, key := range c.keys {
				keys[key] = true
			}
		}
		return keys
	}
	sets := make(map[string]map[string]bool)
	for _, name := range []string{"a", "a.pair", "a.pair.ident"} {
		g := guard(name)
		sets["guard "+name] = written(func(store *probeStore) error {
			_, err := g.Begin(t.Context(), store, store, who, six, future)
			return err
		})
		l := newLimiter(t, attempt.Config{Ring: r.rings.old, Audit: r.log, Name: name, Limit: attempt.Limit{Max: 9, Window: time.Hour}})
		sets["limiter "+name] = written(func(store *probeStore) error {
			narrow, wide := attempt.Network(six).Strings()
			for _, parts := range [][]string{{who, narrow}, {who}, {narrow}, {wide}} {
				if _, err := l.Hit(t.Context(), store, keyOf(t, l, parts...), future); err != nil {
					return err
				}
			}
			return nil
		})
	}
	owner := make(map[string]string)
	for name, keys := range sets {
		if len(keys) != 4 {
			t.Errorf("%s used %d keys, want 4", name, len(keys))
		}
		for key := range keys {
			if other, ok := owner[key]; ok {
				t.Errorf("%s and %s share a key", name, other)
			}
			owner[key] = name
		}
	}

	r.begin(t, who, four, future)
	namesake := newLimiter(t, attempt.Config{Ring: r.rings.old, Audit: r.log, Name: "sign-in", Limit: attempt.Limit{Max: 9, Window: time.Hour}})
	narrow, _ := attempt.Network(four).Strings()
	for _, parts := range [][]string{{who}, {who, narrow}} {
		if err := namesake.Reset(t.Context(), r.store, keyOf(t, namesake, parts...)); err != nil {
			t.Fatal(err)
		}
	}
	r.requireSpent(t, "after a limiter of the same name reset its keys", r.keysOf(four), counts{pair: 1, ident: 1})
}
