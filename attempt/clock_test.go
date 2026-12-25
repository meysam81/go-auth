package attempt_test

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

// setBack are the clocks of an instance whose clock is behind, or was set back.
func setBack(now time.Time) []time.Time {
	return []time.Time{now.Add(-time.Second), now.Add(-time.Hour), now.AddDate(-10, 0, 0)}
}

// A caller that forgot its clock opens windows at the zero instant, which are
// closed for every real one: nothing would ever be counted (CWE-307).
func TestZeroNow_RefusedBeforeStorage(t *testing.T) {
	t.Parallel()
	l, g := newRig(t, attempt.Limit{Max: 1, Window: time.Hour}), newGuardRig(t)
	ctx := t.Context()
	hit, hitErr := l.Hit(ctx, l.store, l.key, time.Time{})
	peek, peekErr := l.Peek(ctx, l.store, l.key, time.Time{})
	gate, beginErr := g.Begin(ctx, g.store, g.store, who, four, time.Time{})
	for method, err := range map[string]error{
		"Limiter.Hit": hitErr, "Limiter.Peek": peekErr, "Begin": beginErr,
		"ChargeSources": g.ChargeSources(ctx, g.store, four, attempt.Proceed, false, time.Time{}),
		// The zero instant in another location is the same instant.
		"ChargeSources, elsewhere": g.ChargeSources(ctx, g.store, four, attempt.Proceed, false, time.Time{}.In(time.FixedZone("+01", 3600))),
	} {
		requirePlain(t, method, err)
	}
	if hit != (attempt.Count{}) || peek != (attempt.Count{}) || gate != (attempt.Gate{}) {
		t.Errorf("answers beside the errors = %+v, %+v, %+v, want zero values", hit, peek, gate)
	}
	if calls := append(l.store.made(), g.store.made()...); len(calls) != 0 {
		t.Errorf("a store was called: %+v", calls)
	}
	l.log.want(t, "Limiter")
	g.log.want(t, "PasswordGuard")
}

// The attack: wait for, or cause, a clock that is set back, and find the budget
// whole again (CWE-307).
func TestLimiter_ClockGoesBackKeepsTheWindow(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	if _, err := r.Hit(t.Context(), r.store, r.key, future); err != nil {
		t.Fatal(err)
	}
	closes := future.Add(time.Hour)
	for i, now := range setBack(future) {
		peeked, err := r.Peek(t.Context(), r.store, r.key, now)
		if !errors.Is(err, attempt.ErrExceeded) || !peeked.ResetAt.Equal(closes) {
			t.Errorf("Peek at %v = %+v, %v, want ErrExceeded and the same close", now, peeked, err)
		}
		got, err := r.Hit(t.Context(), r.store, r.key, now)
		if want := (attempt.Count{N: i + 2, ResetAt: closes}); !errors.Is(err, attempt.ErrExceeded) || got != want {
			t.Errorf("Hit at %v = %+v, %v, want ErrExceeded and %+v", now, got, err, want)
		}
	}
}

func TestBegin_ClockGoesBackStaysBlocked(t *testing.T) {
	t.Parallel()
	closes := future.Add(time.Hour)
	k := func(r *guardRig) guardKeys { return r.keysOf(six) }
	for name, fill := range map[string]func(t *testing.T, r *guardRig){
		"pair":   func(t *testing.T, r *guardRig) { t.Helper(); r.fill(t, k(r).pair, 5, closes) },
		"narrow": func(t *testing.T, r *guardRig) { t.Helper(); r.fill(t, k(r).narrow, 8, closes) },
		"wide":   func(t *testing.T, r *guardRig) { t.Helper(); r.fill(t, k(r).wide, 12, closes) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			fill(t, r)
			for _, now := range append(setBack(future), future) {
				requireGate(t, now.String(), r.begin(t, who, six, now), attempt.Blocked, closes)
			}
		})
	}
	t.Run("identifier", func(t *testing.T) {
		t.Parallel()
		r := newGuardRig(t)
		r.fill(t, r.keyOf("ident", who), 5, closes)
		last := attempt.Proceed
		for i := range 21 {
			now := setBack(future)[i%3]
			gate := r.begin(t, who, source(i), now)
			if gate.Decision < last || gate.Decision == attempt.Blocked {
				t.Errorf("attempt %d at %v fell from decision %d to %d", i, now, last, gate.Decision)
			}
			last = gate.Decision
		}
		if last != attempt.Closed {
			t.Errorf("the last decision = %d, want Closed", last)
		}
	})
}

// Two instances share a store and disagree on the time by two minutes. The one
// that runs ahead closes the window early, by the skew and once: the other joins
// the window it opened.
func TestBegin_ClocksDisagree(t *testing.T) {
	t.Parallel()
	const skew, window, step = 2 * time.Minute, 15 * time.Minute, 10 * time.Second
	for _, tc := range []struct {
		name      string
		fastFirst bool
		closes    time.Duration // of the first window
		second    time.Duration // the close of the second
	}{
		{name: "the slow clock opens", closes: window, second: 2 * window},
		{name: "the fast clock opens", fastFirst: true, closes: skew + window, second: skew + 2*window},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t, func(c *attempt.PasswordConfig) { c.Identifier.Stop = attempt.NoStop })
			fast := newGuard(t, func() attempt.PasswordConfig {
				cfg := passwordConfig(r.rings.old, r.log)
				cfg.Identifier.Stop = attempt.NoStop
				return cfg
			}())
			pair := r.keysOf(four).pair
			var closes []time.Duration // of the pair's windows, as they were opened
			r.store.answer = func(_ int, c call, got attempt.Count) attempt.Count {
				if at := got.ResetAt.Sub(future); c.keys[0] == pair && (len(closes) == 0 || closes[len(closes)-1] != at) {
					closes = append(closes, at)
				}
				return got
			}
			passed, reopened := 0, false
			// Until the fast clock reaches the second close.
			for i := 0; time.Duration(i)*step+skew < tc.second; i++ {
				now, g := future.Add(time.Duration(i)*step), r.PasswordGuard
				if (i%2 == 0) == tc.fastFirst {
					now, g = now.Add(skew), fast
				}
				if !reopened && !now.Before(future.Add(tc.closes)) {
					reopened = true
					if passed > 5 {
						t.Errorf("%d attempts passed before the first close, want at most 5", passed)
					}
				}
				gate, err := g.Begin(t.Context(), r.store, r.store, who, four, now)
				if err != nil {
					t.Fatal(err)
				}
				if gate.Decision != attempt.Blocked {
					passed++
				}
			}
			if !reopened || passed != 10 {
				t.Errorf("%d attempts passed in two windows, want 10", passed)
			}
			if len(closes) != 2 || closes[0] != tc.closes || closes[1] < tc.second-skew || closes[1] > tc.second+step {
				t.Errorf("the windows closed at %v, want two: %v and about %v", closes, tc.closes, tc.second)
			}
		})
	}
}

// RetryAt is exact: a client that comes back when it was told to is let in, and
// not a moment before.
func TestBegin_WindowEndsAtItsClose(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	var gate attempt.Gate
	for range 6 {
		gate = r.begin(t, who, four, future)
	}
	requireGate(t, "the sixth attempt", gate, attempt.Blocked, future.Add(15*time.Minute))
	requireGate(t, "one microsecond before RetryAt", r.begin(t, who, four, gate.RetryAt.Add(-time.Microsecond)), attempt.Blocked, gate.RetryAt)
	requireGate(t, "at RetryAt", r.begin(t, who, four, gate.RetryAt), attempt.Proceed, time.Time{})
	r.log.want(t, "two blocked attempts",
		audit.AttemptsExceeded{Budget: "sign-in", Scope: "pair", Decision: "blocked"},
		audit.AttemptsExceeded{Budget: "sign-in", Scope: "pair", Decision: "blocked"})
}
