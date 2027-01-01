package attempt_test

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

// guardKeys are the store keys of one identifier and one client.
type guardKeys struct{ pair, ident, narrow, wide string }

func (r *guardRig) keysOf(client netip.Addr) guardKeys {
	narrow, wide := attempt.Network(client).Strings()
	return guardKeys{
		pair: r.keyOf("pair", who, narrow), ident: r.keyOf("ident", who),
		narrow: r.keyOf("narrow", narrow), wide: r.keyOf("wide", wide),
	}
}

// counts are what the four budgets of k have spent at future.
type counts struct{ pair, ident, narrow, wide int }

func (r *guardRig) requireSpent(t *testing.T, why string, k guardKeys, want counts) {
	t.Helper()
	got := counts{r.spent(t, k.pair, future), r.spent(t, k.ident, future), r.spent(t, k.narrow, future), r.spent(t, k.wide, future)}
	if got != want {
		t.Errorf("%s: spent %+v, want %+v", why, got, want)
	}
}

func (r *guardRig) markIt(t *testing.T, key string) {
	t.Helper()
	if err := r.store.MemoryStore.Mark(t.Context(), key, past); err != nil {
		t.Fatal(err)
	}
}

func TestChargeSources_HitsBothNetworks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		client netip.Addr
		want   counts
	}{{six, counts{narrow: 1, wide: 1}}, {four, counts{narrow: 1}}} {
		r := newGuardRig(t)
		if err := r.ChargeSources(t.Context(), r.store, tc.client, attempt.Proceed, false, future); err != nil {
			t.Fatal(err)
		}
		r.requireSpent(t, tc.client.String(), r.keysOf(tc.client), tc.want)
		made := r.store.made()
		if len(made) != tc.want.narrow+tc.want.wide {
			t.Errorf("%v: store calls = %+v", tc.client, made)
		}
		for _, c := range made {
			if !c.now.Equal(future) {
				t.Errorf("%v: a hit at %v, want the caller's now", tc.client, c.now)
			}
		}
	}
}

func TestChargeSources_PastMaxIsNotAnError(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for range 20 { // narrow allows 8, wide 12
		if err := r.ChargeSources(t.Context(), r.store, six, attempt.Friction, false, future); err != nil {
			t.Fatal(err)
		}
	}
	r.requireSpent(t, "twenty charges", r.keysOf(six), counts{narrow: 20, wide: 20})
}

// settled is a decision with an outcome, and whether ChargeSources takes them.
type settled struct {
	d       attempt.Decision
	matched bool
	ok      bool
	event   string
}

func settledTable() []settled {
	return []settled{
		{attempt.DecisionUnset, false, false, ""},
		{attempt.DecisionUnset, true, false, ""},
		{attempt.Proceed, false, true, "proceed"},
		{attempt.Proceed, true, true, "proceed"},
		{attempt.Friction, false, true, "friction"},
		{attempt.Friction, true, true, "friction"},
		{attempt.Ceiling, false, true, "ceiling"},
		{attempt.Ceiling, true, true, "ceiling"},
		{attempt.Closed, false, true, "closed"},
		{attempt.Closed, true, false, ""},
		{attempt.Blocked, false, false, ""},
		{attempt.Blocked, true, false, ""},
		{attempt.Decision(200), false, false, ""},
		{attempt.Decision(200), true, false, ""},
	}
}

// The password matched and the application refused the attempt as a mismatch, because of its
// own account checks. A count that differs from that of a mismatch would say so to whoever
// reads their budget (CWE-204), and the event says what the answer does not.
func TestChargeSources_RefusedMatchCountsAsAMismatch_CWE204(t *testing.T) {
	t.Parallel()
	for d, event := range map[attempt.Decision]string{attempt.Proceed: "proceed", attempt.Friction: "friction"} {
		for _, client := range []netip.Addr{six, four} {
			var made [2][]call
			for i, matched := range []bool{false, true} {
				r := newGuardRig(t)
				if err := r.ChargeSources(t.Context(), r.store, client, d, matched, future); err != nil {
					t.Fatalf("%s, matched %t: %v", event, matched, err)
				}
				want := counts{narrow: 1}
				if client == six {
					want.wide = 1
				}
				r.requireSpent(t, event, r.keysOf(client), want)
				r.log.want(t, event, audit.PasswordRefused{Decision: event, Matched: matched})
				made[i] = r.store.made()
			}
			if len(made[0]) != len(made[1]) {
				t.Errorf("%s: a mismatch makes %d store calls, a refused match %d", event, len(made[0]), len(made[1]))
			}
		}
	}
}

func TestChargeSources_Refusals(t *testing.T) {
	t.Parallel()
	for _, tc := range settledTable() {
		r := newGuardRig(t)
		what := fmt.Sprintf("decision %d, matched %v", tc.d, tc.matched)
		err := r.ChargeSources(t.Context(), r.store, four, tc.d, tc.matched, future)
		if tc.ok {
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			continue
		}
		requirePlain(t, what, err)
		if calls := r.store.made(); len(calls) != 0 {
			t.Errorf("%s: the store was called: %+v", what, calls)
		}
		r.log.want(t, what)
	}
	r := newGuardRig(t)
	err := r.ChargeSources(t.Context(), r.store, netip.Addr{}, attempt.Proceed, false, future)
	requirePlain(t, "an invalid client", err)
	requireNames(t, err, "client address")
	requirePlain(t, "no store", r.ChargeSources(t.Context(), nil, four, attempt.Proceed, false, future))
	if calls := r.store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
	r.log.want(t, "refused arguments")
}

// The attack: disconnect, or overload the store, right after a guess, so that
// neither the count nor the event of it is left.
func TestChargeSources_FailedHitStillRecords(t *testing.T) {
	t.Parallel()
	closed := attempt.Count{N: 1, ResetAt: future}
	for _, tc := range []struct {
		name   string
		fail   func(int, call) error
		answer func(int, call, attempt.Count) attempt.Count
		want   counts
	}{
		{"narrow fails", failCall(0, errStore), nil, counts{wide: 1}},
		{"wide fails", failCall(1, errStore), nil, counts{narrow: 1}},
		{"both fail", func(int, call) error { return errStore }, nil, counts{}},
		{"a store error that wraps ErrExceeded", failCall(0, fmt.Errorf("row 7: %w", attempt.ErrExceeded)), nil, counts{wide: 1}},
		{"narrow answers a closed window", nil, func(i int, _ call, got attempt.Count) attempt.Count {
			if i == 0 {
				return closed
			}
			return got
		}, counts{narrow: 1, wide: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			r.store.fail, r.store.answer = tc.fail, tc.answer
			requirePlain(t, "ChargeSources", r.ChargeSources(t.Context(), r.store, six, attempt.Proceed, false, future))
			if n := len(r.store.made()); n != 2 {
				t.Errorf("%d hits were tried, want 2", n)
			}
			r.requireSpent(t, "after the fault", r.keysOf(six), tc.want)
			r.log.want(t, "ChargeSources", audit.PasswordRefused{Decision: "proceed"})
		})
	}
}

func TestChargeSources_UnrecordedEventStillCharges(t *testing.T) {
	t.Parallel()
	for _, tc := range settledTable() {
		if !tc.ok {
			continue
		}
		for _, before := range []int{0, 30} {
			t.Run(fmt.Sprintf("decision %d matched %v after %d", tc.d, tc.matched, before), func(t *testing.T) {
				t.Parallel()
				r := newGuardRig(t)
				k := r.keysOf(six)
				r.fill(t, k.narrow, before, future.Add(time.Hour))
				r.fill(t, k.wide, before, future.Add(time.Hour))
				r.log.setFail(errSink)
				err := r.ChargeSources(t.Context(), r.store, six, tc.d, tc.matched, future)
				if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, attempt.ErrExceeded) {
					t.Errorf("error = %v, want audit.ErrNotRecorded and no ErrExceeded", err)
				}
				r.requireSpent(t, "without its event", k, counts{narrow: before + 1, wide: before + 1})
			})
		}
	}
	r := newGuardRig(t)
	r.log.setFail(errSink)
	r.store.fail = failCall(0, errStore)
	err := r.ChargeSources(t.Context(), r.store, six, attempt.Proceed, false, future)
	if !errors.Is(err, errStore) || !errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("a failed hit and a lost event: error = %v, want both", err)
	}
}

func TestSucceeded_ResetsPairAndIdentifierOnly(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for range 2 {
		r.refused(t, who, six, future)
		r.refused(t, who, four, future)
	}
	r.requireSpent(t, "before", r.keysOf(six), counts{pair: 2, ident: 4, narrow: 2, wide: 2})
	if err := r.Succeeded(t.Context(), r.store, who, six); err != nil {
		t.Fatal(err)
	}
	r.requireSpent(t, "the pair that signed in", r.keysOf(six), counts{narrow: 2, wide: 2})
	r.requireSpent(t, "another pair", r.keysOf(four), counts{pair: 2, narrow: 2})
}

// The attack: someone who has the password signs in past the ceiling, and the
// step-up of the account is gone.
func TestSucceeded_NeverLiftsAMark(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	r.pastTheCeiling(t, future)
	if err := r.Succeeded(t.Context(), r.store, who, source(0)); err != nil {
		t.Fatal(err)
	}
	if !r.isMarked(t, r.keyOf("ident", who)) {
		t.Error("the mark is gone")
	}
	requireGate(t, "the next attempt", r.begin(t, who, source(0), future), attempt.Ceiling, time.Time{})
	if n := r.spent(t, r.keyOf("ident", who), future); n != 1 {
		t.Errorf("the identifier counts %d after the success and one attempt, want 1", n)
	}
}

func TestSucceeded_FailureResetsNoFurther(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sink error
		call int // the store call that fails, -1 for none
		want counts
		is   error
	}{
		{"the logger", errSink, -1, counts{pair: 2, ident: 2}, audit.ErrNotRecorded},
		{"the first reset", nil, 0, counts{pair: 2, ident: 2}, errStore},
		{"the second reset", nil, 1, counts{ident: 2}, errStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			k := r.keysOf(four)
			r.fill(t, k.pair, 2, future.Add(time.Hour))
			r.fill(t, k.ident, 2, future.Add(time.Hour))
			r.log.setFail(tc.sink)
			r.store.fail = failCall(tc.call, errStore)
			if err := r.Succeeded(t.Context(), r.store, who, four); !errors.Is(err, tc.is) {
				t.Errorf("error = %v, want %v", err, tc.is)
			}
			r.requireSpent(t, "after the failure", k, tc.want)
			r.store.forget()
			r.log.setFail(nil)
			if err := r.Succeeded(t.Context(), r.store, who, four); err != nil {
				t.Fatalf("a repeat: %v", err)
			}
			r.requireSpent(t, "after a repeat", k, counts{})
		})
	}
}

func TestLift_AfterStepUp(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	r.pastTheCeiling(t, future)
	if err := r.Lift(t.Context(), r.store, r.store, who, source(0)); err != nil {
		t.Fatal(err)
	}
	requireGate(t, "the next attempt", r.begin(t, who, source(0), future), attempt.Proceed, time.Time{})
	r.requireSpent(t, "after it", r.keysOf(source(0)), counts{pair: 1, ident: 1})
}

func TestLift_RemovesMarksOfEveryKey(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	rs := r.rings
	guards := map[string]*attempt.PasswordGuard{
		"old": newGuard(t, passwordConfig(rs.old, r.log)), "phase1": newGuard(t, passwordConfig(rs.phase1, r.log)),
		"phase2": newGuard(t, passwordConfig(rs.phase2, r.log)), "after": newGuard(t, passwordConfig(rs.after, r.log)),
	}
	idents := []string{r.keyOf("ident", who), refKey(rs.k2, "k2", "attempt.guard.sign-in.ident", who)}
	for _, key := range idents {
		r.markIt(t, key)
	}
	for name, g := range guards {
		gate, err := g.Begin(t.Context(), r.store, r.store, who, four, past)
		if err != nil || gate.Decision != attempt.Ceiling {
			t.Fatalf("%s: Begin = %+v, %v, want Ceiling before the lift", name, gate, err)
		}
	}
	r.store.forget()
	if err := guards["phase2"].Lift(t.Context(), r.store, r.store, who, four); err != nil {
		t.Fatal(err)
	}
	unmarks := 0
	for _, c := range r.store.made() {
		if c.method == "Unmark" {
			unmarks++
		}
	}
	if unmarks != 1 {
		t.Errorf("Lift called Unmark %d times, want once with every key", unmarks)
	}
	for name, g := range guards {
		gate, err := g.Begin(t.Context(), r.store, r.store, who, four, future)
		if err != nil || gate.Decision != attempt.Proceed {
			t.Errorf("%s: Begin = %+v, %v, want Proceed after the lift", name, gate, err)
		}
	}
}

// A lift that stops half way leaves the step-up in place, or can be made again.
func TestLift_PartialFailureKeepsStepUpOrRetries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		sink   error
		call   int // the store call that fails, -1 for none
		marked bool
		want   counts
		is     error
	}{
		{"the logger", errSink, -1, true, counts{pair: 2, ident: 2}, audit.ErrNotRecorded},
		{"Unmark", nil, 0, true, counts{pair: 2, ident: 2}, errStore},
		{"the first reset", nil, 1, false, counts{pair: 2, ident: 2}, errStore},
		{"the second reset", nil, 2, false, counts{pair: 2}, errStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			k := r.keysOf(four)
			r.fill(t, k.pair, 2, future.Add(time.Hour))
			r.fill(t, k.ident, 2, future.Add(time.Hour))
			r.markIt(t, k.ident)
			r.log.setFail(tc.sink)
			r.store.fail = failCall(tc.call, errStore)
			err := r.Lift(t.Context(), r.store, r.store, who, four)
			if !errors.Is(err, tc.is) || errors.Is(err, attempt.ErrExceeded) {
				t.Errorf("error = %v, want %v", err, tc.is)
			}
			r.requireSpent(t, "after the failure", k, tc.want)
			if marked := r.isMarked(t, k.ident); marked != tc.marked {
				t.Errorf("marked = %v, want %v", marked, tc.marked)
			}
			r.store.forget()
			r.log.setFail(nil)
			if tc.marked {
				requireGate(t, "before a repeat", r.begin(t, who, four, future), attempt.Ceiling, time.Time{})
			}
			if err := r.Lift(t.Context(), r.store, r.store, who, four); err != nil {
				t.Fatalf("a repeat: %v", err)
			}
			r.requireSpent(t, "after a repeat", k, counts{})
			requireGate(t, "after a repeat", r.begin(t, who, four, future), attempt.Proceed, time.Time{})
		})
	}
}

// An operator who unlocks an account has no client address.
func TestLift_InvalidClientKeepsPair(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	k := r.keysOf(four)
	r.fill(t, k.pair, 2, future.Add(time.Hour))
	r.fill(t, k.ident, 2, future.Add(time.Hour))
	r.markIt(t, k.ident)
	if err := r.Lift(t.Context(), r.store, r.store, who, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if r.isMarked(t, k.ident) {
		t.Error("the mark stands")
	}
	r.requireSpent(t, "after an operator's lift", k, counts{pair: 2})
}

// The attack: complete a step-up of an own account to refill the budget that
// was spent on others.
func TestLift_NeverResetsASource(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	for range 3 {
		r.refused(t, who, six, future)
	}
	if err := r.Lift(t.Context(), r.store, r.store, who, six); err != nil {
		t.Fatal(err)
	}
	r.requireSpent(t, "after a lift", r.keysOf(six), counts{narrow: 3, wide: 3})
}

func TestSettle_RefusesWithoutTouchingStorage(t *testing.T) {
	t.Parallel()
	r := newGuardRig(t)
	ctx := t.Context()
	for name, err := range map[string]error{
		"Succeeded without an identifier": r.Succeeded(ctx, r.store, "", four),
		"Succeeded without a client":      r.Succeeded(ctx, r.store, who, netip.Addr{}),
		"Succeeded without a store":       r.Succeeded(ctx, nil, who, four),
		"Lift without an identifier":      r.Lift(ctx, r.store, r.store, "", four),
		"Lift without a counter":          r.Lift(ctx, nil, r.store, who, four),
		"Lift without marks":              r.Lift(ctx, r.store, nil, who, four),
	} {
		requirePlain(t, name, err)
		_, missing, _ := strings.Cut(name, "without ")
		requireNames(t, err, map[string]string{
			"an identifier": "identifier", "a client": "client", "a store": "store", "a counter": "store", "marks": "store",
		}[missing])
	}
	if calls := r.store.made(); len(calls) != 0 {
		t.Errorf("the store was called: %+v", calls)
	}
	r.log.want(t, "refused arguments")
}
