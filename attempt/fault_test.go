package attempt_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// decisionFor is the decision of an unblocked attempt with the thresholds of
// passwordConfig, written out from the contract.
func decisionFor(n int, marked bool) attempt.Decision {
	switch {
	case n > 20:
		return attempt.Closed
	case marked || n > 10:
		return attempt.Ceiling
	case n > 6:
		return attempt.Friction
	}
	return attempt.Proceed
}

// The attack: overload the store, and let the sign-in go on without a budget
// (CWE-636). Every store call in turn fails, or answers nonsense.
func TestBegin_EveryErrorGivesZeroGate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		client netip.Addr
		held   int // hits on the identifier before
		calls  int
	}{
		{"IPv4 below the ceiling", four, 2, 4},
		{"IPv6 below the ceiling", six, 2, 5},
		{"IPv4 past the ceiling", four, 10, 5},
		{"IPv6 past the ceiling", six, 10, 6},
	} {
		prepared := func(t *testing.T) *guardRig {
			t.Helper()
			r := newGuardRig(t)
			r.fill(t, r.keyOf("ident", who), tc.held, future.Add(time.Hour))
			return r
		}
		// refused makes one attempt with a broken store, then one with the store
		// repaired, which must answer as counted.
		refused := func(t *testing.T, r *guardRig) error {
			t.Helper()
			gate, err := r.Begin(t.Context(), r.store, r.store, who, tc.client, future)
			requirePlain(t, "Begin", err)
			if gate != (attempt.Gate{}) {
				t.Errorf("Gate beside the error = %+v, want the zero Gate", gate)
			}
			r.log.want(t, "a failed attempt")
			r.store.forget()
			ident := r.keyOf("ident", who)
			marked, next := r.isMarked(t, ident), r.spent(t, ident, future)+1
			requireGate(t, "the attempt after it", r.begin(t, who, tc.client, future), decisionFor(next, marked), time.Time{})
			return err
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			whole := prepared(t)
			whole.begin(t, who, tc.client, future)
			made := whole.store.made()
			if len(made) != tc.calls {
				t.Fatalf("Begin made %d store calls, want %d: %+v", len(made), tc.calls, made)
			}
			for i, c := range made {
				t.Run(fmt.Sprintf("call %d, %s, fails", i, c.method), func(t *testing.T) {
					t.Parallel()
					r := prepared(t)
					r.store.fail = failCall(i, errStore)
					if err := refused(t, r); !errors.Is(err, errStore) {
						t.Errorf("error = %v, want one that wraps the store's own", err)
					}
				})
				if c.method != "Hit" && c.method != "Peek" {
					continue
				}
				for name, nonsense := range map[string]attempt.Count{
					"no hit beside a close": {ResetAt: future.Add(time.Hour)},
					"a closed window":       {N: 1, ResetAt: future},
					"hits without a close":  {N: 1},
				} {
					t.Run(fmt.Sprintf("call %d, %s, answers %s", i, c.method, name), func(t *testing.T) {
						t.Parallel()
						r := prepared(t)
						r.store.answer = func(at int, _ call, got attempt.Count) attempt.Count {
							if at == i {
								return nonsense
							}
							return got
						}
						if err := refused(t, r); err == nil {
							t.Error("a faulty count passed")
						}
					})
				}
			}
		})
	}
}

func TestBegin_MarksErrorRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method string
		marked bool // before, under a key that is about to go
	}{{"Marked", false}, {"Mark", false}, {"Marked", true}, {"Mark", true}} {
		t.Run(fmt.Sprintf("%s, marked before %v", tc.method, tc.marked), func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			r.PasswordGuard = newGuard(t, passwordConfig(r.rings.phase1, r.log))
			r.fill(t, r.keyOf("ident", who), 10, future.Add(time.Hour))
			if tc.marked {
				old := refKey(r.rings.k2, "k2", "attempt.guard.sign-in.ident", who)
				if err := r.store.MemoryStore.Mark(t.Context(), old, past); err != nil {
					t.Fatal(err)
				}
			}
			for _, broken := range []error{errStore, fmt.Errorf("row 7: %w", attempt.ErrExceeded)} {
				r.store.fail = func(_ int, c call) error {
					if c.method == tc.method {
						return broken
					}
					return nil
				}
				gate, err := r.Begin(t.Context(), r.store, r.store, who, four, future)
				requirePlain(t, "Begin", err)
				if errors.Is(broken, errStore) && !errors.Is(err, errStore) {
					t.Errorf("error = %v, want one that wraps the store's own", err)
				}
				if gate != (attempt.Gate{}) {
					t.Errorf("Gate beside the error = %+v, want the zero Gate", gate)
				}
				if r.isMarked(t, r.keyOf("ident", who)) {
					t.Error("the identifier is marked under the active key although the store failed")
				}
				r.log.want(t, "a mark that could not be read or written")
			}
		})
	}
}

// A decision whose event is lost is not handed out. What was counted and marked
// stays, so an attacker who fills the disk of the log gains no guess.
func TestBegin_UnrecordedEventGivesZeroGate(t *testing.T) {
	t.Parallel()
	narrow, _ := attempt.Network(four).Strings()
	for _, tc := range []struct {
		name          string
		failOn        audit.Kind
		pair, ident   int // hits before
		source        int
		pairAfter     int
		identAfter    int
		marked, after bool // before and after
	}{
		{name: "blocked by the source", source: 8},
		{name: "blocked by the pair", pair: 5, pairAfter: 6},
		{name: "ceiling of a marked identifier", marked: true, pairAfter: 1, identAfter: 1, after: true},
		{name: "ceiling, the budget event", failOn: audit.KindAttemptsExceeded, ident: 10, pairAfter: 1, identAfter: 11, after: true},
		{name: "ceiling, the mark event", failOn: audit.KindStepUpMarked, ident: 10, pairAfter: 1, identAfter: 11, after: true},
		{name: "closed", ident: 20, marked: true, pairAfter: 1, identAfter: 21, after: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGuardRig(t)
			pair, ident := r.keyOf("pair", who, narrow), r.keyOf("ident", who)
			closes := future.Add(time.Hour)
			r.fill(t, pair, tc.pair, closes)
			r.fill(t, ident, tc.ident, closes)
			r.fill(t, r.keyOf("narrow", narrow), tc.source, closes)
			if tc.marked {
				if err := r.store.MemoryStore.Mark(t.Context(), ident, past); err != nil {
					t.Fatal(err)
				}
			}
			r.log.failOn = tc.failOn
			r.log.setFail(errSink)
			gate, err := r.Begin(t.Context(), r.store, r.store, who, four, future)
			if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, attempt.ErrExceeded) {
				t.Errorf("error = %v, want audit.ErrNotRecorded and no ErrExceeded", err)
			}
			if gate != (attempt.Gate{}) {
				t.Errorf("Gate beside the error = %+v, want the zero Gate", gate)
			}
			if got := r.spent(t, pair, future); got != tc.pairAfter {
				t.Errorf("the pair counts %d, want %d", got, tc.pairAfter)
			}
			if got := r.spent(t, ident, future); got != tc.identAfter {
				t.Errorf("the identifier counts %d, want %d", got, tc.identAfter)
			}
			if got := r.isMarked(t, ident); got != tc.after {
				t.Errorf("marked = %v, want %v", got, tc.after)
			}
		})
	}
}

// pastCeiling fills the identifier past the ceiling, so that Begin writes a mark.
func pastCeiling(t *testing.T, r *guardRig) *guardRig {
	t.Helper()
	r.fill(t, r.keyOf("ident", who), 10, future.Add(time.Hour))
	return r
}

// everyStoreUse is every method that calls a store.
func everyStoreUse() map[string]func(*testing.T, *guardRig) error {
	limiter := func(run func(ctx context.Context, l *attempt.Limiter, s *probeStore, k attempt.Key) error) func(*testing.T, *guardRig) error {
		return func(t *testing.T, r *guardRig) error {
			t.Helper()
			l, err := attempt.New(attempt.Config{Ring: r.rings.old, Audit: r.log, Name: "codes", Limit: attempt.Limit{Max: 3, Window: time.Minute}})
			if err != nil {
				t.Fatal(err)
			}
			k, err := l.Key(who)
			if err != nil {
				t.Fatal(err)
			}
			return run(t.Context(), l, r.store, k)
		}
	}
	return map[string]func(*testing.T, *guardRig) error{
		"Hit": limiter(func(ctx context.Context, l *attempt.Limiter, s *probeStore, k attempt.Key) error {
			_, err := l.Hit(ctx, s, k, future)
			return err
		}),
		"Peek": limiter(func(ctx context.Context, l *attempt.Limiter, s *probeStore, k attempt.Key) error {
			_, err := l.Peek(ctx, s, k, future)
			return err
		}),
		"Reset": limiter(func(ctx context.Context, l *attempt.Limiter, s *probeStore, k attempt.Key) error {
			return l.Reset(ctx, s, k)
		}),
		"Begin": func(t *testing.T, r *guardRig) error {
			t.Helper()
			gate, err := r.Begin(t.Context(), r.store, r.store, who, six, future)
			if err != nil && gate != (attempt.Gate{}) {
				t.Errorf("Gate beside the error = %+v", gate)
			}
			return err
		},
		"ChargeSources": func(t *testing.T, r *guardRig) error {
			t.Helper()
			return r.ChargeSources(t.Context(), r.store, six, attempt.Proceed, false, future)
		},
		"Succeeded": func(t *testing.T, r *guardRig) error {
			t.Helper()
			return r.Succeeded(t.Context(), r.store, who, six)
		},
		"Lift": func(t *testing.T, r *guardRig) error {
			t.Helper()
			return r.Lift(t.Context(), r.store, r.store, who, six)
		},
	}
}

// The attack: a store built on another budget fails with that budget's refusal,
// and an outage reads as "too many attempts", or a refusal as an outage nobody
// retries (CWE-755). Every store call of every method answers so, in turn.
func TestStoreError_CarryingASentinelIsNoVerdict_CWE755(t *testing.T) {
	t.Parallel()
	for name, run := range everyStoreUse() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			whole := pastCeiling(t, newGuardRig(t))
			whole.store.forget()
			if err := run(t, whole); err != nil {
				t.Fatalf("without a fault: %v", err)
			}
			for i, c := range whole.store.made() {
				for _, sentinel := range []error{attempt.ErrExceeded, audit.ErrNotRecorded, keyring.ErrOpen} {
					for _, carried := range []error{sentinel, fmt.Errorf("row 7: %w", sentinel)} {
						r := pastCeiling(t, newGuardRig(t))
						r.store.forget()
						r.store.fail = failCall(i, carried)
						err := run(t, r)
						requirePlain(t, fmt.Sprintf("call %d, %s, answers %q", i, c.method, carried), err)
						if errors.Is(err, sentinel) || !strings.Contains(fmt.Sprint(err), carried.Error()) {
							t.Errorf("call %d, %s: error = %v, want one that says %q and does not match it", i, c.method, err, carried)
						}
					}
				}
			}
		})
	}
}
