package attempt_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
)

// The attack: guesses sent at the same moment all read a budget that none of
// them has spent yet (CWE-367). Every caller is held after its first call on the
// store until all have made theirs, so a limiter that judged on an earlier read
// would pass them all, on every run.
func TestLimiter_ConcurrentHitsAdmitExactlyMax(t *testing.T) {
	t.Parallel()
	const callers = 64
	r := newRig(t, attempt.Limit{Max: 10, Window: time.Hour})
	var arrived atomic.Int32
	var late atomic.Bool
	all := make(chan struct{})
	r.store.after = func(call) {
		if arrived.Add(1) == callers {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(10 * time.Second):
			late.Store(true)
		}
	}
	var passed, refused atomic.Int32
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			switch _, err := r.Hit(t.Context(), r.store, r.key, future); {
			case err == nil:
				passed.Add(1)
			case errors.Is(err, attempt.ErrExceeded):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if late.Load() {
		t.Fatal("the callers were never held together, so nothing is proved")
	}
	if passed.Load() != 10 || refused.Load() != callers-10 {
		t.Errorf("%d of %d concurrent hits passed and %d were refused, want 10 and %d",
			passed.Load(), callers, refused.Load(), callers-10)
	}
}

func TestGuard_ConcurrentUse(t *testing.T) {
	t.Parallel()
	const workers, rounds = 16, 20
	g := newGuard(t, passwordConfig(newRings(t).phase2, audit.Discard()))
	store := attempttest.NewMemoryStore()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for w := range workers {
		own := fmt.Sprintf("worker%d@example.com", w)
		wg.Go(func() {
			for i := range rounds {
				// One pair that all of them hit, and an identifier of its own.
				shared, sharedErr := g.Begin(t.Context(), store, store, who, four, future)
				if shared.Decision != attempt.Blocked && sharedErr == nil {
					admitted.Add(1)
				}
				client := source(w)
				gate, ownErr := g.Begin(t.Context(), store, store, own, client, future)
				if err := errors.Join(sharedErr, ownErr); err != nil {
					t.Error(err)
					return
				}
				if gate.Decision != attempt.Proceed {
					t.Errorf("%s, round %d: decision %d, want Proceed", own, i, gate.Decision)
				}
				if i%4 == 0 { // fewer than SourceNarrow.Max in all
					ownErr = g.ChargeSources(t.Context(), store, client, gate.Decision, false, future)
				}
				if err := errors.Join(ownErr, g.Succeeded(t.Context(), store, own, client), g.Lift(t.Context(), store, store, own, client)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if n := admitted.Load(); n != 5 {
		t.Errorf("%d attempts of %d on one pair were admitted, want 5", n, workers*rounds)
	}
}

// meetingMarks holds every reader of the marks until all have read, the order in
// which sign-ins that arrive together can reach any store.
type meetingMarks struct {
	attempt.Marks
	arrived *atomic.Int32
	callers int32
	all     chan struct{}
}

func (m meetingMarks) Marked(ctx context.Context, keys []string) (bool, error) {
	marked, err := m.Marks.Marked(ctx, keys)
	if m.arrived.Add(1) == m.callers {
		close(m.all)
	}
	select {
	case <-m.all:
		return marked, err
	case <-time.After(10 * time.Second): // it fails the test and never orders it
		return false, errors.New("the callers never met")
	}
}

// Mark does not say whether the mark was new. Calls that all read none each mark
// the identifier and each record it, so a reader of the log counts identifiers by
// their marks and not by these events; a call that finds the mark records none.
func TestStepUpMarked_OncePerCallThatMarks(t *testing.T) {
	t.Parallel()
	const callers = 8
	r := newGuardRig(t, func(c *attempt.PasswordConfig) {
		wide := attempt.Limit{Max: 1000, Window: time.Hour}
		c.Pair, c.SourceNarrow, c.SourceWide = wide, wide, wide
	})
	r.fill(t, r.keyOf("ident", who), 10, future.Add(time.Hour)) // up to the ceiling
	marks := meetingMarks{Marks: r.store, arrived: &atomic.Int32{}, callers: callers, all: make(chan struct{})}
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			if _, err := r.Begin(t.Context(), r.store, marks, who, source(i), future); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	marked := func() (n int) {
		for _, e := range r.log.events() {
			if e.Kind() == audit.KindStepUpMarked {
				n++
			}
		}
		return n
	}
	if n := marked(); n != callers {
		t.Errorf("%d calls that all read no mark recorded %d events, want one each", callers, n)
	}
	r.begin(t, who, source(0), future)
	if n := marked(); n != 0 {
		t.Errorf("a call that found the mark recorded %d events, want none", n)
	}
}
