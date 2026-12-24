package attempt_test

import (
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

func TestLimiter_ConcurrentHitsAdmitExactlyMax(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 10, Window: time.Hour})
	var passed, refused atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 64 {
		wg.Go(func() {
			<-start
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
	close(start)
	wg.Wait()
	if passed.Load() != 10 || refused.Load() != 54 {
		t.Errorf("%d of 64 concurrent hits passed and %d were refused, want 10 and 54", passed.Load(), refused.Load())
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
