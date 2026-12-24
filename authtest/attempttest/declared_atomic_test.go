package attempttest

import (
	"context"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// pause is how long the stores below stay between two accesses: long enough
// for a caller that started at the same moment.
const pause = 20 * time.Millisecond

// twoStepHit reads, then writes, when the held window is one that slow names,
// and is atomic otherwise.
type twoStepHit struct {
	*MemoryStore
	slow func(open bool) bool
}

func (s twoStepHit) Hit(ctx context.Context, key string, w time.Duration, now time.Time) (attempt.Count, error) {
	held, ok := s.held(key)
	open := held.ResetAt.After(now)
	if !ok || !s.slow(open) || now.IsZero() {
		return s.MemoryStore.Hit(ctx, key, w, now)
	}
	time.Sleep(pause)
	if !open {
		held = attempt.Count{ResetAt: now.Add(w)}
	}
	held.N++
	s.write(key, held)
	return held, nil
}

// twoStepSweep selects the closed windows, then deletes them whatever they are
// by then.
type twoStepSweep struct{ *MemoryStore }

func (s twoStepSweep) Sweep(ctx context.Context, before time.Time, limit int) (int, error) {
	if before.IsZero() {
		return s.MemoryStore.Sweep(ctx, before, limit)
	}
	keys := s.closed(before, limit)
	time.Sleep(pause)
	for _, key := range keys {
		s.forget(key)
	}
	return len(keys), nil
}

// Attack: a harness names a method in Atomic although one path of it is not
// (CWE-367). Only callers that really race on that path show it.
func TestDeclaredAtomic_IsRaced(t *testing.T) {
	t.Parallel()
	declared := func(name, fails string, open func() attempt.Counter) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(Harness{
			New:          func(*testing.T) attempt.Counter { return open() },
			Capabilities: everything,
			Atomic:       bothAtomic,
		})}
	}
	mutant.Run(t,
		declared("HitOnOpen", "ConcurrentHit_CountsEveryOne", func() attempt.Counter {
			return twoStepHit{NewMemoryStore(), func(open bool) bool { return open }}
		}),
		declared("HitOnClosed", "ConcurrentHitOverClosed_CountsEveryOne", func() attempt.Counter {
			return twoStepHit{NewMemoryStore(), func(open bool) bool { return !open }}
		}),
		declared("SelectThenDelete", "ConcurrentSweepAndHit_WindowStands", func() attempt.Counter {
			return twoStepSweep{NewMemoryStore()}
		}),
	)
}
