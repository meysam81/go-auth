package flowtest

import (
	"context"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
)

// putOverExpiredInTwoSteps is atomic for a fresh and for a live id, and reads,
// then writes, over an expired one, so two callers are both told they stored it.
type putOverExpiredInTwoSteps struct{ *MemoryStore }

func (s putOverExpiredInTwoSteps) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	s.mu.Lock()
	held, ok := s.flows[id]
	s.mu.Unlock()
	if !ok || held.flow.ExpiresAt.After(now) || refusePut(id, f.Kind, now) != nil {
		return s.MemoryStore.Put(ctx, id, f, now)
	}
	time.Sleep(20 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows[id] = memoryFlow{flow: f}
	return nil
}

// Attack: a harness names Put in Atomic although one path of it is not (CWE-367).
// Only callers that really race on that path show it.
func TestDeclaredAtomic_PutOverExpiredIsRaced(t *testing.T) {
	t.Parallel()
	mutant.Run(t, mutant.Mutant{Name: "PutOverExpiredDeclaredAtomic", Fails: "ConcurrentPutOverExpired_AtMostOne", Suite: Suite(Harness{
		New:    func(*testing.T) store.FlowStore { return putOverExpiredInTwoSteps{NewMemoryStore()} },
		Atomic: []string{"Put", "Take"},
	})})
}
