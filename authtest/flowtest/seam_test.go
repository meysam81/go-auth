package flowtest

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
)

func newMemory(*testing.T) store.FlowStore { return NewMemoryStore() }

var bothAtomic = []string{"Put", "Take"}

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, Atomic: bothAtomic})(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New:    newMemory,
		Seam:   func(*testing.T, func()) store.FlowStore { return NewMemoryStore() },
		Atomic: bothAtomic,
	})(t)
}

// seamStore is a correct store of two accesses: a method named in wired reads
// and runs between, and every method then makes the atomic call of the memory
// store.
type seamStore struct {
	MemoryStore
	between func()
	wired   []string
	calls   atomic.Int32
	raced   []racedCall
}

// racedCall is a call that others ran inside of.
type racedCall struct{ earlier, inside int32 }

func (s *seamStore) gap(method, id string) {
	call := s.calls.Add(1)
	if !slices.Contains(s.wired, method) {
		return
	}
	s.held(id)
	s.between()
	if inside := s.calls.Load() - call; inside > 0 {
		s.raced = append(s.raced, racedCall{earlier: call - 1, inside: inside})
	}
}

func (s *seamStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	s.gap("Put", id)
	return s.MemoryStore.Put(ctx, id, f, now)
}

func (s *seamStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	s.gap("Take", id)
	return s.MemoryStore.Take(ctx, id, kind, now)
}

// held returns the entry under id.
func (m *MemoryStore) held(id string) (memoryFlow, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.flows[id]
	return e, ok
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) store.FlowStore {
	return func(_ *testing.T, between func()) store.FlowStore {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	t.Run("Suite", Suite(Harness{New: newMemory, Seam: func(_ *testing.T, between func()) store.FlowStore {
		s := &seamStore{between: between, wired: bothAtomic}
		stores = append(stores, s)
		return s
	}}))
	if len(stores) != 4 {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of 4 interleavings", len(stores))
	}
	calls := make([]racedCall, 0, len(stores))
	for i, s := range stores {
		if len(s.raced) != 1 {
			t.Fatalf("interleaving %d: %d calls had others inside, want 1", i, len(s.raced))
		}
		calls = append(calls, s.raced[0])
	}
	return calls
}

// A fixture written through the store runs the seam too. Were it armed by then,
// the competitor would run inside the fixture and the raced call would run
// alone.
func TestSeam_UnarmedFixturesDoNotSpendIt(t *testing.T) {
	t.Parallel()
	for i, c := range racedCalls(t) {
		if c.earlier < 1 {
			t.Errorf("interleaving %d: no call ran the seam before the raced one", i)
		}
	}
}

func TestSeam_CompetitorDoesNotRecurse(t *testing.T) {
	t.Parallel()
	for i, c := range racedCalls(t) {
		if c.inside != 1 {
			t.Errorf("interleaving %d: %d calls ran inside the raced one, want 1", i, c.inside)
		}
	}
}

// lockingStore is a correct store that holds one lock over both accesses, as a
// SELECT ... FOR UPDATE does.
type lockingStore struct {
	MemoryStore
	row     sync.Mutex
	between func()
}

func (s *lockingStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	s.row.Lock()
	defer s.row.Unlock()
	s.held(id)
	s.between()
	return s.MemoryStore.Put(ctx, id, f, now)
}

func (s *lockingStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	s.row.Lock()
	defer s.row.Unlock()
	s.held(id)
	s.between()
	return s.MemoryStore.Take(ctx, id, kind, now)
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, Seam: func(_ *testing.T, between func()) store.FlowStore {
		return &lockingStore{between: between}
	}})(t)
}

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, h Harness) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
	}
	rows := make([]mutant.Mutant, 0, 3+3*len(bothAtomic))
	rows = append(rows,
		bad("NoNew", "Harness", Harness{Atomic: bothAtomic}),
		bad("UnknownAtomic", "Harness", Harness{New: newMemory, Atomic: []string{"Put", "Take", "Delete"}}),
		bad("NewReturnsNil", "PutThenTake", Harness{New: func(*testing.T) store.FlowStore { return nil }, Atomic: bothAtomic}),
	)
	for _, m := range bothAtomic {
		others := slices.DeleteFunc(slices.Clone(bothAtomic), func(name string) bool { return name == m })
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", Harness{New: newMemory, Atomic: others}),
			bad("Unwired_"+m, "Interleaved"+m, Harness{New: newMemory, Seam: seamIn(others...)}),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, Harness{New: newMemory, Seam: seamIn(bothAtomic...), Atomic: []string{m}}),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}
