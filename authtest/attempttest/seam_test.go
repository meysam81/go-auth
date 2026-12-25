package attempttest

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

func newMemory(*testing.T) attempt.Counter { return NewMemoryStore() }

var (
	everything = Capabilities{Peek: true, Sweep: true, Marks: true}
	bothAtomic = []string{"Hit", "Sweep"}
)

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, Capabilities: everything, Atomic: bothAtomic})(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New:          newMemory,
		Capabilities: everything,
		Seam:         func(*testing.T, func()) attempt.Counter { return NewMemoryStore() },
		Atomic:       bothAtomic,
	})(t)
}

// seamStore is a correct store of two accesses: a method named in wired runs
// between, and every method then makes the atomic call of the memory store.
type seamStore struct {
	MemoryStore
	between func()
	wired   []string
	calls   atomic.Int32
	raced   []racedCall
}

// racedCall is a call that others ran inside of.
type racedCall struct{ earlier, inside int32 }

func (s *seamStore) gap(method string) {
	call := s.calls.Add(1)
	if !slices.Contains(s.wired, method) {
		return
	}
	s.between()
	if inside := s.calls.Load() - call; inside > 0 {
		s.raced = append(s.raced, racedCall{earlier: call - 1, inside: inside})
	}
}

func (s *seamStore) Hit(ctx context.Context, key string, w time.Duration, now time.Time) (attempt.Count, error) {
	s.gap("Hit")
	return s.MemoryStore.Hit(ctx, key, w, now)
}

func (s *seamStore) Reset(ctx context.Context, key string) error {
	s.gap("Reset")
	return s.MemoryStore.Reset(ctx, key)
}

func (s *seamStore) Sweep(ctx context.Context, before time.Time, limit int) (int, error) {
	s.gap("Sweep")
	return s.MemoryStore.Sweep(ctx, before, limit)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) attempt.Counter {
	return func(_ *testing.T, between func()) attempt.Counter {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose raced methods all run
// the seam and returns, for each forced interleaving, the call others ran
// inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	t.Run("Suite", Suite(Harness{New: newMemory, Capabilities: everything, Seam: func(_ *testing.T, between func()) attempt.Counter {
		s := &seamStore{between: between, wired: bothAtomic}
		stores = append(stores, s)
		return s
	}}))
	if len(stores) != 8 {
		t.Fatalf("the suite opened %d stores with a seam, want one for the harness and one for each of 7 interleavings", len(stores))
	}
	calls := make([]racedCall, 0, len(stores)-1)
	for i, s := range stores[1:] {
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

func (s *lockingStore) Hit(ctx context.Context, key string, w time.Duration, now time.Time) (attempt.Count, error) {
	s.row.Lock()
	defer s.row.Unlock()
	s.between()
	return s.MemoryStore.Hit(ctx, key, w, now)
}

func (s *lockingStore) Reset(ctx context.Context, key string) error {
	s.row.Lock()
	defer s.row.Unlock()
	return s.MemoryStore.Reset(ctx, key)
}

func (s *lockingStore) Sweep(ctx context.Context, before time.Time, limit int) (int, error) {
	s.row.Lock()
	defer s.row.Unlock()
	s.between()
	return s.MemoryStore.Sweep(ctx, before, limit)
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, Capabilities: everything, Seam: func(_ *testing.T, between func()) attempt.Counter {
		return &lockingStore{between: between}
	}})(t)
}

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, h Harness) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
	}
	none := func(*testing.T) attempt.Counter { return nil }
	second := func() func(*testing.T) attempt.Counter {
		calls := 0
		return func(*testing.T) attempt.Counter {
			calls++
			if calls > 1 {
				return nil
			}
			return struct{ attempt.Counter }{NewMemoryStore()}
		}
	}
	rows := make([]mutant.Mutant, 0, 6+3*len(bothAtomic))
	rows = append(rows,
		bad("NoNew", "Harness", Harness{Capabilities: everything, Atomic: bothAtomic}),
		bad("NewReturnsNil", "Harness", Harness{New: none, Atomic: []string{"Hit"}}),
		bad("NewReturnsNilLater", "HitsCountFromOne", Harness{New: second(), Atomic: []string{"Hit"}}),
		bad("SeamReturnsNil", "Harness", Harness{
			New: newMemory, Capabilities: everything, Atomic: bothAtomic,
			Seam: func(*testing.T, func()) attempt.Counter { return nil },
		}),
		bad("UnknownAtomic", "Harness", Harness{New: newMemory, Capabilities: everything, Atomic: []string{"Hit", "Sweep", "Reset"}}),
		bad("AtomicWithoutItsCapability", "Harness", Harness{
			New:    func(*testing.T) attempt.Counter { return struct{ attempt.Counter }{NewMemoryStore()} },
			Atomic: bothAtomic,
		}),
	)
	for _, m := range bothAtomic {
		others := slices.DeleteFunc(slices.Clone(bothAtomic), func(name string) bool { return name == m })
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", Harness{New: newMemory, Capabilities: everything, Atomic: others}),
			bad("Unwired_"+m, "Interleaved"+m, Harness{New: newMemory, Capabilities: everything, Seam: seamIn(others...)}),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, Harness{New: newMemory, Capabilities: everything, Seam: seamIn(bothAtomic...), Atomic: []string{m}}),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}
