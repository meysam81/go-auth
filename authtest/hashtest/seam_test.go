package hashtest

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

func newMemory(*testing.T) Store { return NewMemoryStore() }

func newSubject(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "subject-")
}

var bothAtomic = []string{"Write", "Swap"}

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, NewSubject: newSubject, Atomic: bothAtomic})(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New:        newMemory,
		NewSubject: newSubject,
		Seam:       func(*testing.T, func()) Store { return NewMemoryStore() },
		Atomic:     bothAtomic,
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

func (s *seamStore) gap(method, subject string) {
	call := s.calls.Add(1)
	if !slices.Contains(s.wired, method) {
		return
	}
	s.held(subject)
	s.between()
	if inside := s.calls.Load() - call; inside > 0 {
		s.raced = append(s.raced, racedCall{earlier: call - 1, inside: inside})
	}
}

func (s *seamStore) Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error) {
	s.gap("Write", subject)
	return s.MemoryStore.Write(ctx, subject, version, encoded)
}

func (s *seamStore) Swap(ctx context.Context, subject, old, encoded string) (bool, error) {
	s.gap("Swap", subject)
	return s.MemoryStore.Swap(ctx, subject, old, encoded)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) Store {
	return func(_ *testing.T, between func()) Store {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	t.Run("Suite", Suite(Harness{New: newMemory, NewSubject: newSubject, Seam: func(_ *testing.T, between func()) Store {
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

func (s *lockingStore) Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error) {
	s.row.Lock()
	defer s.row.Unlock()
	s.held(subject)
	s.between()
	return s.MemoryStore.Write(ctx, subject, version, encoded)
}

func (s *lockingStore) Swap(ctx context.Context, subject, old, encoded string) (bool, error) {
	s.row.Lock()
	defer s.row.Unlock()
	s.held(subject)
	s.between()
	return s.MemoryStore.Swap(ctx, subject, old, encoded)
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, NewSubject: newSubject, Seam: func(_ *testing.T, between func()) Store {
		return &lockingStore{between: between}
	}})(t)
}

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, h Harness) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
	}
	rows := make([]mutant.Mutant, 0, 4+3*len(bothAtomic))
	rows = append(rows,
		bad("NoNew", "Harness", Harness{NewSubject: newSubject, Atomic: bothAtomic}),
		bad("NoNewSubject", "Harness", Harness{New: newMemory, Atomic: bothAtomic}),
		bad("UnknownAtomic", "Harness", Harness{New: newMemory, NewSubject: newSubject, Atomic: []string{"Write", "Swap", "Read"}}),
		bad("NewReturnsNil", "AddHasNoPassword", Harness{New: func(*testing.T) Store { return nil }, NewSubject: newSubject, Atomic: bothAtomic}),
	)
	for _, m := range bothAtomic {
		others := slices.DeleteFunc(slices.Clone(bothAtomic), func(name string) bool { return name == m })
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", Harness{New: newMemory, NewSubject: newSubject, Atomic: others}),
			bad("Unwired_"+m, "Interleaved"+m, Harness{New: newMemory, NewSubject: newSubject, Seam: seamIn(others...)}),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, Harness{New: newMemory, NewSubject: newSubject, Seam: seamIn(bothAtomic...), Atomic: []string{m}}),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}
