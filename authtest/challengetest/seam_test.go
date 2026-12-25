package challengetest

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
)

func newMemory(*testing.T) challenge.Store { return NewMemoryStore() }

func newSubject(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "account-")
}

var allAtomic = []string{"Create", "Spend", "Advance", "Consume", "Charge", "Refund", "Discard"}

// interleavings is how many scenarios the suite forces.
const interleavings = 29

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, NewSubject: newSubject, Atomic: allAtomic})(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New: newMemory, NewSubject: newSubject, Atomic: allAtomic,
		Seam: func(*testing.T, func()) challenge.Store { return NewMemoryStore() },
	})(t)
}

// seamStore is a correct store of two accesses: a method named in wired looks at
// the data and runs between, and every method then makes the atomic call of the
// memory store.
type seamStore struct {
	MemoryStore
	between func()
	wired   []string
	calls   atomic.Int32
	mu      sync.Mutex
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
		s.mu.Lock()
		defer s.mu.Unlock()
		s.raced = append(s.raced, racedCall{earlier: call - 1, inside: inside})
	}
}

func (s *seamStore) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	s.gap("Create")
	return s.MemoryStore.Create(ctx, r, now)
}

func (s *seamStore) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	s.gap("Spend")
	return s.MemoryStore.Spend(ctx, r, now)
}

func (s *seamStore) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	s.gap("Advance")
	return s.MemoryStore.Advance(ctx, a, now)
}

func (s *seamStore) Consume(ctx context.Context, id string, handle keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	s.gap("Consume")
	return s.MemoryStore.Consume(ctx, id, handle, refund, now)
}

func (s *seamStore) Charge(ctx context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	s.gap("Charge")
	return s.MemoryStore.Charge(ctx, charges, now)
}

func (s *seamStore) Refund(ctx context.Context, receipts []challenge.Receipt, now time.Time) error {
	s.gap("Refund")
	return s.MemoryStore.Refund(ctx, receipts, now)
}

func (s *seamStore) Discard(ctx context.Context, subject string, now time.Time) error {
	s.gap("Discard")
	return s.MemoryStore.Discard(ctx, subject, now)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) challenge.Store {
	return func(_ *testing.T, between func()) challenge.Store {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	t.Run("Suite", Suite(Harness{New: newMemory, NewSubject: newSubject, Seam: func(_ *testing.T, between func()) challenge.Store {
		s := &seamStore{between: between, wired: allAtomic}
		stores = append(stores, s)
		return s
	}}))
	if len(stores) != interleavings {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of %d interleavings", len(stores), interleavings)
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
	alone := 0
	for _, c := range racedCalls(t) {
		if c.earlier < 1 {
			alone++
		}
	}
	// Two scenarios race over an empty store, so nothing runs before them.
	if alone != 2 {
		t.Errorf("in %d interleavings no call ran the seam before the raced one, want 2", alone)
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

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, h Harness) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
	}
	rows := make([]mutant.Mutant, 0, 4+3*len(allAtomic))
	rows = append(rows,
		bad("NoNew", "Harness", Harness{NewSubject: newSubject, Atomic: allAtomic}),
		bad("NoNewSubject", "Harness", Harness{New: newMemory, Atomic: allAtomic}),
		bad("NewReturnsNil", "Harness", Harness{New: func(*testing.T) challenge.Store { return nil }, NewSubject: newSubject, Atomic: allAtomic}),
		bad("UnknownAtomic", "Harness", Harness{New: newMemory, NewSubject: newSubject, Atomic: append([]string{"Find"}, allAtomic...)}),
	)
	for _, m := range allAtomic {
		others := slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == m })
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", Harness{New: newMemory, NewSubject: newSubject, Atomic: others}),
			bad("Unwired_"+m, "Interleaved"+m, Harness{New: newMemory, NewSubject: newSubject, Seam: seamIn(others...)}),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, Harness{New: newMemory, NewSubject: newSubject, Seam: seamIn(allAtomic...), Atomic: []string{m}}),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}

// Two moves into one slot are the race in which a store without the subject's
// lock answers one of the two with an error.
func TestAdvanceRacedIntoOneSlot(t *testing.T) {
	t.Parallel()
	for name, open := range map[string]func(between func()) challenge.Store{
		"memory":  func(func()) challenge.Store { return NewMemoryStore() },
		"locking": func(between func()) challenge.Store { return &lockStore{between: between} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &Harness{New: newMemory, NewSubject: newSubject}
			seam := mutant.NewSeam()
			advanceOneSlot(t, newProbe(t, open(seam.Between), h), func(first, second func()) {
				if ran, err := seam.Race(first, second); err != nil || ran != (name == "locking") {
					t.Fatalf("the race: %v, %v", ran, err)
				}
			})
			concurrentAdvanceOneSlot(t, newProbe(t, open(func() {}), h))
		})
	}
}
