package recoverytest

import (
	"context"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

func newMemory(*testing.T) recovery.Store { return NewMemoryStore() }

// newSubject gives letters of both cases.
func newSubject(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "Account-")
}

var allAtomic = []string{"Replace", "Spend"}

// harness is a right one for the memory store, for a test to change.
func harness() Harness {
	return Harness{New: newMemory, NewSubject: newSubject, Atomic: allAtomic}
}

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(harness())(t)
}

// A subject without a letter has no other case to ask for, and a store that is
// right passes all the same.
func TestSuite_SubjectWithoutALetterPasses(t *testing.T) {
	t.Parallel()
	h := harness()
	h.NewSubject = func(t *testing.T) string {
		return new(big.Int).SetBytes(roundtrip.Bytes(t, 16)).String()
	}
	Suite(h)(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	h := harness()
	h.Seam = func(*testing.T, func()) recovery.Store { return NewMemoryStore() }
	Suite(h)(t)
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

func (s *seamStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	s.gap("Replace")
	return s.MemoryStore.Replace(ctx, sheet, now)
}

func (s *seamStore) Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	s.gap("Spend")
	return s.MemoryStore.Spend(ctx, subject, digests, now)
}

func (s *seamStore) Delete(ctx context.Context, subject string, now time.Time) error {
	s.gap("Delete")
	return s.MemoryStore.Delete(ctx, subject, now)
}

func (s *seamStore) Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	s.gap("Find")
	return s.MemoryStore.Find(ctx, subject, digests, now)
}

func (s *seamStore) Status(ctx context.Context, subject string) (recovery.Status, error) {
	s.gap("Status")
	return s.MemoryStore.Status(ctx, subject)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) recovery.Store {
	return func(_ *testing.T, between func()) recovery.Store {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	h := harness()
	h.Atomic = nil
	h.Seam = func(_ *testing.T, between func()) recovery.Store {
		s := &seamStore{between: between, wired: []string{"Replace", "Find", "Spend", "Status", "Delete"}}
		stores = append(stores, s)
		return s
	}
	t.Run("Suite", Suite(h))
	if len(stores) != 12 {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of 12 interleavings", len(stores))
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
// the competitor would run inside the fixture and the raced call would run alone.
// Two calls over a subject without a sheet are the two races without a fixture:
// two first sheets, and a removal beside one.
func TestSeam_UnarmedFixturesDoNotSpendIt(t *testing.T) {
	t.Parallel()
	bare := 0
	for _, c := range racedCalls(t) {
		if c.earlier < 1 {
			bare++
		}
	}
	if bare != 2 {
		t.Errorf("%d interleavings raced their first call, want 2", bare)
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

// lockingStore is a correct store that holds one lock per subject over both
// accesses, as a SELECT ... FOR UPDATE does.
type lockingStore struct {
	MemoryStore
	rows    sync.Map // subject to *sync.Mutex
	between func()
	wired   string // the method that runs between under the lock
}

// hold locks the subject and returns its release.
func (s *lockingStore) hold(method, subject string) func() {
	row, _ := s.rows.LoadOrStore(subject, &sync.Mutex{})
	mu, ok := row.(*sync.Mutex)
	if !ok {
		panic("a row that is no lock")
	}
	mu.Lock()
	if method == s.wired {
		s.between()
	}
	return mu.Unlock
}

func (s *lockingStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	defer s.hold("Replace", sheet.Subject)()
	return s.MemoryStore.Replace(ctx, sheet, now)
}

func (s *lockingStore) Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	defer s.hold("Spend", subject)()
	return s.MemoryStore.Spend(ctx, subject, digests, now)
}

func (s *lockingStore) Delete(ctx context.Context, subject string, now time.Time) error {
	defer s.hold("Delete", subject)()
	return s.MemoryStore.Delete(ctx, subject, now)
}

// allBut returns the raced methods without one.
func allBut(method string) []string {
	return slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == method })
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right. The seam gives each competitor two seconds, so
// the methods are taken side by side.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	for _, m := range []string{"Replace", "Spend", "Delete"} {
		t.Run(m, func(t *testing.T) {
			t.Parallel()
			h := harness()
			h.Atomic = allBut(m)
			h.Seam = func(_ *testing.T, between func()) recovery.Store { return &lockingStore{between: between, wired: m} }
			Suite(h)(t)
		})
	}
}

// misuses are harnesses that must fail whatever store they hold. In the three for
// each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	rows := make([]mutant.Mutant, 0, 7+3*len(allAtomic))
	bad := func(name, fails string, edit func(h *Harness)) {
		h := harness()
		edit(&h)
		rows = append(rows, mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)})
	}
	bad("NoNew", "Harness", func(h *Harness) { h.New = nil })
	bad("NoNewSubject", "Harness", func(h *Harness) { h.NewSubject = nil })
	bad("UnknownAtomic", "Harness", func(h *Harness) { h.Atomic = append(slices.Clone(allAtomic), "Status") })
	bad("DeleteInAtomic", "Harness", func(h *Harness) { h.Atomic = append(slices.Clone(allAtomic), "Delete") })
	bad("NewReturnsNil", "RoundTripsEveryField", func(h *Harness) { h.New = func(*testing.T) recovery.Store { return nil } })
	bad("SubjectOf255Bytes", "SubjectsCompareAsBytes", func(h *Harness) {
		h.NewSubject = func(t *testing.T) string { return roundtrip.ID(t, strings.Repeat("s", maxSubject-32)) }
	})
	bad("SeamReturnsNil", "InterleavedSpend/SameCode", func(h *Harness) {
		h.Seam = func(*testing.T, func()) recovery.Store { return nil }
	})
	for _, m := range allAtomic {
		others := allBut(m)
		bad("NilSeam_"+m, "Harness", func(h *Harness) { h.Atomic = others })
		bad("Unwired_"+m, "Interleaved"+m, func(h *Harness) { h.Atomic, h.Seam = nil, seamIn(others...) })
		bad("SeamInsideAtomic_"+m, "Interleaved"+m, func(h *Harness) { h.Atomic, h.Seam = []string{m}, seamIn(allAtomic...) })
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}
