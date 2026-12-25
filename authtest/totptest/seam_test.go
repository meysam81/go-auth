package totptest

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
	"github.com/meysam81/go-auth/v2/totp"
)

func newMemory(*testing.T) totp.Store { return NewMemoryStore() }

// newSubject gives letters of both cases.
func newSubject(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "Account-")
}

var (
	everything = Capabilities{Import: true}
	allAtomic  = []string{"CountAttempt", "AdvanceStep", "Enable", "Reseal", "Insert"}
)

// harness is a right one for the memory store, for a test to change.
func harness() Harness {
	return Harness{New: newMemory, NewSubject: newSubject, Capabilities: everything, Atomic: allAtomic}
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
	h.Seam = func(*testing.T, func()) totp.Store { return NewMemoryStore() }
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

func (s *seamStore) PutPending(ctx context.Context, r totp.Record, now time.Time) error {
	s.gap("PutPending")
	return s.MemoryStore.PutPending(ctx, r, now)
}

func (s *seamStore) CountAttempt(ctx context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	s.gap("CountAttempt")
	return s.MemoryStore.CountAttempt(ctx, subject, id, limit, now)
}

func (s *seamStore) AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	s.gap("AdvanceStep")
	return s.MemoryStore.AdvanceStep(ctx, subject, id, step, now)
}

func (s *seamStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	s.gap("Enable")
	return s.MemoryStore.Enable(ctx, subject, id, secret, step, now)
}

func (s *seamStore) Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	s.gap("Reseal")
	return s.MemoryStore.Reseal(ctx, subject, id, old, sealed, now)
}

func (s *seamStore) Delete(ctx context.Context, subject string, now time.Time) error {
	s.gap("Delete")
	return s.MemoryStore.Delete(ctx, subject, now)
}

func (s *seamStore) Insert(ctx context.Context, r totp.Record, now time.Time) error {
	s.gap("Insert")
	return s.MemoryStore.Insert(ctx, r, now)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) totp.Store {
	return func(_ *testing.T, between func()) totp.Store {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose raced methods all run
// the seam and returns, for each forced interleaving, the call others ran
// inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	h := harness()
	h.Atomic = nil
	h.Seam = func(_ *testing.T, between func()) totp.Store {
		s := &seamStore{between: between, wired: allAtomic}
		stores = append(stores, s)
		return s
	}
	t.Run("Suite", Suite(h))
	if len(stores) != 16 {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of 16 interleavings", len(stores))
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
// alone. Two inserts for a fresh subject are the one race without a fixture.
func TestSeam_UnarmedFixturesDoNotSpendIt(t *testing.T) {
	t.Parallel()
	bare := 0
	for _, c := range racedCalls(t) {
		if c.earlier < 1 {
			bare++
		}
	}
	if bare != 1 {
		t.Errorf("%d interleavings raced their first call, want 1", bare)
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

func (s *lockingStore) PutPending(ctx context.Context, r totp.Record, now time.Time) error {
	defer s.hold("PutPending", r.Subject)()
	return s.MemoryStore.PutPending(ctx, r, now)
}

func (s *lockingStore) CountAttempt(ctx context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	defer s.hold("CountAttempt", subject)()
	return s.MemoryStore.CountAttempt(ctx, subject, id, limit, now)
}

func (s *lockingStore) AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	defer s.hold("AdvanceStep", subject)()
	return s.MemoryStore.AdvanceStep(ctx, subject, id, step, now)
}

func (s *lockingStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	defer s.hold("Enable", subject)()
	return s.MemoryStore.Enable(ctx, subject, id, secret, step, now)
}

func (s *lockingStore) Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	defer s.hold("Reseal", subject)()
	return s.MemoryStore.Reseal(ctx, subject, id, old, sealed, now)
}

func (s *lockingStore) Delete(ctx context.Context, subject string, now time.Time) error {
	defer s.hold("Delete", subject)()
	return s.MemoryStore.Delete(ctx, subject, now)
}

func (s *lockingStore) Insert(ctx context.Context, r totp.Record, now time.Time) error {
	defer s.hold("Insert", r.Subject)()
	return s.MemoryStore.Insert(ctx, r, now)
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right. The seam gives each competitor two seconds,
// so the methods are taken side by side.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	for _, m := range allAtomic {
		t.Run(m, func(t *testing.T) {
			t.Parallel()
			h := harness()
			h.Atomic = slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == m })
			h.Seam = func(_ *testing.T, between func()) totp.Store { return &lockingStore{between: between, wired: m} }
			Suite(h)(t)
		})
	}
}

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	rows := make([]mutant.Mutant, 0, 7+3*len(allAtomic))
	bad := func(name, fails string, edit func(h *Harness)) {
		h := harness()
		edit(&h)
		rows = append(rows, mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)})
	}
	bad("NoNew", "Harness", func(h *Harness) { h.New = nil })
	bad("NoNewSubject", "Harness", func(h *Harness) { h.NewSubject = nil })
	bad("UnknownAtomic", "Harness", func(h *Harness) { h.Atomic = append(slices.Clone(allAtomic), "Delete") })
	bad("InsertAtomicWithoutImport", "Harness", func(h *Harness) { h.New, h.Capabilities = newCore, Capabilities{} })
	bad("NewReturnsNil", "Capabilities", func(h *Harness) { h.New = func(*testing.T) totp.Store { return nil } })
	bad("SubjectOf255Bytes", "SubjectsCompareAsBytes", func(h *Harness) {
		h.NewSubject = func(t *testing.T) string { return roundtrip.ID(t, strings.Repeat("s", maxSubject-32)) }
	})
	bad("SeamReturnsNil", "InterleavedCountAttempt/TwoCounts", func(h *Harness) {
		h.Seam = func(*testing.T, func()) totp.Store { return nil }
	})
	for _, m := range allAtomic {
		others := slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == m })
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
