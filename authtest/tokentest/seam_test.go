package tokentest

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

var (
	coreMethods = []string{"Insert", "Replace", "Consume", "Invalidate"}
	allMethods  = []string{"Insert", "Replace", "Consume", "Invalidate", "Import"}
	everything  = Capabilities{Find: true, Import: true, Units: true}
	noUnits     = Capabilities{Find: true, Import: true}
)

func newMemory(*testing.T) token.Store { return NewMemoryStore() }

func newSubject(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "subject-")
}

// memoryHarness is the harness of a MemoryStore that is right.
func memoryHarness() Harness {
	return Harness{New: newMemory, NewSubject: newSubject, Capabilities: noUnits, Atomic: allMethods}
}

// harnessWith returns memoryHarness after edit.
func harnessWith(edit func(*Harness)) Harness {
	h := memoryHarness()
	edit(&h)
	return h
}

// coreStore is a store without a capability.
type coreStore struct{ token.Store }

func newUnits(*testing.T) token.Store { return newUnitStore(lockFaults{}, func() {}) }

func newCore(*testing.T) token.Store { return coreStore{NewMemoryStore()} }

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(memoryHarness())(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(harnessWith(func(h *Harness) {
		h.Seam = func(*testing.T, func()) token.Store { return NewMemoryStore() }
	}))(t)
}

func TestSuite_CoreStoreOnly(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newCore, NewSubject: newSubject, Atomic: coreMethods})(t)
}

// Every competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New:          newUnits,
		NewSubject:   newSubject,
		Capabilities: everything,
		Seam:         func(_ *testing.T, between func()) token.Store { return newUnitStore(lockFaults{}, between) },
		Unit:         inUnit,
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

func (s *seamStore) Insert(ctx context.Context, r token.Record, now time.Time) error {
	s.gap("Insert")
	return s.MemoryStore.Insert(ctx, r, now)
}

func (s *seamStore) Replace(ctx context.Context, r token.Record, now time.Time) error {
	s.gap("Replace")
	return s.MemoryStore.Replace(ctx, r, now)
}

func (s *seamStore) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	s.gap("Consume")
	return s.MemoryStore.Consume(ctx, p, digests, now)
}

func (s *seamStore) Invalidate(ctx context.Context, p token.Purpose, subject string, now time.Time) (int, error) {
	s.gap("Invalidate")
	return s.MemoryStore.Invalidate(ctx, p, subject, now)
}

func (s *seamStore) Import(ctx context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	s.gap("Import")
	return s.MemoryStore.Import(ctx, r, digests, now)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) token.Store {
	return func(_ *testing.T, between func()) token.Store {
		return &seamStore{between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var stores []*seamStore
	t.Run("Suite", Suite(harnessWith(func(h *Harness) {
		h.Atomic = nil
		h.Seam = func(_ *testing.T, between func()) token.Store {
			s := &seamStore{between: between, wired: allMethods}
			stores = append(stores, s)
			return s
		}
	})))
	if len(stores) != 13 {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of 13 interleavings", len(stores))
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

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, edit func(*Harness)) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(harnessWith(edit))}
	}
	unbound := func(_ *testing.T, st token.Store, fn func(token.Store) error) error { return fn(st) }
	rows := make([]mutant.Mutant, 0, 17+3*len(allMethods))
	rows = append(rows,
		bad("NoNew", "Harness", func(h *Harness) { h.New = nil }),
		bad("NoNewSubject", "Harness", func(h *Harness) { h.NewSubject = nil }),
		bad("UnknownAtomic", "Harness", func(h *Harness) { h.Atomic = append(slices.Clone(allMethods), "Delete") }),
		bad("AtomicImportUndeclared", "Harness", func(h *Harness) { h.New, h.Capabilities = newCore, Capabilities{} }),
		bad("UnitsWithoutUnit", "Harness", func(h *Harness) { h.Capabilities = everything }),
		bad("UnitWithoutUnits", "Harness", func(h *Harness) { h.Unit = unbound }),
		bad("FindDeclaredAndAbsent", "Capabilities", func(h *Harness) {
			h.New, h.Capabilities, h.Atomic = newCore, Capabilities{Find: true}, coreMethods
		}),
		bad("FindUndeclared", "Capabilities", func(h *Harness) { h.Capabilities.Find = false }),
		bad("ImportDeclaredAndAbsent", "Capabilities", func(h *Harness) { h.New, h.Capabilities = newCore, Capabilities{Import: true} }),
		bad("ImportUndeclared", "Capabilities", func(h *Harness) { h.Capabilities.Import, h.Atomic = false, coreMethods }),
		bad("NewReturnsNil", "Capabilities", func(h *Harness) {
			h.New, h.Capabilities, h.Atomic = func(*testing.T) token.Store { return nil }, Capabilities{}, coreMethods
		}),
		bad("SeamStoreLacksACapability", "InterleavedInsert/OneWinner", func(h *Harness) {
			h.Seam = func(t *testing.T, _ func()) token.Store { return newCore(t) }
		}),
		bad("UnitIsNotBound", "UnitRollsBack", func(h *Harness) { h.Capabilities, h.Unit = everything, unbound }),
		bad("UnitNeverRunsItsFunction", "UnitRollsBack", func(h *Harness) {
			h.Capabilities, h.Unit = everything, func(*testing.T, token.Store, func(token.Store) error) error { return nil }
		}),
		bad("UnitDropsTheError", "UnitRollsBack", func(h *Harness) {
			h.New = newUnits
			h.Capabilities, h.Unit = everything, func(t *testing.T, st token.Store, fn func(token.Store) error) error {
				t.Helper()
				if err := inUnit(t, st, fn); err != nil {
					t.Log(err)
				}
				return nil
			}
		}),
		bad("UnitRunsItsFunctionTwice", "UnitRollsBack", func(h *Harness) {
			h.New = newUnits
			h.Capabilities, h.Unit = everything, func(t *testing.T, st token.Store, fn func(token.Store) error) error {
				t.Helper()
				return errors.Join(inUnit(t, st, fn), inUnit(t, st, fn))
			}
		}),
		bad("BoundStoreLacksACapability", "UnitRollsBack", func(h *Harness) {
			h.New = newUnits
			h.Capabilities, h.Unit = everything, func(t *testing.T, st token.Store, fn func(token.Store) error) error {
				t.Helper()
				return inUnit(t, st, func(bound token.Store) error { return fn(coreStore{bound}) })
			}
		}),
	)
	for _, m := range allMethods {
		others := slices.DeleteFunc(slices.Clone(allMethods), func(name string) bool { return name == m })
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", func(h *Harness) { h.Atomic = others }),
			bad("Unwired_"+m, "Interleaved"+m, func(h *Harness) { h.Seam, h.Atomic = seamIn(others...), nil }),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, func(h *Harness) { h.Seam, h.Atomic = seamIn(allMethods...), []string{m} }),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}
