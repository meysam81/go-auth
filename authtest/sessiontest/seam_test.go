package sessiontest

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

func newMemory(*testing.T) session.Store { return NewMemoryStore() }

func newSubject(t *testing.T) string { return roundtrip.ID(t, "sub-") }

// everything is what the memory store has.
func everything() Capabilities {
	return Capabilities{Rotate: true, Touch: true, List: true, Purge: true, Attrs: true}
}

// allAtomic names every raced method.
var allAtomic = []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Lookup", "Rotate", "EraseSuccessors", "Touch", "Purge", "SetAttrs"}

func without(names []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == name })
}

func memoryHarness() *Harness {
	return &Harness{New: newMemory, NewSubject: newSubject, Capabilities: everything(), Atomic: allAtomic}
}

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(*memoryHarness())(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	h := memoryHarness()
	h.Seam = func(*testing.T, func()) session.Store { return NewMemoryStore() }
	Suite(*h)(t)
}

// An application with one long-lived cookie implements seven methods and is
// asked for no more.
func TestSuite_CoreStoreOnly(t *testing.T) {
	t.Parallel()
	coreOnly(func(name string) { t.Errorf("the subtest %s of a capability ran", name) })(t)
}

// coreOnly returns the suite over a store with no capability. Its Harness must
// not list a subtest of one.
func coreOnly(report func(name string)) func(*testing.T) {
	h := Harness{
		New:        func(*testing.T) session.Store { return struct{ session.Store }{NewMemoryStore()} },
		NewSubject: newSubject,
		Atomic:     []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Lookup"},
	}
	for _, tc := range slices.Concat(subtests, concurrent, transactions) {
		if tc.needs != everyStore && tc.needs.within(h.Capabilities) {
			report(tc.name)
		}
	}
	return Suite(h)
}

// seamStore is a correct store of two accesses: a method named in wired reads
// and runs between, and every method then makes the atomic call of the memory
// store.
type seamStore struct {
	*MemoryStore
	between func()
	wired   []string
	hold    *sync.Mutex // held over both accesses of a wired method, when not nil
	calls   atomic.Int32
	raced   []racedCall
}

// racedCall is a call that others ran inside of.
type racedCall struct{ earlier, inside int32 }

func (s *seamStore) gap(method string) (release func()) {
	call := s.calls.Add(1)
	release = func() {}
	if s.hold != nil {
		s.hold.Lock()
		release = s.hold.Unlock
	}
	if !slices.Contains(s.wired, method) {
		return release
	}
	s.between()
	if inside := s.calls.Load() - call; inside > 0 && s.hold == nil {
		s.raced = append(s.raced, racedCall{earlier: call - 1, inside: inside})
	}
	return release
}

func (s *seamStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	defer s.gap("Create")()
	return s.MemoryStore.Create(ctx, r, t, now)
}

func (s *seamStore) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	defer s.gap("Activate")()
	return s.MemoryStore.Activate(ctx, a, now)
}

func (s *seamStore) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	defer s.gap("Rekey")()
	return s.MemoryStore.Rekey(ctx, k, now)
}

func (s *seamStore) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	defer s.gap("Revoke")()
	return s.MemoryStore.Revoke(ctx, subject, family, now)
}

func (s *seamStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	defer s.gap("RevokeSubject")()
	return s.MemoryStore.RevokeSubject(ctx, subject, except, now)
}

func (s *seamStore) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	defer s.gap("Lookup")()
	return s.MemoryStore.Lookup(ctx, digests)
}

func (s *seamStore) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	defer s.gap("Rotate")()
	return s.MemoryStore.Rotate(ctx, r, now)
}

func (s *seamStore) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	defer s.gap("EraseSuccessors")()
	return s.MemoryStore.EraseSuccessors(ctx, before)
}

func (s *seamStore) Touch(ctx context.Context, family string, seen time.Time) error {
	defer s.gap("Touch")()
	return s.MemoryStore.Touch(ctx, family, seen)
}

func (s *seamStore) Purge(ctx context.Context, subject string, now time.Time) error {
	defer s.gap("Purge")()
	return s.MemoryStore.Purge(ctx, subject, now)
}

func (s *seamStore) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	defer s.gap("SetAttrs")()
	return s.MemoryStore.SetAttrs(ctx, family, rev, sealed, version, now)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) session.Store {
	return func(_ *testing.T, between func()) session.Store {
		return &seamStore{MemoryStore: NewMemoryStore(), between: between, wired: methods}
	}
}

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the calls others ran inside of.
func racedCalls(t *testing.T) [][]racedCall {
	t.Helper()
	var stores []*seamStore
	h := memoryHarness()
	h.Atomic = nil
	h.Seam = func(_ *testing.T, between func()) session.Store {
		s := &seamStore{MemoryStore: NewMemoryStore(), between: between, wired: allAtomic}
		stores = append(stores, s)
		return s
	}
	t.Run("Suite", Suite(*h))
	want := 0
	for _, m := range raced {
		want += len(m.scenarios)
	}
	if len(stores) != want {
		t.Fatalf("the suite opened %d stores with a seam, want one for each of %d interleavings", len(stores), want)
	}
	calls := make([][]racedCall, 0, len(stores))
	for i, s := range stores {
		if len(s.raced) == 0 {
			t.Fatalf("interleaving %d: no call had another inside", i)
		}
		calls = append(calls, s.raced)
	}
	return calls
}

// A fixture written through the store runs the seam too. Were it armed by then,
// the competitor would run inside the fixture and the raced call would run
// alone.
func TestSeam_UnarmedFixturesDoNotSpendIt(t *testing.T) {
	t.Parallel()
	for i, calls := range racedCalls(t) {
		if calls[0].earlier < 1 {
			t.Errorf("interleaving %d: no call ran the seam before the raced one", i)
		}
	}
}

func TestSeam_CompetitorDoesNotRecurse(t *testing.T) {
	t.Parallel()
	for i, calls := range racedCalls(t) {
		for _, c := range calls {
			if c.inside != 1 {
				t.Errorf("interleaving %d: %d calls ran inside the raced one, want 1", i, c.inside)
			}
		}
	}
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right. Every interleaving then waits its two
// seconds, so the raced methods run beside each other.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	for _, method := range allAtomic {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			h := memoryHarness()
			h.Atomic = without(allAtomic, method)
			h.Seam = func(_ *testing.T, between func()) session.Store {
				return &seamStore{MemoryStore: NewMemoryStore(), between: between, wired: []string{method}, hold: new(sync.Mutex)}
			}
			Suite(*h)(t)
		})
	}
}

// Stores that lack one capability of the memory store, which the harness
// declares.
type (
	core interface{ session.Store }
	rot  interface{ session.Rotator }
	tch  interface{ session.Toucher }
	lst  interface{ session.Lister }
	prg  interface{ session.Purger }
	atr  interface{ session.AttrsWriter }
)

func lacking(capability string) session.Store {
	m := NewMemoryStore()
	switch capability {
	case "Rotate":
		return struct {
			core
			tch
			lst
			prg
			atr
		}{m, m, m, m, m}
	case "Touch":
		return struct {
			core
			rot
			lst
			prg
			atr
		}{m, m, m, m, m}
	case "List":
		return struct {
			core
			rot
			tch
			prg
			atr
		}{m, m, m, m, m}
	case "Purge":
		return struct {
			core
			rot
			tch
			lst
			atr
		}{m, m, m, m, m}
	default:
		return struct {
			core
			rot
			tch
			lst
			prg
		}{m, m, m, m, m}
	}
}

// misuses are harnesses that must fail whatever store they hold.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, edit func(*Harness)) mutant.Mutant {
		h := memoryHarness()
		edit(h)
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(*h)}
	}
	rows := []mutant.Mutant{
		bad("NoNew", "Harness", func(h *Harness) { h.New = nil }),
		bad("NoNewSubject", "Harness", func(h *Harness) { h.NewSubject = nil }),
		bad("NewReturnsNil", "Harness", func(h *Harness) { h.New = func(*testing.T) session.Store { return nil } }),
		bad("UnracedAtomic", "Harness", func(h *Harness) { h.Atomic = append(slices.Clone(allAtomic), "Get") }),
		bad("AtomicWithoutItsCapability", "Harness", func(h *Harness) {
			h.New, h.Capabilities.Rotate = func(*testing.T) session.Store { return lacking("Rotate") }, false
			h.Atomic = without(allAtomic, "EraseSuccessors")
		}),
		bad("TxUndeclared", "Harness", func(h *Harness) {
			h.Tx = func(_ *testing.T, st session.Store, fn func(session.Store) error) error { return fn(st) }
		}),
		bad("SharedTransactionWithoutTx", "Harness", func(h *Harness) { h.Capabilities.SharedTransaction = true }),
	}
	for _, c := range everything().interfaces() {
		undeclare := map[string]func(*Capabilities){
			"Rotate": func(c *Capabilities) { c.Rotate = false },
			"Touch":  func(c *Capabilities) { c.Touch = false },
			"List":   func(c *Capabilities) { c.List = false },
			"Purge":  func(c *Capabilities) { c.Purge = false },
			"Attrs":  func(c *Capabilities) { c.Attrs = false },
		}[c.name]
		rows = append(rows,
			bad("Undeclared_"+c.name, "Harness", func(h *Harness) {
				undeclare(&h.Capabilities)
				h.Atomic = nil
				for _, m := range raced {
					if m.needs.within(h.Capabilities) {
						h.Atomic = append(h.Atomic, m.method)
					}
				}
			}),
			bad("Missing_"+c.name, "Harness", func(h *Harness) { h.New = func(*testing.T) session.Store { return lacking(c.name) } }),
		)
	}
	for _, m := range allAtomic {
		rows = append(rows,
			bad("NilSeam_"+m, "Harness", func(h *Harness) { h.Atomic = without(allAtomic, m) }),
			bad("Unwired_"+m, "Interleaved"+m, func(h *Harness) { h.Atomic, h.Seam = nil, seamIn(without(allAtomic, m)...) }),
			bad("SeamInsideAtomic_"+m, "Interleaved"+m, func(h *Harness) { h.Atomic, h.Seam = []string{m}, seamIn(allAtomic...) }),
		)
	}
	return rows
}

func TestHarness_Misuse(t *testing.T) {
	t.Parallel()
	mutant.Run(t, misuses()...)
}

// The problems of a harness are told apart by their text; each names the field.
func TestHarness_ProblemsNameTheField(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		names string
		edit  func(*Harness)
	}{
		{"New ", func(h *Harness) { h.New = nil }},
		{"NewSubject", func(h *Harness) { h.NewSubject = nil }},
		{"nil store", func(h *Harness) { h.New = func(*testing.T) session.Store { return nil } }},
		{"SharedTransaction", func(h *Harness) { h.Capabilities.SharedTransaction = true }},
		{"Capabilities.Touch is declared", func(h *Harness) { h.New = func(*testing.T) session.Store { return lacking("Touch") } }},
		{"Capabilities.Attrs is not declared", func(h *Harness) { h.Capabilities.Attrs = false; h.Atomic = without(allAtomic, "SetAttrs") }},
	} {
		h := memoryHarness()
		tc.edit(h)
		if got := h.problems(t, h.races()); len(got) != 1 || !strings.Contains(got[0], tc.names) {
			t.Errorf("problems = %q, want one that names %q", got, tc.names)
		}
	}
	if got := memoryHarness().problems(t, memoryHarness().races()); len(got) != 0 {
		t.Errorf("a complete harness has problems: %q", got)
	}
}
