package webauthntest

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/webauthn"
)

var subjectSeq atomic.Int64

func newSubject(*testing.T) string { return fmt.Sprintf("subject-%d", subjectSeq.Add(1)) }

func newMemory(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
	m := NewMemoryStore()
	return m, m
}

var allAtomic = []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"}

func TestSuite_MemoryStore(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, NewSubject: newSubject, Atomic: allAtomic})(t)
}

func TestSuite_AtomicStoreWithASeam(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New: newMemory, NewSubject: newSubject, Atomic: allAtomic,
		Seam: func(t *testing.T, _ func()) (webauthn.CredentialStore, webauthn.HandleStore) { return newMemory(t) },
	})(t)
}

// hookedStore is a correct store: every raced method makes the atomic call of
// the memory store, after before has run and before the function it returns.
type hookedStore struct {
	MemoryStore
	before func(method string) (done func())
}

func (s *hookedStore) Insert(ctx context.Context, c webauthn.Credential) error {
	defer s.before("Insert")()
	return s.MemoryStore.Insert(ctx, c)
}

func (s *hookedStore) RecordAssertion(ctx context.Context, u webauthn.AssertionUpdate) (bool, error) {
	defer s.before("RecordAssertion")()
	return s.MemoryStore.RecordAssertion(ctx, u)
}

func (s *hookedStore) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	defer s.before("MarkCloneSuspected")()
	return s.MemoryStore.MarkCloneSuspected(ctx, subject, id, at)
}

func (s *hookedStore) Ensure(ctx context.Context, subject string, h []byte) ([]byte, error) {
	defer s.before("Ensure")()
	return s.MemoryStore.Ensure(ctx, subject, h)
}

// read stands for the first of the two accesses.
func (s *hookedStore) read() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = len(s.creds) + len(s.handles)
}

// seamIn returns a Seam that runs in the named methods only.
func seamIn(methods ...string) func(*testing.T, func()) (webauthn.CredentialStore, webauthn.HandleStore) {
	return func(_ *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
		s := &hookedStore{}
		s.before = func(method string) func() {
			if slices.Contains(methods, method) {
				s.read()
				between()
			}
			return func() {}
		}
		return s, s
	}
}

// racedCall is a call that others ran inside of.
type racedCall struct{ earlier, inside int32 }

// racedCalls runs the suite over a correct store whose methods all run the seam
// and returns, for each forced interleaving, the call others ran inside of.
func racedCalls(t *testing.T) []racedCall {
	t.Helper()
	var opened int
	var found []racedCall
	t.Run("Suite", Suite(Harness{
		New: newMemory, NewSubject: newSubject,
		Seam: func(_ *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
			opened++
			var calls atomic.Int32
			s := &hookedStore{}
			s.before = func(string) func() {
				call := calls.Add(1)
				s.read()
				between()
				if inside := calls.Load() - call; inside > 0 {
					found = append(found, racedCall{earlier: call - 1, inside: inside})
				}
				return func() {}
			}
			return s, s
		},
	}))
	if opened != 6 || len(found) != 6 {
		t.Fatalf("the suite opened %d stores with a seam and ran a call inside %d others, want 6 and 6", opened, len(found))
	}
	return found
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

// The competitor waits for the one lock a correct store holds over both of its
// accesses, as SELECT ... FOR UPDATE does: no deadlock, and no failure of a
// store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{
		New: newMemory, NewSubject: newSubject,
		Seam: func(_ *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
			var row sync.Mutex
			s := &hookedStore{}
			s.before = func(string) func() {
				row.Lock()
				s.read()
				between()
				return row.Unlock
			}
			return s, s
		},
	})(t)
}

// misuses are harnesses that must fail whatever store they hold. In the three
// for each raced method, that method is the only one declared wrongly.
func misuses() []mutant.Mutant {
	bad := func(name, fails string, h Harness) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
	}
	rows := make([]mutant.Mutant, 0, 6+3*len(allAtomic))
	rows = append(rows,
		bad("NoNew", "Harness", Harness{NewSubject: newSubject, Atomic: allAtomic}),
		bad("NoNewSubject", "Harness", Harness{New: newMemory, Atomic: allAtomic}),
		bad("UnknownAtomic", "Harness", Harness{New: newMemory, NewSubject: newSubject, Atomic: append(slices.Clone(allAtomic), "List")}),
		bad("NewReturnsNil", "InsertThenList", Harness{
			New:        func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) { return nil, nil },
			NewSubject: newSubject, Atomic: allAtomic,
		}),
		bad("NewReturnsNoCredentialStore", "InsertThenList", Harness{
			New:        func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) { return nil, NewMemoryStore() },
			NewSubject: newSubject, Atomic: allAtomic,
		}),
		bad("NewReturnsNoHandleStore", "InsertThenList", Harness{
			New:        func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) { return NewMemoryStore(), nil },
			NewSubject: newSubject, Atomic: allAtomic,
		}),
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
