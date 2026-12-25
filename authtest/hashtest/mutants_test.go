package hashtest

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// held returns the row of subject.
func (m *MemoryStore) held(subject string) (memoryRow, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[subject]
	return r, ok
}

// put stores r for subject whatever is there.
func (m *MemoryStore) put(subject string, r memoryRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = make(map[string]memoryRow)
	}
	m.rows[subject] = r
}

type (
	addFunc   func(s *brokenStore, subject string) error
	writeFunc func(s *brokenStore, subject string, version uint64, encoded string) (bool, error)
	swapFunc  func(s *brokenStore, subject, old, encoded string) (bool, error)
)

// brokenStore is the memory store with one method replaced. A broken store is
// wrong in its logic only: every access takes the lock, or the race detector
// would end the child for another reason than the suite.
type brokenStore struct {
	MemoryStore
	add     addFunc
	write   writeFunc
	swap    swapFunc
	between func()
	race    *overlap // nil but in the subtest an undeclared store must fail
}

func (s *brokenStore) rightWrite(subject string, version uint64, encoded string) (bool, error) {
	return s.writeAt(subject, version, encoded), nil
}

func (s *brokenStore) rightSwap(subject, old, encoded string) (bool, error) {
	return s.swapFrom(subject, old, encoded), nil
}

func (s *brokenStore) Add(ctx context.Context, subject string) error {
	if s.add == nil {
		return s.MemoryStore.Add(ctx, subject)
	}
	return s.add(s, subject)
}

func (s *brokenStore) Write(_ context.Context, subject string, version uint64, encoded string) (bool, error) {
	if s.write == nil {
		return s.race.change(version, func() (bool, error) { return s.rightWrite(subject, version, encoded) })
	}
	return s.write(s, subject, version, encoded)
}

func (s *brokenStore) Swap(_ context.Context, subject, old, encoded string) (bool, error) {
	if s.swap == nil {
		return s.rightSwap(subject, old, encoded)
	}
	return s.swap(s, subject, old, encoded)
}

// broken is one rule taken out of a store.
type broken struct {
	name, fails string
	add         addFunc
	write       writeFunc
	swap        swapFunc
	seam        string // the method that is not atomic; "" declares both atomic
	undeclared  bool   // it claims to be atomic and is not
}

func (b *broken) suite() func(*testing.T) {
	open := func(between func()) *brokenStore {
		return &brokenStore{add: b.add, write: b.write, swap: b.swap, between: between}
	}
	h := Harness{NewSubject: newSubject, Atomic: bothAtomic, New: func(t *testing.T) Store {
		s := open(func() {})
		if b.undeclared && strings.HasSuffix(t.Name(), "/"+b.fails) {
			s.race = newOverlap(b.write == nil && b.fails == "ConcurrentSwapAndWrite_NewPasswordStands")
		}
		return s
	}}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) Store { return open(between) }
		h.Atomic = slices.DeleteFunc(slices.Clone(bothAtomic), func(m string) bool { return m == b.seam })
	}
	return Suite(h)
}

// overlapLimit ends a child whose calls never overlapped.
const overlapLimit = time.Minute

// overlap holds the first call of a race after its first access until the call it
// races has made its own access, so that a store that reads and then writes is
// caught whatever the scheduler does. The calls after those two run free.
type overlap struct {
	reads   atomic.Int32
	read    chan struct{} // closed when a call has read
	rival   chan struct{} // closed when the call it races has read, or has written
	changes bool          // the rival is a Write, not a call of the same method
}

func newOverlap(changes bool) *overlap {
	return &overlap{read: make(chan struct{}), rival: make(chan struct{}), changes: changes}
}

// await panics past the limit: a failed subtest would pass for a mutant caught.
func await(c <-chan struct{}, what string) {
	select {
	case <-c:
	case <-time.After(overlapLimit):
		panic("the calls did not overlap: " + what)
	}
}

// hold is what a call does between its two accesses.
func (o *overlap) hold() {
	switch o.reads.Add(1) {
	case 1:
		close(o.read)
		await(o.rival, "no other call came")
	case 2:
		if !o.changes {
			close(o.rival)
		}
	}
}

// change makes a right Write. The one that races a Swap lands between the two
// accesses of the Swap; a first password, at version 0, is a fixture.
func (o *overlap) change(version uint64, write func() (bool, error)) (bool, error) {
	if o == nil || !o.changes || version == 0 {
		return write()
	}
	await(o.read, "no Swap has read")
	defer close(o.rival)
	return write()
}

// gap runs between the two accesses of a call that read r.
func (s *brokenStore) gap(r memoryRow) {
	if s.race != nil && r.version > 0 { // version 0 is a fixture
		s.race.hold()
	}
	s.between()
}

// swapInSteps compares, runs the seam, and then writes what next returns from
// the row that was read and the one that is there by then.
func swapInSteps(next func(read, now memoryRow, encoded string) memoryRow) swapFunc {
	return func(s *brokenStore, subject, old, encoded string) (bool, error) {
		read, ok := s.held(subject)
		if !ok || old == "" || read.encoded != old {
			return false, nil
		}
		s.gap(read)
		now, _ := s.held(subject)
		s.put(subject, next(read, now, encoded))
		return true, nil
	}
}

var (
	// It writes the string and the version it read: a lost update of the row.
	swapReadThenWrite = swapInSteps(func(read, _ memoryRow, encoded string) memoryRow {
		return memoryRow{encoded: encoded, version: read.version}
	})
	// It writes the string alone, over whatever is there by then.
	swapStringOnly = swapInSteps(func(_, now memoryRow, encoded string) memoryRow {
		return memoryRow{encoded: encoded, version: now.version}
	})
)

// swapLosesToSwapsOnly refuses when another Swap came first, and overwrites a
// Write that did.
func swapLosesToSwapsOnly(s *brokenStore, subject, old, encoded string) (bool, error) {
	read, ok := s.held(subject)
	if !ok || old == "" || read.encoded != old {
		return false, nil
	}
	s.gap(read)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.rows[subject]
	if now.version == read.version && now.encoded != old {
		return false, nil // another swap came first
	}
	s.rows[subject] = memoryRow{encoded: encoded, version: now.version}
	return true, nil
}

func writeReadThenWrite(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
	read, ok := s.held(subject)
	if !ok || read.version != version {
		return false, nil
	}
	s.gap(read)
	s.put(subject, memoryRow{encoded: encoded, version: version + 1})
	return true, nil
}

// writeEditing makes the right Write and then edits the row it wrote.
func writeEditing(edit func(before, after memoryRow) memoryRow) writeFunc {
	return func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
		before, _ := s.held(subject)
		ok, err := s.rightWrite(subject, version, encoded)
		if after, _ := s.held(subject); ok {
			s.put(subject, edit(before, after))
		}
		return ok, err
	}
}

// writeWhere writes when allowed says so of the version held and the one asked.
func writeWhere(allowed func(held, asked uint64) bool) writeFunc {
	return func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
		if r, ok := s.held(subject); ok && allowed(r.version, version) {
			version = r.version
		}
		return s.rightWrite(subject, version, encoded)
	}
}

// swapWhere swaps when same says so of the string held and the one asked.
func swapWhere(same func(held, old string) bool) swapFunc {
	return func(s *brokenStore, subject, old, encoded string) (bool, error) {
		if r, _ := s.held(subject); old != "" && r.encoded != "" && same(r.encoded, old) {
			old = r.encoded
		}
		return s.rightSwap(subject, old, encoded)
	}
}

// everySubject applies edit to each row that holds a password but the one of
// subject.
func (s *brokenStore) everySubject(subject string, edit func(memoryRow) memoryRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for other, r := range s.rows {
		if other != subject && r.encoded != "" {
			s.rows[other] = edit(r)
		}
	}
}

func truncated(encoded string) string { return encoded[:min(len(encoded), 100)] }

// brokenStores holds one store for each rule the suite guards.
func brokenStores() []broken {
	return []broken{
		{name: "AddStartsAtOne", fails: "AddHasNoPassword", add: func(s *brokenStore, subject string) error {
			err := s.MemoryStore.Add(context.Background(), subject)
			if err == nil {
				s.put(subject, memoryRow{version: 1})
			}
			return err
		}},

		// What a Write stores, and when.
		{name: "WriteKeepsTheVersion", fails: "WriteSetsAndRaisesTheVersion", write: writeEditing(func(before, after memoryRow) memoryRow {
			after.version = before.version
			return after
		})},
		{name: "WriteOfTheSameStringKeepsTheVersion", fails: "WriteSetsAndRaisesTheVersion", write: writeEditing(func(before, after memoryRow) memoryRow {
			if before.encoded == after.encoded {
				return before
			}
			return after
		})},
		{name: "WriteTruncates", fails: "StringsRoundTrip", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			return s.rightWrite(subject, version, truncated(encoded))
		}},
		{name: "SwapTruncates", fails: "StringsRoundTrip", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			return s.rightSwap(subject, old, truncated(encoded))
		}},
		{name: "WriteIgnoresTheVersion", fails: "WriteAtAnotherVersionChangesNothing", write: writeWhere(func(uint64, uint64) bool { return true })},
		{name: "WriteAcceptsALaterVersion", fails: "WriteAtAnotherVersionChangesNothing", write: writeWhere(func(held, asked uint64) bool { return asked > held })},
		{name: "WriteAcceptsAnEarlierVersion", fails: "WriteAtAnotherVersionChangesNothing", write: writeWhere(func(held, asked uint64) bool { return asked < held })},
		{name: "WriteAcceptsAnyVersionAtZero", fails: "WriteAtAnotherVersionChangesNothing", write: writeWhere(func(held, _ uint64) bool { return held == 0 })},
		{name: "WriteRefusedStillRemoves", fails: "WriteAtAnotherVersionChangesNothing", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			ok, err := s.rightWrite(subject, version, encoded)
			if r, there := s.held(subject); there && !ok && encoded == "" {
				r.encoded = ""
				s.put(subject, r)
			}
			return ok, err
		}},

		// The version never comes round again.
		{name: "WriteRestartsTheVersion", fails: "RemovalNeverRestartsTheVersion", write: writeEditing(func(before, after memoryRow) memoryRow {
			if before.encoded == "" && before.version > 0 {
				after.version = 1
			}
			return after
		})},
		{name: "RemovalKeepsTheVersion", fails: "RemovalNeverRestartsTheVersion", write: writeEditing(func(before, after memoryRow) memoryRow {
			if after.encoded == "" {
				after.version = before.version
			}
			return after
		})},
		{name: "RemovalResetsTheVersion", fails: "RemovalNeverRestartsTheVersion", write: writeEditing(func(_, after memoryRow) memoryRow {
			if after.encoded == "" {
				after.version = 0
			}
			return after
		})},

		// A Swap is the same password under another string.
		{name: "SwapRaisesTheVersion", fails: "SwapKeepsTheVersion", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			ok, err := s.rightSwap(subject, old, encoded)
			if r, _ := s.held(subject); ok {
				r.version++
				s.put(subject, r)
			}
			return ok, err
		}},
		{name: "SwapIgnoresOld", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(func(string, string) bool { return true })},
		{name: "SwapFoldsCase", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(strings.EqualFold)},
		{name: "SwapTrimsSpace", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(func(held, old string) bool { return held == strings.TrimRight(old, " ") })},
		{name: "SwapMatchesAPrefix", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(strings.HasPrefix)},
		{name: "SwapMatchesAPattern", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(func(held, old string) bool {
			start, isPattern := strings.CutSuffix(old, "%")
			return isPattern && strings.HasPrefix(held, start)
		})},
		{name: "SwapIgnoresTheLastByte", fails: "SwapOfAnotherStringChangesNothing", swap: swapWhere(func(held, old string) bool {
			return len(held) == len(old) && held[:len(held)-1] == old[:len(old)-1]
		})},
		{name: "SwapOfNothingRemoves", fails: "SwapOfAnotherStringChangesNothing", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			if r, ok := s.held(subject); ok && old == "" && r.encoded != "" {
				s.put(subject, memoryRow{version: r.version})
			}
			return s.rightSwap(subject, old, encoded)
		}},
		{name: "SwapFromNothing", fails: "SwapNeverSetsAFirstPassword", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			if r, ok := s.held(subject); ok && old == "" && r.encoded == "" {
				s.put(subject, memoryRow{encoded: encoded, version: r.version})
				return true, nil
			}
			return s.rightSwap(subject, old, encoded)
		}},

		// Rows that are not the subject's.
		{name: "WriteCreatesTheSubject", fails: "UnknownSubjectCreatesNothing", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			if _, ok := s.held(subject); !ok {
				s.put(subject, memoryRow{encoded: encoded, version: version + 1})
			}
			return s.rightWrite(subject, version, encoded)
		}},
		{name: "SwapCreatesTheSubject", fails: "UnknownSubjectCreatesNothing", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			if _, ok := s.held(subject); !ok {
				s.put(subject, memoryRow{encoded: encoded})
			}
			return s.rightSwap(subject, old, encoded)
		}},
		{name: "WriteTouchesEverySubject", fails: "SubjectsAreApart", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			ok, err := s.rightWrite(subject, version, encoded)
			if ok {
				s.everySubject(subject, func(r memoryRow) memoryRow {
					if r.version == version {
						return memoryRow{encoded: encoded, version: version + 1}
					}
					return r
				})
			}
			return ok, err
		}},
		{name: "SwapTouchesEverySubject", fails: "SubjectsAreApart", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			ok, err := s.rightSwap(subject, old, encoded)
			if ok {
				s.everySubject(subject, func(r memoryRow) memoryRow {
					if r.encoded == old {
						r.encoded = encoded
					}
					return r
				})
			}
			return ok, err
		}},

		// An adapter that judges a write by its error and not by its affected-row count.
		{name: "WriteReportsARowWhenRefused", fails: "WriteAtAnotherVersionChangesNothing", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			_, err := s.rightWrite(subject, version, encoded)
			return true, err
		}},
		{name: "SwapReportsARowWhenRefused", fails: "SwapOfAnotherStringChangesNothing", swap: func(s *brokenStore, subject, old, encoded string) (bool, error) {
			_, err := s.rightSwap(subject, old, encoded)
			return true, err
		}},

		// Read, then write. Declared atomic, only calls that really race show it.
		{name: "SwapRacesUndeclared", fails: "ConcurrentSwap_OneWinner", swap: swapReadThenWrite, undeclared: true},
		{name: "WriteRacesUndeclared", fails: "ConcurrentWrite_OneWinner", write: writeReadThenWrite, undeclared: true},
		{name: "SwapRacesAWrite", fails: "ConcurrentSwapAndWrite_NewPasswordStands", swap: swapLosesToSwapsOnly, undeclared: true},
		{name: "SwapReadsThenWrites", fails: "InterleavedSwap/OneWinner", swap: swapReadThenWrite, seam: "Swap"},
		{name: "SwapOverwritesAChange", fails: "InterleavedSwap/WriteInside", swap: swapStringOnly, seam: "Swap"},
		{name: "WriteReadsThenWrites", fails: "InterleavedWrite/OneWinner", write: writeReadThenWrite, seam: "Write"},
		{name: "WriteComparesTheString", fails: "InterleavedWrite/SwapInside", seam: "Write", write: func(s *brokenStore, subject string, version uint64, encoded string) (bool, error) {
			read, ok := s.held(subject)
			if !ok || read.version != version {
				return false, nil
			}
			s.gap(read)
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.rows[subject] != read { // the predicate is the string as well
				return false, nil
			}
			s.rows[subject] = memoryRow{encoded: encoded, version: version + 1}
			return true, nil
		}},
	}
}

func TestMutants(t *testing.T) {
	t.Parallel()
	stores := brokenStores()
	mutants := make([]mutant.Mutant, 0, len(stores))
	for i := range stores {
		mutants = append(mutants, mutant.Mutant{Name: stores[i].name, Fails: stores[i].fails, Suite: stores[i].suite()})
	}
	mutant.Run(t, mutants...)
}

// The parts of the broken stores are right when put together without a fault,
// so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	for _, b := range []broken{
		{name: "Neither"},
		{name: "Editing", write: writeEditing(func(_, after memoryRow) memoryRow { return after })},
		{name: "Where", write: writeWhere(func(held, asked uint64) bool { return held == asked }), swap: swapWhere(func(held, old string) bool { return held == old })},
	} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			b.suite()(t)
		})
	}
}

// A subtest that no broken store fails is not known to catch anything.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	caught := make(map[string]bool)
	for _, b := range brokenStores() {
		caught[b.fails] = true
	}
	for _, m := range misuses() {
		caught[m.Fails] = true
	}
	want := make([]string, 0, 1+len(subtests)+3*len(raced))
	want = append(want, "Harness")
	for _, tc := range subtests {
		want = append(want, tc.name)
	}
	for _, m := range raced {
		want = append(want, "Interleaved"+m.method)
		for _, sc := range m.scenarios {
			want = append(want, "Interleaved"+m.method+"/"+sc.name)
		}
	}
	for _, name := range want {
		if !caught[name] {
			t.Errorf("no broken store fails the subtest %s", name)
		}
	}
}
