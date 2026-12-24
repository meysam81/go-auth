package flowtest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
)

// held returns the entry under id.
func (m *MemoryStore) held(id string) (memoryFlow, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.flows[id]
	return e, ok
}

// write puts e under id whatever is there.
func (m *MemoryStore) write(id string, e memoryFlow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flows == nil {
		m.flows = make(map[string]memoryFlow)
	}
	m.flows[id] = e
}

func (m *MemoryStore) remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.flows, id)
}

// live reports whether an entry is there that has not expired at now.
func (m *MemoryStore) live(id string, now time.Time) bool {
	e, ok := m.held(id)
	return ok && e.flow.ExpiresAt.After(now)
}

// rightPut and rightTake are the calls of the memory store.
func (m *MemoryStore) rightPut(id string, f store.Flow, now time.Time) error {
	if err := refusePut(id, f.Kind, now); err != nil {
		return err
	}
	return m.insert(id, f, now)
}

func (m *MemoryStore) rightTake(id, kind string, now time.Time) (store.Flow, error) {
	if now.IsZero() {
		return store.Flow{}, errors.New("zero now")
	}
	return m.consume(id, kind, now)
}

type (
	putFunc  func(s *brokenStore, id string, f store.Flow, now time.Time) error
	takeFunc func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error)
)

// brokenStore is the memory store with one method replaced. A broken store is
// wrong in its logic only: every access takes the lock, or the race detector
// would end the child for another reason than the suite.
type brokenStore struct {
	MemoryStore
	put     putFunc
	take    takeFunc
	between func()
}

func (s *brokenStore) Put(_ context.Context, id string, f store.Flow, now time.Time) error {
	if s.put == nil {
		return s.rightPut(id, f, now)
	}
	return s.put(s, id, f, now)
}

func (s *brokenStore) Take(_ context.Context, id, kind string, now time.Time) (store.Flow, error) {
	if s.take == nil {
		return s.rightTake(id, kind, now)
	}
	return s.take(s, id, kind, now)
}

// broken is one rule taken out of a store.
type broken struct {
	name, fails string
	put         putFunc
	take        takeFunc
	seam        string // the method that is not atomic; "" declares both atomic
	undeclared  bool   // it claims to be atomic and is not
}

func (b *broken) suite() func(*testing.T) {
	open := func(between func()) store.FlowStore {
		return &brokenStore{put: b.put, take: b.take, between: between}
	}
	h := Harness{Atomic: bothAtomic, New: func(*testing.T) store.FlowStore {
		if b.undeclared {
			return open(untilTwo())
		}
		return open(func() {})
	}}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) store.FlowStore { return open(between) }
		h.Atomic = slices.DeleteFunc(slices.Clone(bothAtomic), func(m string) bool { return m == b.seam })
	}
	return Suite(h)
}

// untilTwo returns a function that holds its first caller until a second one
// has come, at most 100 ms: two callers that read before either writes.
func untilTwo() func() {
	var callers atomic.Int32
	second := make(chan struct{})
	return func() {
		if callers.Add(1) == 2 {
			close(second)
		}
		select {
		case <-second:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// putReadThenWrite is a look-up, then a write whatever is there by then.
func putReadThenWrite(s *brokenStore, id string, f store.Flow, now time.Time) error {
	if err := refusePut(id, f.Kind, now); err != nil {
		return err
	}
	if s.live(id, now) {
		return store.ErrDuplicate
	}
	s.between()
	f.Payload = bytes.Clone(f.Payload)
	s.write(id, memoryFlow{flow: f})
	return nil
}

// takeInSteps reads the flow, runs step, and marks it whatever is there by then.
func takeInSteps(step func(s *brokenStore, id string)) takeFunc {
	return func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
		e, ok := s.held(id)
		if !ok || e.used || e.flow.Kind != kind || now.IsZero() || !s.live(id, now) {
			return s.rightTake(id, kind, now) // a refusal
		}
		step(s, id)
		s.write(id, memoryFlow{flow: store.Flow{Kind: kind, ExpiresAt: e.flow.ExpiresAt}, used: true})
		return e.flow, nil
	}
}

var takeReadThenWrite = takeInSteps(func(s *brokenStore, _ string) { s.between() })

// takeKindWhere returns a Take that also takes a flow whose kind same matches
// with the asked one.
func takeKindWhere(same func(held, asked string) bool) takeFunc {
	return func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
		if e, ok := s.held(id); ok && same(e.flow.Kind, kind) {
			kind = e.flow.Kind
		}
		return s.rightTake(id, kind, now)
	}
}

// withID returns both methods with every id passed through edit.
func withID(edit func(string) string) (putFunc, takeFunc) {
	return func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if err := refusePut(id, f.Kind, now); err != nil {
				return err
			}
			return s.insert(edit(id), f, now)
		}, func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			return s.rightTake(edit(id), kind, now)
		}
}

// withFlow returns a Put that stores the flow edit returns.
func withFlow(edit func(store.Flow) store.Flow) putFunc {
	return func(s *brokenStore, id string, f store.Flow, now time.Time) error {
		return s.rightPut(id, edit(f), now)
	}
}

// withNow returns both methods with every now passed through edit, a zero one
// left alone.
func withNow(edit func(time.Time) time.Time) (putFunc, takeFunc) {
	return func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if err := refusePut(id, f.Kind, now); err != nil {
				return err
			}
			return s.insert(id, f, edit(now))
		}, func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if now.IsZero() {
				return s.rightTake(id, kind, now)
			}
			return s.consume(id, kind, edit(now))
		}
}

// wallClock returns the clock reading of at as if it were in UTC.
func wallClock(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

// accepting returns a Put that leaves out the refusal of what wrong describes.
func accepting(wrong func(id, kind string, now time.Time) bool) putFunc {
	return func(s *brokenStore, id string, f store.Flow, now time.Time) error {
		if wrong(id, f.Kind, now) {
			return s.insert(id, f, now)
		}
		return s.rightPut(id, f, now)
	}
}

// brokenStores holds one store for each rule the suite guards.
func brokenStores() []broken {
	foldPut, foldTake := withID(strings.ToLower)
	trimPut, trimTake := withID(func(id string) string { return strings.TrimRight(id, " ") })
	composePut, composeTake := withID(func(id string) string { return strings.ReplaceAll(id, "e\u0301", "\u00e9") })
	clockPut, clockTake := withNow(func(time.Time) time.Time { return time.Now() })
	behindPut, behindTake := withNow(func(now time.Time) time.Time {
		if _, offset := now.Zone(); offset < 0 {
			return wallClock(now)
		}
		return now
	})
	aheadPut, aheadTake := withNow(func(now time.Time) time.Time {
		if _, offset := now.Zone(); offset > 0 {
			return wallClock(now)
		}
		return now
	})
	earlyPut, earlyTake := withNow(func(now time.Time) time.Time { return now.Add(30 * time.Minute) })
	dropZone := withFlow(func(f store.Flow) store.Flow { f.ExpiresAt = wallClock(f.ExpiresAt); return f })
	cutPut, cutTake := withID(func(id string) string { return id[:min(len(id), 254)] })
	return []broken{
		// What Put stores.
		{name: "PayloadDropped", fails: "PutThenTake", put: withFlow(func(f store.Flow) store.Flow { f.Payload = nil; return f })},
		{name: "PayloadTruncated", fails: "SizeFloors", put: withFlow(func(f store.Flow) store.Flow {
			f.Payload = f.Payload[:min(len(f.Payload), 64<<10-1)]
			return f
		})},
		{name: "InstantsDropZone", fails: "RoundTripsEveryField", put: dropZone},
		{name: "ExpiryDropsZone", fails: "ExpiredIsNotFound", put: dropZone},
		{name: "InstantsCutToMillisecond", fails: "RoundTripsEveryField", put: withFlow(func(f store.Flow) store.Flow {
			f.ExpiresAt = f.ExpiresAt.Truncate(time.Millisecond)
			return f
		})},

		// A flow is taken once.
		{name: "TakeNeverMarks", fails: "SecondTakeIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			e, _ := s.held(id)
			f, err := s.rightTake(id, kind, now)
			if err == nil {
				s.write(id, e)
			}
			return f, err
		}},
		{name: "TakeReadThenWrite", fails: "InterleavedTake/OneWinner", take: takeReadThenWrite, seam: "Take"},
		{name: "TakeRacesUndeclared", fails: "ConcurrentTake_OneWinner", take: takeReadThenWrite, undeclared: true},
		{name: "TakeLoserGetsAnotherError", fails: "ConcurrentTake_OneWinner", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if e, _ := s.held(id); e.used && !now.IsZero() {
				return store.Flow{}, errors.New("conflict")
			}
			return s.rightTake(id, kind, now)
		}},
		{name: "TakeDeletesThenMarks", fails: "InterleavedTake/HeldIDStaysHeld", seam: "Take", take: takeInSteps(func(s *brokenStore, id string) {
			s.remove(id)
			s.between()
		})},

		// Expiry is judged by now, and is exclusive.
		{name: "TakeIgnoresExpiry", fails: "ExpiredIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if now.IsZero() {
				return s.rightTake(id, kind, now)
			}
			return s.consume(id, kind, time.Time{})
		}},
		{name: "TakeExpiryInclusive", fails: "ExpiryBoundary", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if now.IsZero() {
				return s.rightTake(id, kind, now)
			}
			return s.consume(id, kind, now.Add(-1))
		}},
		{name: "StoreClock", fails: "InstantsDecideNotTheWallClock", put: clockPut, take: clockTake},
		{name: "NowDropsZoneBehindUTC", fails: "InstantsDecideNotTheWallClock", put: behindPut, take: behindTake},
		{name: "NowDropsZoneAheadOfUTC", fails: "InstantsDecideNotTheWallClock", put: aheadPut, take: aheadTake},
		{name: "PutFreesIDEarly", fails: "InstantsDecideNotTheWallClock", put: earlyPut},
		{name: "TakeExpiresEarly", fails: "InstantsDecideNotTheWallClock", take: earlyTake},

		// A refused Take answers ErrNotFound and writes nothing.
		{name: "TakeIgnoresKind", fails: "OtherKindLeavesFlowUsable", take: func(s *brokenStore, id, _ string, now time.Time) (store.Flow, error) {
			e, _ := s.held(id)
			return s.rightTake(id, e.flow.Kind, now)
		}},
		{name: "TakeFoldsKind", fails: "OtherKindLeavesFlowUsable", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if e, _ := s.held(id); strings.EqualFold(e.flow.Kind, kind) {
				kind = e.flow.Kind
			}
			return s.rightTake(id, kind, now)
		}},
		{name: "TakeMatchesKindPrefix", fails: "OtherKindLeavesFlowUsable", take: takeKindWhere(func(held, asked string) bool {
			return asked != "" && strings.HasPrefix(held, asked)
		})},
		{name: "TakeMatchesLongerKind", fails: "OtherKindLeavesFlowUsable", take: takeKindWhere(func(held, asked string) bool {
			return asked != held+" " && strings.HasPrefix(asked, held)
		})},
		{name: "TakeTrimsKind", fails: "OtherKindLeavesFlowUsable", take: takeKindWhere(func(held, asked string) bool {
			return held == strings.TrimRight(asked, " ")
		})},
		{name: "TakeEmptyKindMatchesAny", fails: "OtherKindLeavesFlowUsable", take: takeKindWhere(func(_, asked string) bool { return asked == "" })},
		{name: "TakeOtherKindConsumes", fails: "OtherKindLeavesFlowUsable", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			if e, ok := s.held(id); ok && err != nil && e.flow.Kind != kind {
				e.used = true
				s.write(id, e)
			}
			return f, err
		}},
		{name: "TakeExpiredDeletes", fails: "RefusedTakeWritesNothing", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			if e, _ := s.held(id); err != nil && !e.used && !now.IsZero() && !s.live(id, now) {
				s.remove(id)
			}
			return f, err
		}},
		{name: "TakeAgainFreesID", fails: "RefusedTakeWritesNothing", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			if e, _ := s.held(id); err != nil && e.used {
				s.remove(id)
			}
			return f, err
		}},
		{name: "TakeUnknownAnswersNil", fails: "UnknownIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if _, ok := s.held(id); !ok && !now.IsZero() {
				return store.Flow{}, nil
			}
			return s.rightTake(id, kind, now)
		}},

		{name: "TakeNotFoundIsAlsoDuplicate", fails: "SecondTakeIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			if errors.Is(err, store.ErrNotFound) {
				err = errors.Join(err, store.ErrDuplicate)
			}
			return f, err
		}},

		// A zero now is refused, by an error that is no answer about the id.
		{name: "PutZeroNowIsDuplicate", fails: "ZeroNowRefused", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if now.IsZero() {
				return store.ErrDuplicate
			}
			return s.rightPut(id, f, now)
		}},
		{name: "TakeAcceptsZeroNow", fails: "ZeroNowRefused", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			return s.consume(id, kind, now)
		}},
		{name: "TakeZeroNowIsNotFound", fails: "ZeroNowRefused", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			if now.IsZero() {
				return store.Flow{}, store.ErrNotFound
			}
			return s.rightTake(id, kind, now)
		}},
		{name: "TakeZeroNowLeaksFlow", fails: "ZeroNowRefused", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			if e, _ := s.held(id); now.IsZero() {
				f = e.flow
			}
			return f, err
		}},
		{name: "PutAcceptsZeroNow", fails: "ZeroNowRefused", put: accepting(func(_, _ string, now time.Time) bool { return now.IsZero() })},

		// An id is held until its flow expires.
		{name: "PutOverwrites", fails: "PutExistingID_ErrDuplicate", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if err := refusePut(id, f.Kind, now); err != nil {
				return err
			}
			s.write(id, memoryFlow{flow: f})
			return nil
		}},
		{name: "PutRefusedMovesExpiry", fails: "PutExistingID_ErrDuplicate", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			err := s.rightPut(id, f, now)
			if e, ok := s.held(id); ok && err != nil {
				e.flow.ExpiresAt = f.ExpiresAt
				s.write(id, e)
			}
			return err
		}},
		{name: "PutRefusedReplacesPayload", fails: "PutExistingID_ErrDuplicate", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			err := s.rightPut(id, f, now)
			if e, ok := s.held(id); ok && err != nil {
				e.flow.Payload = bytes.Clone(f.Payload)
				s.write(id, e)
			}
			return err
		}},
		{name: "PutReadThenWrite", fails: "InterleavedPut/OneWinner", put: putReadThenWrite, seam: "Put"},
		{name: "PutRacesUndeclared", fails: "ConcurrentPut_OneWinner", put: putReadThenWrite, undeclared: true},
		{name: "PutOverExpiredReadThenWrite", fails: "InterleavedPut/OverExpiredID", seam: "Put", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if _, ok := s.held(id); !ok {
				return s.rightPut(id, f, now)
			}
			return putReadThenWrite(s, id, f, now)
		}},
		{name: "PutAcceptsConsumedID", fails: "PutAfterTake_ErrDuplicate", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if e, _ := s.held(id); e.used {
				s.remove(id)
			}
			return s.rightPut(id, f, now)
		}},
		{name: "PutOverExpiredKeepsMark", fails: "PutOverExpiredID", put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			before, _ := s.held(id)
			err := s.rightPut(id, f, now)
			if err == nil && before.used {
				s.write(id, memoryFlow{flow: f, used: true})
			}
			return err
		}},

		// Declared atomic and not: only real concurrency can catch these.
		{name: "PutOverExpiredRacesUndeclared", fails: "ConcurrentPutOverExpired_AtMostOne", undeclared: true, put: func(s *brokenStore, id string, f store.Flow, now time.Time) error {
			if _, ok := s.held(id); !ok {
				return s.rightPut(id, f, now)
			}
			return putReadThenWrite(s, id, f, now)
		}},
		{name: "TakeDeletesThenMarksUndeclared", fails: "ConcurrentPutAndTake_IDStaysHeld", undeclared: true, take: takeInSteps(func(s *brokenStore, id string) {
			s.remove(id)
			s.between()
		})},
		{name: "TakeMatchesPrefix", fails: "UnknownIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			s.mu.Lock()
			for held := range s.flows {
				if strings.HasPrefix(held, id) {
					id = held
					break
				}
			}
			s.mu.Unlock()
			return s.rightTake(id, kind, now)
		}},
		{name: "TakeAnswersPrefixUnspent", fails: "UnknownIsNotFound", take: func(s *brokenStore, id, kind string, now time.Time) (store.Flow, error) {
			f, err := s.rightTake(id, kind, now)
			s.mu.Lock()
			defer s.mu.Unlock()
			for held, e := range s.flows {
				if held != id && strings.HasPrefix(held, id) {
					return e.flow, nil // and leaves it there
				}
			}
			return f, err
		}},

		// What Put refuses, and how ids compare.
		{name: "PutAcceptsEmptyID", fails: "PutRefusesEmptyAndOverlongIDAndEmptyKind", put: accepting(func(id, _ string, _ time.Time) bool { return id == "" })},
		{name: "PutAcceptsLongID", fails: "PutRefusesEmptyAndOverlongIDAndEmptyKind", put: accepting(func(id, _ string, _ time.Time) bool { return len(id) > maxID })},
		{name: "PutCountsCharacters", fails: "PutRefusesEmptyAndOverlongIDAndEmptyKind", put: accepting(func(id, _ string, _ time.Time) bool {
			return len(id) > maxID && utf8.RuneCountInString(id) <= maxID
		})},
		{name: "PutAcceptsEmptyKind", fails: "PutRefusesEmptyAndOverlongIDAndEmptyKind", put: accepting(func(_, kind string, _ time.Time) bool { return kind == "" })},
		{name: "PutAcceptsInvalidUTF8", fails: "PutRefusesInvalidUTF8AndNULID", put: accepting(func(id, _ string, _ time.Time) bool { return !utf8.ValidString(id) })},
		{name: "PutAcceptsNUL", fails: "PutRefusesInvalidUTF8AndNULID", put: accepting(func(id, _ string, _ time.Time) bool { return strings.ContainsRune(id, 0) })},
		{name: "IDsFoldCase", fails: "IDsCompareAsBytes", put: foldPut, take: foldTake},
		{name: "IDsTrimSpace", fails: "IDsCompareAsBytes", put: trimPut, take: trimTake},
		{name: "IDsNormalize", fails: "IDsCompareAsBytes", put: composePut, take: composeTake},
		{name: "IDsTruncated", fails: "SizeFloors", put: cutPut, take: cutTake},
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
	same := func(id string) string { return id }
	put, take := withID(same)
	nowPut, nowTake := withNow(func(now time.Time) time.Time { return now })
	// The contract leaves both open: a store may refuse a flow that is expired
	// when it is put, and may never free an id.
	strict := func(s *brokenStore, id string, f store.Flow, now time.Time) error {
		if _, ok := s.held(id); ok && !now.IsZero() {
			return store.ErrDuplicate
		}
		if !f.ExpiresAt.After(now) {
			return errors.New("expired")
		}
		return s.rightPut(id, f, now)
	}
	for _, b := range []broken{
		{name: "Neither"},
		{name: "IDs", put: put, take: take},
		{name: "Now", put: nowPut, take: nowTake},
		{name: "Strict", put: strict},
		{name: "Flow", put: withFlow(func(f store.Flow) store.Flow { return f })},
		{name: "Refusals", put: accepting(func(string, string, time.Time) bool { return false })},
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
