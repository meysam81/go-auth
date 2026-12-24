package attempttest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// held returns the window of key, open or closed.
func (m *MemoryStore) held(key string) (attempt.Count, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.windows[key]
	return c, ok
}

// write puts c under key whatever is there.
func (m *MemoryStore) write(key string, c attempt.Count) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.windows == nil {
		m.windows = make(map[string]attempt.Count)
	}
	m.windows[key] = c
}

func (m *MemoryStore) forget(key string) {
	m.forgetIf(key, func(attempt.Count) bool { return true })
}

// forgetIf deletes the window of key when it matches, in one step, and reports
// whether it did.
func (m *MemoryStore) forgetIf(key string, match func(held attempt.Count) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	held, ok := m.windows[key]
	if !ok || !match(held) {
		return false
	}
	delete(m.windows, key)
	return true
}

// matching returns the counted keys that match.
func (m *MemoryStore) matching(match func(key string) bool) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for key := range m.windows {
		if match(key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// closed returns at most limit keys whose window is closed at before.
func (m *MemoryStore) closed(before time.Time, limit int) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for key, c := range m.windows {
		if len(keys) < limit && !c.ResetAt.After(before) {
			keys = append(keys, key)
		}
	}
	return keys
}

// unmarkIf removes the marks that match.
func (m *MemoryStore) unmarkIf(match func(key string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.marks {
		if match(key) {
			delete(m.marks, key)
		}
	}
}

func (m *MemoryStore) isMarked(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.marks[key]
	return ok
}

// putMark marks key at any instant and reports whether it was not marked.
func (m *MemoryStore) putMark(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.marks == nil {
		m.marks = make(map[string]time.Time)
	}
	_, ok := m.marks[key]
	m.marks[key] = future
	return !ok
}

type (
	hitFunc    func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error)
	resetFunc  func(s *brokenStore, key string) error
	peekFunc   func(s *brokenStore, key string, now time.Time) (attempt.Count, error)
	sweepFunc  func(s *brokenStore, before time.Time, limit int) (int, error)
	markFunc   func(s *brokenStore, key string, now time.Time) error
	markedFunc func(s *brokenStore, keys []string) (bool, error)
	unmarkFunc func(s *brokenStore, keys []string) error
)

// methods are the methods a broken store replaces.
type methods struct {
	hit    hitFunc
	reset  resetFunc
	peek   peekFunc
	sweep  sweepFunc
	mark   markFunc
	marked markedFunc
	unmark unmarkFunc
}

// brokenStore is the memory store with some methods replaced. A broken store is
// wrong in its logic only: every access takes the lock, or the race detector
// would end the child for another reason than the suite.
type brokenStore struct {
	MemoryStore
	methods
	ctx     context.Context // the subtest's
	between func()
	pending atomic.Pointer[func()] // a write that was answered and not yet made
}

func (s *brokenStore) rightHit(key string, w time.Duration, now time.Time) (attempt.Count, error) {
	return s.MemoryStore.Hit(s.ctx, key, w, now)
}

func (s *brokenStore) rightReset(key string) error {
	return s.MemoryStore.Reset(s.ctx, key)
}

func (s *brokenStore) rightPeek(key string, now time.Time) (attempt.Count, error) {
	return s.MemoryStore.Peek(s.ctx, key, now)
}

func (s *brokenStore) rightSweep(before time.Time, limit int) (int, error) {
	return s.MemoryStore.Sweep(s.ctx, before, limit)
}

func (s *brokenStore) rightMark(key string, now time.Time) error {
	return s.MemoryStore.Mark(s.ctx, key, now)
}

func (s *brokenStore) rightMarked(keys []string) (bool, error) {
	return s.MemoryStore.Marked(s.ctx, keys)
}

func (s *brokenStore) rightUnmark(keys []string) error {
	return s.MemoryStore.Unmark(s.ctx, keys)
}

// settle makes the write that an earlier call answered for.
func (s *brokenStore) settle() {
	if write := s.pending.Swap(nil); write != nil {
		(*write)()
	}
}

func (s *brokenStore) Hit(_ context.Context, key string, w time.Duration, now time.Time) (attempt.Count, error) {
	s.settle()
	if s.hit == nil {
		return s.rightHit(key, w, now)
	}
	return s.hit(s, key, w, now)
}

func (s *brokenStore) Reset(_ context.Context, key string) error {
	s.settle()
	if s.reset == nil {
		return s.rightReset(key)
	}
	return s.reset(s, key)
}

func (s *brokenStore) Peek(_ context.Context, key string, now time.Time) (attempt.Count, error) {
	if s.peek == nil {
		return s.rightPeek(key, now)
	}
	return s.peek(s, key, now)
}

func (s *brokenStore) Sweep(_ context.Context, before time.Time, limit int) (int, error) {
	s.settle()
	if s.sweep == nil {
		return s.rightSweep(before, limit)
	}
	return s.sweep(s, before, limit)
}

func (s *brokenStore) Mark(_ context.Context, key string, now time.Time) error {
	s.settle()
	if s.mark == nil {
		return s.rightMark(key, now)
	}
	return s.mark(s, key, now)
}

func (s *brokenStore) Marked(_ context.Context, keys []string) (bool, error) {
	if s.marked == nil {
		return s.rightMarked(keys)
	}
	return s.marked(s, keys)
}

func (s *brokenStore) Unmark(_ context.Context, keys []string) error {
	s.settle()
	if s.unmark == nil {
		return s.rightUnmark(keys)
	}
	return s.unmark(s, keys)
}

// broken is one rule taken out of a store.
type broken struct {
	name, fails string
	methods     methods
	seam        string // the method that is not atomic; "" declares both atomic
	undeclared  bool   // it claims to be atomic and is not
}

func (b *broken) suite() func(*testing.T) {
	open := func(t *testing.T, between func()) attempt.Counter {
		t.Helper()
		return &brokenStore{ctx: t.Context(), methods: b.methods, between: between}
	}
	h := Harness{Capabilities: everything, Atomic: bothAtomic, New: func(t *testing.T) attempt.Counter {
		if b.undeclared {
			return open(t, untilTwo())
		}
		return open(t, func() {})
	}}
	if b.seam != "" {
		h.Seam = open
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

// next is the window after one more hit of held at now.
func next(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
	if !held.ResetAt.After(now) {
		return attempt.Count{N: 1, ResetAt: now.Add(w)}
	}
	return attempt.Count{N: held.N + 1, ResetAt: held.ResetAt}
}

// hitAs returns a Hit that stores and answers what edit makes of the window it
// found, in one step for one caller. A zero now is refused.
func hitAs(edit func(held attempt.Count, w time.Duration, now time.Time) attempt.Count) hitFunc {
	return func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
		if now.IsZero() {
			return s.rightHit(key, w, now)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.windows == nil {
			s.windows = make(map[string]attempt.Count)
		}
		c := edit(s.windows[key], w, now)
		s.windows[key] = c
		return c, nil
	}
}

// hitInSteps returns a Hit that reads, runs the seam and writes whatever is
// there by then, when when holds for the window it read, and is right otherwise.
func hitInSteps(when func(held attempt.Count, ok bool, now time.Time) bool) hitFunc {
	return func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
		held, ok := s.held(key)
		if now.IsZero() || !when(held, ok, now) {
			return s.rightHit(key, w, now)
		}
		s.between()
		c := next(held, w, now)
		s.write(key, c)
		return c, nil
	}
}

var (
	always   = func(attempt.Count, bool, time.Time) bool { return true }
	onOpen   = func(held attempt.Count, _ bool, now time.Time) bool { return held.ResetAt.After(now) }
	onClosed = func(held attempt.Count, ok bool, now time.Time) bool { return ok && !held.ResetAt.After(now) }
)

// withKey returns every method with each key passed through edit.
func withKey(edit func(string) string) methods {
	all := func(keys []string) []string {
		out := make([]string, 0, len(keys))
		for _, key := range keys {
			out = append(out, edit(key))
		}
		return out
	}
	return methods{
		hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			return s.rightHit(edit(key), w, now)
		},
		reset: func(s *brokenStore, key string) error { return s.rightReset(edit(key)) },
		peek: func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			return s.rightPeek(edit(key), now)
		},
		mark:   func(s *brokenStore, key string, now time.Time) error { return s.rightMark(edit(key), now) },
		marked: func(s *brokenStore, keys []string) (bool, error) { return s.rightMarked(all(keys)) },
		unmark: func(s *brokenStore, keys []string) error { return s.rightUnmark(all(keys)) },
	}
}

// counts and marking are the methods of m that work on one of the two tables.
func (m *methods) counts() methods {
	return methods{hit: m.hit, reset: m.reset, peek: m.peek, sweep: m.sweep}
}

func (m *methods) marking() methods {
	return methods{mark: m.mark, marked: m.marked, unmark: m.unmark}
}

// withNow returns the methods that take an instant with each one passed through
// edit, a zero one left alone.
func withNow(edit func(time.Time) time.Time) methods {
	given := func(at time.Time) time.Time {
		if at.IsZero() {
			return at
		}
		return edit(at)
	}
	return methods{
		hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			return s.rightHit(key, w, given(now))
		},
		peek: func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			return s.rightPeek(key, given(now))
		},
		sweep: func(s *brokenStore, before time.Time, limit int) (int, error) {
			return s.rightSweep(given(before), limit)
		},
		mark: func(s *brokenStore, key string, now time.Time) error { return s.rightMark(key, given(now)) },
	}
}

// droppedZone returns at with its offset dropped when wrong holds for the
// offset: the clock reading, as if it were in UTC.
func droppedZone(wrong func(offset int) bool) func(time.Time) time.Time {
	return func(at time.Time) time.Time {
		if _, offset := at.Zone(); !wrong(offset) {
			return at
		}
		return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
	}
}

func truncated(key string) string { return key[:min(len(key), maxKey-1)] }

func trimmed(key string) string { return strings.TrimRight(key, " ") }

// like is the match of SQL's LIKE operator.
func like(pattern, key string) bool {
	if pattern == "" {
		return key == ""
	}
	if pattern[0] == '%' {
		for i := range len(key) + 1 {
			if like(pattern[1:], key[i:]) {
				return true
			}
		}
		return false
	}
	return key != "" && (pattern[0] == '_' || pattern[0] == key[0]) && like(pattern[1:], key[1:])
}

func resetWhere(match func(reset, key string) bool) resetFunc {
	return func(s *brokenStore, reset string) error {
		for _, key := range s.matching(func(key string) bool { return match(reset, key) }) {
			s.forget(key)
		}
		return nil
	}
}

// sweepWhere returns a Sweep that also takes, or leaves, the windows of which
// takes says so.
func sweepWhere(takes func(closes, before time.Time) bool) sweepFunc {
	return func(s *brokenStore, before time.Time, limit int) (int, error) {
		if before.IsZero() {
			return s.rightSweep(before, limit)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		swept := 0
		for key, c := range s.windows {
			if swept < limit && takes(c.ResetAt, before) {
				delete(s.windows, key)
				swept++
			}
		}
		return swept, nil
	}
}

// sweepInSteps selects, runs the seam and deletes, the close checked again or
// not, and reports what it selected or what it deleted.
func sweepInSteps(checksAgain, reportsSelected bool) sweepFunc {
	return func(s *brokenStore, before time.Time, limit int) (int, error) {
		if before.IsZero() {
			return s.rightSweep(before, limit)
		}
		keys := s.closed(before, limit)
		s.between()
		deleted := 0
		for _, key := range keys {
			if s.forgetIf(key, func(c attempt.Count) bool { return !checksAgain || !c.ResetAt.After(before) }) {
				deleted++
			}
		}
		if reportsSelected {
			return len(keys), nil
		}
		return deleted, nil
	}
}

// brokenStores holds one store for each rule the suite guards.
func brokenStores() []broken {
	folded, spaceless, cut := withKey(strings.ToLower), withKey(trimmed), withKey(truncated)
	anyZone := func(int) bool { return true }
	return slices.Concat(brokenHits(), brokenResets(), brokenPeeks(), brokenSweeps(), brokenMarks(), []broken{
		{name: "StoreClock", fails: "InstantsDecideNotTheWallClock", methods: withNow(func(time.Time) time.Time { return time.Now() })},
		{name: "NowDropsZoneBehindUTC", fails: "InstantsDecideNotTheWallClock", methods: withNow(droppedZone(func(offset int) bool { return offset < 0 }))},
		{name: "NowDropsZoneAheadOfUTC", fails: "InstantsDecideNotTheWallClock", methods: withNow(droppedZone(func(offset int) bool { return offset > 0 }))},
		{name: "PeekDropsZone", fails: "PeekReadsAClosedWindowAsNone", methods: methods{peek: withNow(droppedZone(anyZone)).peek}},
		{name: "SweepDropsZone", fails: "SweepTakesOnlyClosedWindows", methods: methods{sweep: withNow(droppedZone(anyZone)).sweep}},

		{name: "KeysFoldCase", fails: "KeysCompareAsBytes", methods: folded.counts()},
		{name: "KeysTrimSpace", fails: "KeysCompareAsBytes", methods: spaceless.counts()},
		{name: "KeysTruncated", fails: "KeysOf256Bytes", methods: cut.counts()},
		{name: "MarksFoldCase", fails: "MarksCompareAsBytes", methods: folded.marking()},
		{name: "MarksTrimSpace", fails: "MarksCompareAsBytes", methods: spaceless.marking()},
		{name: "MarksTruncated", fails: "MarksCompareAsBytes", methods: cut.marking()},
	})
}

func brokenHits() []broken {
	hit := func(name, fails string, h hitFunc) broken {
		return broken{name: name, fails: fails, methods: methods{hit: h}}
	}
	inSteps := func(name, scenario string, when func(attempt.Count, bool, time.Time) bool) broken {
		b := hit(name, "InterleavedHit/"+scenario, hitInSteps(when))
		b.seam = "Hit"
		return b
	}
	undeclared := func(name, fails string, when func(attempt.Count, bool, time.Time) bool) broken {
		b := hit(name, fails, hitInSteps(when))
		b.undeclared = true
		return b
	}
	return []broken{
		// Counting.
		hit("HitCountsFromZero", "HitsCountFromOne", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			if !held.ResetAt.After(now) {
				return attempt.Count{ResetAt: now.Add(w)}
			}
			return next(held, w, now)
		})),
		hit("HitAnswersBeforeCounting", "HitsCountFromOne", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			c, err := s.rightHit(key, w, now)
			if err == nil {
				c.N--
			}
			return c, err
		}),
		hit("HitCountSaturates", "HitsCountPastAByte", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			c.N = min(c.N, 255)
			return c
		})),
		hit("CloseCutToMillisecond", "HitsCountFromOne", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			c.ResetAt = c.ResetAt.Truncate(time.Millisecond)
			return c
		})),

		// The window and its close.
		hit("SlidingWindow", "CloseNeverMoves", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			c.ResetAt = now.Add(w)
			return c
		})),
		hit("LongerWindowExtends", "LaterWindowIsIgnored", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			if w > window && now.Add(w).After(c.ResetAt) {
				c.ResetAt = now.Add(w)
			}
			return c
		})),
		hit("ShorterWindowCuts", "LaterWindowIsIgnored", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			if now.Add(w).Before(c.ResetAt) {
				c.ResetAt = now.Add(w)
			}
			return c
		})),
		hit("HitReopensOneMicrosecondEarly", "HitAtTheCloseReopens", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			if !held.ResetAt.After(now.Add(time.Microsecond)) {
				held = attempt.Count{}
			}
			return next(held, w, now)
		})),
		hit("HitReopensOneMicrosecondLate", "HitAtTheCloseReopens", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			if held.ResetAt.Equal(now) {
				held.N++
				return held
			}
			return next(held, w, now)
		})),
		hit("ReopenKeepsTheCount", "HitAtTheCloseReopens", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			return attempt.Count{N: held.N + 1, ResetAt: next(held, w, now).ResetAt}
		})),
		hit("ReopenKeepsTheClose", "HitAtTheCloseReopens", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			c := next(held, w, now)
			if held.N > 0 {
				c.ResetAt = held.ResetAt
			}
			return c
		})),
		hit("HitBeforeTheOpeningReopens", "EarlierNowKeepsTheWindow", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			if held.ResetAt.After(now.Add(w)) {
				held = attempt.Count{}
			}
			return next(held, w, now)
		})),
		hit("HitCutsWindowToSeconds", "WindowsOfEveryLength", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			return s.rightHit(key, w.Truncate(time.Second), now)
		}),
		hit("HitCutsLongWindow", "WindowsOfEveryLength", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			return s.rightHit(key, time.Duration(uint32(w.Milliseconds()))*time.Millisecond, now)
		}),
		hit("HitCutsLongWindowInSilence", "WindowsOfEveryLength", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			c, err := s.rightHit(key, w, now)
			if err == nil && w > 60*day && c.N == 1 {
				s.write(key, attempt.Count{N: 1, ResetAt: now.Add(60 * day)})
			}
			return c, err
		}),

		// A zero now is refused, by an error that is no answer about the budget.
		hit("HitAcceptsZeroNow", "HitZeroNowRefused", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				return attempt.Count{}, nil
			}
			return s.rightHit(key, w, now)
		}),
		hit("HitZeroNowIsExceeded", "HitZeroNowRefused", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				return attempt.Count{}, attempt.ErrExceeded
			}
			return s.rightHit(key, w, now)
		}),
		hit("HitZeroNowCountsAndFails", "HitZeroNowRefused", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			c, err := s.rightHit(key, w, now)
			if held, ok := s.held(key); ok && err != nil {
				held.N++
				s.write(key, held)
			}
			return c, err
		}),
		hit("HitZeroNowOpensAndFails", "HitZeroNowRefused", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			c, err := s.rightHit(key, w, now)
			if _, ok := s.held(key); !ok && err != nil {
				s.write(key, attempt.Count{N: 1, ResetAt: future.Add(w)})
			}
			return c, err
		}),
		hit("HitZeroNowAnswersTheCount", "HitZeroNowRefused", func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			c, err := s.rightHit(key, w, now)
			if err != nil {
				c, _ = s.held(key)
			}
			return c, err
		}),

		// One atomic step.
		inSteps("HitReadThenWrite", "FreshKey", always),
		inSteps("HitReadThenWriteOnOpen", "OpenWindow", onOpen),
		inSteps("HitReadThenWriteOnClosed", "ClosedWindow", onClosed),
		undeclared("HitRacesUndeclared", "ConcurrentHit_CountsEveryOne", always),
		undeclared("HitOverClosedRacesUndeclared", "ConcurrentHitOverClosed_CountsEveryOne", onClosed),
		// Kept to the nanosecond and compared with a now that is cut: the instant
		// a caller was told to come back at still finds the window open.
		hit("HitCutsNowButNotTheClose", "HitAtTheCloseReopens", hitAs(func(held attempt.Count, w time.Duration, now time.Time) attempt.Count {
			if !held.ResetAt.After(now.Truncate(time.Microsecond)) {
				return attempt.Count{N: 1, ResetAt: now.Add(w)}
			}
			return attempt.Count{N: held.N + 1, ResetAt: held.ResetAt}
		})),
		{name: "HitReadsTheCountBack", fails: "InterleavedHit/OpenWindow", seam: "Hit", methods: methods{
			hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
				c, err := s.rightHit(key, w, now)
				if err != nil {
					return c, err
				}
				s.between() // another caller counts, and its hit is read as this one's
				held, _ := s.held(key)
				return held, nil
			},
		}},
		{name: "MarkSwallowsZeroNow", fails: "MarkZeroNowRefused", methods: methods{
			mark: func(s *brokenStore, key string, now time.Time) error {
				if now.IsZero() {
					return nil
				}
				return s.rightMark(key, now)
			},
		}},
		{name: "HitWritesOverAReset", fails: "InterleavedHit/ResetInside", seam: "Hit", methods: methods{
			hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
				held, ok := s.held(key)
				if now.IsZero() || !ok {
					return s.rightHit(key, w, now)
				}
				s.between()
				s.mu.Lock()
				defer s.mu.Unlock()
				c := s.windows[key]
				if c.N == 0 { // compare-and-set, but for a row that is gone
					c = held
				}
				c = next(c, w, now)
				s.windows[key] = c
				return c, nil
			},
		}},
		{name: "HitUpdatesASweptRow", fails: "InterleavedHit/SweepInside", seam: "Hit", methods: methods{
			hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
				held, ok := s.held(key)
				if !onClosed(held, ok, now) || now.IsZero() {
					return s.rightHit(key, w, now)
				}
				s.between()
				if _, ok := s.held(key); !ok {
					return next(held, w, now), nil // UPDATE matched no row
				}
				return s.rightHit(key, w, now)
			},
		}},
		{name: "HitSettlesLater", fails: "HitIsVisibleAtOnce", methods: methods{
			hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
				held, _ := s.held(key)
				if now.IsZero() {
					return s.rightHit(key, w, now)
				}
				c := next(held, w, now)
				write := func() { s.write(key, c) }
				s.pending.Store(&write)
				return c, nil
			},
		}},
	}
}

func brokenResets() []broken {
	reset := func(name, fails string, r resetFunc) broken {
		return broken{name: name, fails: fails, methods: methods{reset: r}}
	}
	return []broken{
		reset("ResetByPrefix", "ResetForgetsOneKey", resetWhere(func(reset, key string) bool { return strings.HasPrefix(key, reset) })),
		reset("ResetByPattern", "ResetForgetsOneKey", resetWhere(like)),
		reset("ResetKeepsTheClose", "ResetForgetsOneKey", func(s *brokenStore, key string) error {
			if held, ok := s.held(key); ok {
				held.N = 0
				s.write(key, held)
			}
			return nil
		}),
		reset("ResetDoesNothing", "ResetForgetsOneKey", func(*brokenStore, string) error { return nil }),
		reset("ResetFoldsCase", "KeysCompareAsBytes", resetWhere(strings.EqualFold)),
		reset("ResetUnknownFails", "ResetUnknownIsNil", func(s *brokenStore, key string) error {
			if _, ok := s.held(key); !ok {
				return errors.New("no such key")
			}
			return s.rightReset(key)
		}),
		reset("ResetDeletesMarks", "MarksAndCountsAreApart", func(s *brokenStore, key string) error {
			return errors.Join(s.rightReset(key), s.rightUnmark([]string{key}))
		}),
	}
}

func brokenPeeks() []broken {
	peek := func(name, fails string, p peekFunc) broken {
		return broken{name: name, fails: fails, methods: methods{peek: p}}
	}
	return []broken{
		peek("PeekSpends", "PeekSpendsNothing", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			c, err := s.rightPeek(key, now)
			if err == nil && c.N > 0 {
				s.write(key, attempt.Count{N: c.N + 1, ResetAt: c.ResetAt})
			}
			return c, err
		}),
		peek("PeekOpensAWindow", "PeekSpendsNothing", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if _, ok := s.held(key); !ok && !now.IsZero() {
				s.write(key, attempt.Count{ResetAt: now.Add(window)})
				return attempt.Count{}, nil
			}
			c, err := s.rightPeek(key, now)
			if c.N == 0 {
				c = attempt.Count{}
			}
			return c, err
		}),
		peek("PeekIgnoresTheClose", "PeekReadsAClosedWindowAsNone", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				return s.rightPeek(key, now)
			}
			c, _ := s.held(key)
			return c, nil
		}),
		peek("PeekClosesLate", "PeekReadsAClosedWindowAsNone", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if held, _ := s.held(key); held.ResetAt.Equal(now) {
				return held, nil
			}
			return s.rightPeek(key, now)
		}),
		peek("PeekClosesEarly", "PeekReadsAClosedWindowAsNone", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				return s.rightPeek(key, now)
			}
			return s.rightPeek(key, now.Add(time.Microsecond))
		}),
		peek("PeekDeletesAClosedWindow", "PeekReadsAClosedWindowAsNone", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if held, _ := s.held(key); !now.IsZero() && !held.ResetAt.After(now) {
				s.forget(key)
			}
			return s.rightPeek(key, now)
		}),
		peek("PeekAcceptsZeroNow", "PeekZeroNowRefused", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				return attempt.Count{}, nil
			}
			return s.rightPeek(key, now)
		}),
		peek("PeekZeroNowForgetsAndFails", "PeekZeroNowRefused", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			if now.IsZero() {
				s.forget(key)
			}
			return s.rightPeek(key, now)
		}),
		peek("PeekZeroNowAnswersTheCount", "PeekZeroNowRefused", func(s *brokenStore, key string, now time.Time) (attempt.Count, error) {
			c, err := s.rightPeek(key, now)
			if err != nil {
				c, _ = s.held(key)
			}
			return c, err
		}),
	}
}

func brokenSweeps() []broken {
	sweep := func(name, fails string, sw sweepFunc) broken {
		return broken{name: name, fails: fails, methods: methods{sweep: sw}}
	}
	return []broken{
		sweep("SweepTakesOpenWindows", "SweepTakesOnlyClosedWindows", sweepWhere(func(time.Time, time.Time) bool { return true })),
		sweep("SweepTakesOneMicrosecondEarly", "SweepTakesOnlyClosedWindows", sweepWhere(func(closes, before time.Time) bool {
			return !closes.After(before.Add(time.Microsecond))
		})),
		sweep("SweepLeavesTheBoundary", "SweepTakesOnlyClosedWindows", sweepWhere(time.Time.Before)),
		sweep("SweepDeletesNothing", "SweepTakesOnlyClosedWindows", func(s *brokenStore, before time.Time, limit int) (int, error) {
			if before.IsZero() {
				return s.rightSweep(before, limit)
			}
			return len(s.closed(before, limit)), nil
		}),
		sweep("SweepTakesOpenWindowsInSilence", "SweepTakesOnlyClosedWindows", func(s *brokenStore, before time.Time, limit int) (int, error) {
			n, err := s.rightSweep(before, limit)
			if err == nil && n > 0 {
				for _, key := range s.matching(func(string) bool { return true }) {
					s.forget(key)
				}
			}
			return n, err
		}),
		sweep("SweepReportsNothing", "SweepTakesOnlyClosedWindows", func(s *brokenStore, before time.Time, limit int) (int, error) {
			_, err := s.rightSweep(before, limit)
			return 0, err
		}),
		sweep("SweepIgnoresTheLimit", "SweepHonoursTheLimit", func(s *brokenStore, before time.Time, limit int) (int, error) {
			if limit < 1 {
				return s.rightSweep(before, limit)
			}
			return s.rightSweep(before, 1000)
		}),
		sweep("SweepReportsTheLimit", "SweepHonoursTheLimit", func(s *brokenStore, before time.Time, limit int) (int, error) {
			n, err := s.rightSweep(before, limit)
			if err == nil && n > 0 {
				n = limit
			}
			return n, err
		}),
		sweep("SweepNegativeLimitTakesAll", "SweepHonoursTheLimit", func(s *brokenStore, before time.Time, limit int) (int, error) {
			if limit < 0 {
				limit = 1000
			}
			return s.rightSweep(before, limit)
		}),
		sweep("SweepNegativeLimitTakesAllAndFails", "SweepHonoursTheLimit", func(s *brokenStore, before time.Time, limit int) (int, error) {
			if limit < 0 {
				n, err := s.rightSweep(before, 1000)
				return n, errors.Join(err, errors.New("negative limit"))
			}
			return s.rightSweep(before, limit)
		}),
		sweep("SweepAcceptsZeroInstant", "SweepZeroInstantRefused", func(s *brokenStore, before time.Time, limit int) (int, error) {
			if before.IsZero() {
				return 0, nil
			}
			return s.rightSweep(before, limit)
		}),
		sweep("SweepZeroInstantTakesAllAndFails", "SweepZeroInstantRefused", func(s *brokenStore, before time.Time, limit int) (int, error) {
			n, err := s.rightSweep(before, limit)
			if err != nil {
				for _, key := range s.matching(func(string) bool { return true }) {
					s.forget(key)
				}
			}
			return n, err
		}),
		sweep("SweepZeroInstantReportsWindows", "SweepZeroInstantRefused", func(s *brokenStore, before time.Time, limit int) (int, error) {
			n, err := s.rightSweep(before, limit)
			if err != nil {
				n = 1
			}
			return n, err
		}),
		{name: "SweepRacesUndeclared", fails: "ConcurrentSweepAndHit_WindowStands", methods: methods{
			sweep: func(s *brokenStore, before time.Time, limit int) (int, error) {
				if before.IsZero() {
					return s.rightSweep(before, limit)
				}
				keys := s.closed(before, limit)
				time.Sleep(pause)
				for _, key := range keys {
					s.forget(key)
				}
				return len(keys), nil
			},
		}},
		{name: "SweepSelectsThenDeletes", fails: "InterleavedSweep/ReopenedWindowSurvives", seam: "Sweep", methods: methods{sweep: sweepInSteps(false, false)}},
		{name: "SweepReportsWhatItSelected", fails: "InterleavedSweep/TwoCountOnce", seam: "Sweep", methods: methods{sweep: sweepInSteps(true, true)}},
		{name: "SweepDeletesMarks", fails: "MarksOutliveASweep", methods: methods{
			sweep: func(s *brokenStore, before time.Time, limit int) (int, error) {
				if !before.IsZero() {
					s.unmarkIf(func(string) bool { return true })
				}
				return s.rightSweep(before, limit)
			},
		}},
	}
}

func brokenMarks() []broken {
	mark := func(name, fails string, m methods) broken { return broken{name: name, fails: fails, methods: m} }
	return []broken{
		mark("MarkedReadsOnlyTheFirstKey", "MarkedAnswersOverAnyKey", methods{marked: func(s *brokenStore, keys []string) (bool, error) {
			return s.rightMarked(keys[:1])
		}}),
		mark("MarkedReadsOnlyTheLastKey", "MarkedAnswersOverAnyKey", methods{marked: func(s *brokenStore, keys []string) (bool, error) {
			return s.rightMarked(keys[len(keys)-1:])
		}}),
		mark("MarkedReadsOnlyTheEnds", "MarkedAnswersOverAnyKey", methods{marked: func(s *brokenStore, keys []string) (bool, error) {
			return s.rightMarked([]string{keys[0], keys[len(keys)-1]})
		}}),
		mark("MarkedNeedsEveryKey", "MarkedAnswersOverAnyKey", methods{marked: func(s *brokenStore, keys []string) (bool, error) {
			return !slices.ContainsFunc(keys, func(key string) bool { return !s.isMarked(key) }), nil
		}}),
		mark("MarkedAnswersForAnyMark", "MarkedAnswersOverAnyKey", methods{marked: func(s *brokenStore, _ []string) (bool, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			return len(s.marks) > 0, nil
		}}),
		mark("MarkAgainFails", "MarkedAnswersOverAnyKey", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			if s.isMarked(key) {
				return errors.New("duplicate key")
			}
			return s.rightMark(key, now)
		}}),
		mark("MarkDropsLongKeys", "MarksCompareAsBytes", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			if len(key) == maxKey && !now.IsZero() {
				return nil
			}
			return s.rightMark(key, now)
		}}),
		mark("MarkedMatchesPatterns", "MarksCompareAsBytes", methods{marked: func(s *brokenStore, keys []string) (bool, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			for held := range s.marks {
				if slices.ContainsFunc(keys, func(key string) bool { return like(key, held) }) {
					return true, nil
				}
			}
			return false, nil
		}}),
		mark("UnmarkMatchesPatterns", "MarksCompareAsBytes", methods{unmark: func(s *brokenStore, keys []string) error {
			s.unmarkIf(func(held string) bool {
				return slices.ContainsFunc(keys, func(key string) bool { return like(key, held) })
			})
			return nil
		}}),
		mark("MarkAcceptsZeroNow", "MarkZeroNowRefused", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			if now.IsZero() {
				now = future
			}
			return s.rightMark(key, now)
		}}),
		mark("MarkZeroNowMarksAndFails", "MarkZeroNowRefused", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			if now.IsZero() {
				s.putMark(key)
			}
			return s.rightMark(key, now)
		}}),
		mark("MarkSettlesLater", "MarkIsVisibleAtOnce", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			if now.IsZero() {
				return s.rightMark(key, now)
			}
			write := func() { s.putMark(key) }
			s.pending.Store(&write)
			return nil
		}}),
		mark("UnmarkReadsOnlyTheFirstKey", "UnmarkRemovesAllAndOnlyThem", methods{unmark: func(s *brokenStore, keys []string) error {
			return s.rightUnmark(keys[:1])
		}}),
		mark("UnmarkRemovesEveryMark", "UnmarkRemovesAllAndOnlyThem", methods{unmark: func(s *brokenStore, _ []string) error {
			s.unmarkIf(func(string) bool { return true })
			return nil
		}}),
		mark("UnmarkUnknownFails", "UnmarkRemovesAllAndOnlyThem", methods{unmark: func(s *brokenStore, keys []string) error {
			if !slices.ContainsFunc(keys, s.isMarked) {
				return errors.New("no such mark")
			}
			return s.rightUnmark(keys)
		}}),
		mark("UnmarkIsForEver", "UnmarkRemovesAllAndOnlyThem", methods{
			unmark: func(s *brokenStore, keys []string) error {
				for _, key := range keys {
					if s.isMarked(key) {
						s.write("unmarked "+key, attempt.Count{N: 1, ResetAt: future.Add(1000 * day)})
					}
				}
				return s.rightUnmark(keys)
			},
			mark: func(s *brokenStore, key string, now time.Time) error {
				if _, ok := s.held("unmarked " + key); ok {
					return nil
				}
				return s.rightMark(key, now)
			},
		}),
		mark("MarkCountsAsAHit", "MarksAndCountsAreApart", methods{mark: func(s *brokenStore, key string, now time.Time) error {
			err := s.rightMark(key, now)
			if err == nil {
				_, err = s.rightHit(key, window, now)
			}
			return err
		}}),
		mark("UnmarkResetsTheCount", "MarksAndCountsAreApart", methods{unmark: func(s *brokenStore, keys []string) error {
			for _, key := range keys {
				s.forget(key)
			}
			return s.rightUnmark(keys)
		}}),
		mark("MarkEndsWithTheWindow", "MarksAndCountsAreApart", methods{hit: func(s *brokenStore, key string, w time.Duration, now time.Time) (attempt.Count, error) {
			if held, ok := s.held(key); ok && !held.ResetAt.After(now) && !now.IsZero() {
				s.unmarkIf(func(held string) bool { return held == key })
			}
			return s.rightHit(key, w, now)
		}}),
		{name: "MarkReadThenInsert", fails: "ConcurrentMark_AllSucceed", undeclared: true, methods: methods{
			mark: func(s *brokenStore, key string, now time.Time) error {
				if now.IsZero() || s.isMarked(key) {
					return s.rightMark(key, now)
				}
				s.between()
				if !s.putMark(key) {
					return errors.New("duplicate key")
				}
				return nil
			},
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
		{name: "Keys", methods: withKey(func(key string) string { return key })},
		{name: "Now", methods: withNow(func(now time.Time) time.Time { return now })},
		{name: "Zones", methods: withNow(droppedZone(func(offset int) bool { return offset == 0 }))},
		{name: "HitInOneStep", methods: methods{hit: hitAs(next)}},
		{name: "HitInSteps", methods: methods{hit: hitInSteps(func(attempt.Count, bool, time.Time) bool { return false })}},
		{name: "ResetByEquality", methods: methods{reset: resetWhere(func(reset, key string) bool { return reset == key })}},
		{name: "SweepWhereClosed", methods: methods{sweep: sweepWhere(func(closes, before time.Time) bool { return !closes.After(before) })}},
		{name: "SweepInSteps", seam: "Sweep", methods: methods{sweep: sweepInSteps(true, false)}},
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
	for _, m := range slices.Concat(misuses(), miscapabilities()) {
		caught[m.Fails] = true
	}
	subtests := allSubtests()
	want := make([]string, 0, 1+len(subtests)+8*len(raced))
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
