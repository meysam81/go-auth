package attempttest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

// maxKey is the longest key a store holds, in bytes.
const maxKey = 256

// raceCallers is how many callers the concurrency subtests start at once.
const raceCallers = 32

// window is how long a window lasts where a subtest does not say otherwise.
const window = time.Hour

const day = 24 * time.Hour

// The instants the subtests pass, far from the wall clock on both sides, so a
// store that reads its own clock fails. Both sit at an odd microsecond count
// with a remainder below the microsecond, which a store may drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

// exact is an instant every store keeps as it is, for the subtests that go to
// either side of a close.
var exact = future.Truncate(time.Microsecond)

// zones are far from UTC on both sides. A server's local clock may give any
// now in one, and a store that keeps the clock reading and drops the offset
// moves every close by hours.
var zones = []*time.Location{time.UTC, time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)}

// subtest is one rule of the storage contract that one store proves alone; a
// failure names the rule.
type subtest struct {
	name  string
	needs Capabilities
	run   func(t *testing.T, s probe)
}

var counterSubtests = []subtest{
	{name: "HitsCountFromOne", run: hitsCountFromOne},
	{name: "HitsCountPastAByte", run: hitsCountPastAByte},
	{name: "CloseNeverMoves", run: closeNeverMoves},
	{name: "LaterWindowIsIgnored", run: laterWindowIsIgnored},
	{name: "HitAtTheCloseReopens", run: hitAtTheCloseReopens},
	{name: "EarlierNowKeepsTheWindow", run: earlierNowKeepsTheWindow},
	{name: "InstantsDecideNotTheWallClock", run: instantsDecide},
	{name: "WindowsOfEveryLength", run: windowsOfEveryLength},
	{name: "HitZeroNowRefused", run: hitZeroNowRefused},
	{name: "ResetForgetsOneKey", run: resetForgetsOneKey},
	{name: "ResetUnknownIsNil", run: resetUnknownIsNil},
	{name: "KeysCompareAsBytes", run: keysCompareAsBytes},
	{name: "KeysOf256Bytes", run: keysOf256Bytes},
	{name: "ConcurrentHit_CountsEveryOne", run: concurrentHit},
	{name: "ConcurrentHitOverClosed_CountsEveryOne", run: concurrentHitOverClosed},

	{name: "PeekSpendsNothing", needs: peeks, run: peekSpendsNothing},
	{name: "PeekReadsAClosedWindowAsNone", needs: peeks, run: peekReadsAClosedWindowAsNone},
	{name: "PeekZeroNowRefused", needs: peeks, run: peekZeroNowRefused},
	{name: "HitIsVisibleAtOnce", needs: peeks, run: hitIsVisibleAtOnce},

	{name: "SweepTakesOnlyClosedWindows", needs: sweeps, run: sweepTakesOnlyClosedWindows},
	{name: "SweepHonoursTheLimit", needs: sweeps, run: sweepHonoursTheLimit},
	{name: "SweepZeroInstantRefused", needs: sweeps, run: sweepZeroInstantRefused},
	{name: "ConcurrentSweepAndHit_WindowStands", needs: sweeps, run: concurrentSweepAndHit},
}

var (
	peeks  = Capabilities{Peek: true}
	sweeps = Capabilities{Sweep: true}
)

func allSubtests() []subtest { return slices.Concat(counterSubtests, marksSubtests) }

// interleaving is one forced interleaving of a raced method; see
// [mutant.Scenario].
type interleaving struct {
	name  string
	needs Capabilities
	run   func(t *testing.T, s probe, race func(first, second func()))
}

// raced holds the raced methods of the contract, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each.
var raced = []struct {
	method    string
	needs     Capabilities
	scenarios []interleaving
}{
	{method: "Hit", scenarios: []interleaving{
		{name: "FreshKey", run: hitInsideHitOfFreshKey},
		{name: "OpenWindow", run: hitInsideHitOfOpenWindow},
		{name: "ClosedWindow", run: hitInsideHitOfClosedWindow},
		{name: "ResetInside", run: resetInsideHit},
		{name: "SweepInside", needs: sweeps, run: sweepInsideHit},
	}},
	{method: "Sweep", needs: sweeps, scenarios: []interleaving{
		{name: "ReopenedWindowSurvives", run: hitInsideSweep},
		{name: "TwoCountOnce", run: sweepInsideSweep},
	}},
}

// Suite returns a test that proves the store of h. Run it from your own test
// against your database-backed store:
//
//	func TestAttempts(t *testing.T) {
//		attempttest.Suite(attempttest.Harness{
//			New:          func(t *testing.T) attempt.Counter { return newSQLAttempts(t) },
//			Capabilities: attempttest.Capabilities{Peek: true, Sweep: true, Marks: true},
//			Atomic:       []string{"Hit", "Sweep"},
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness and ends the suite, and a subtest of a
// capability that is not declared does not exist.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(t, races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range allSubtests() {
			if h.Capabilities.covers(tc.needs) {
				t.Run(tc.name, func(t *testing.T) { tc.run(t, newProbe(t, h.New(t), h.Capabilities)) })
			}
		}
		for _, m := range raced {
			if !h.Capabilities.covers(m.needs) {
				continue
			}
			scenarios := make([]mutant.Scenario, 0, len(m.scenarios))
			for _, sc := range m.scenarios {
				if !h.Capabilities.covers(sc.needs) {
					continue
				}
				scenarios = append(scenarios, mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						sc.run(t, newProbe(t, h.Seam(t, between), h.Capabilities), race)
					},
				})
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the store under test and states what each call must answer. The
// interface of a capability that is not declared is nil.
type probe struct {
	ctx     context.Context // the subtest's
	counter attempt.Counter
	peeker  attempt.Peeker
	sweeper attempt.Sweeper
	marks   attempt.Marks
}

func newProbe(t *testing.T, s attempt.Counter, declared Capabilities) probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	p := probe{ctx: t.Context(), counter: s}
	var peeks, sweeps, marks bool
	p.peeker, peeks = s.(attempt.Peeker)
	p.sweeper, sweeps = s.(attempt.Sweeper)
	p.marks, marks = s.(attempt.Marks)
	if (Capabilities{Peek: peeks, Sweep: sweeps, Marks: marks}) != declared {
		t.Fatalf("this store, a %T, does not implement what Capabilities declares: %+v", s, declared)
	}
	return p
}

func newKey(t *testing.T) string {
	t.Helper()
	return roundtrip.ID(t, "attempt-")
}

// hit requires that one more attempt is answered with want.
func (p probe) hit(t *testing.T, why, key string, w time.Duration, now time.Time, want attempt.Count) {
	t.Helper()
	got, err := p.counter.Hit(p.ctx, key, w, now)
	if err != nil {
		t.Fatalf("%s: Hit at %v: %v", why, now, err)
	}
	requireCount(t, why+": Hit", got, want)
}

func requireCount(t *testing.T, what string, got, want attempt.Count) {
	t.Helper()
	if field := roundtrip.Diff(got, want); field != "" {
		t.Fatalf("%s: %s differs: got %+v, want %+v", what, field, got, want)
	}
}

// open makes hits attempts under key at now and returns the window they opened.
func (p probe) open(t *testing.T, key string, hits int, now time.Time) attempt.Count {
	t.Helper()
	c := attempt.Count{ResetAt: now.Add(window)}
	for c.N < hits {
		c.N++
		p.hit(t, "a hit that prepares the subtest", key, window, now, c)
	}
	return c
}

func (p probe) reset(t *testing.T, why, key string) {
	t.Helper()
	if err := p.counter.Reset(p.ctx, key); err != nil {
		t.Fatalf("%s: Reset: %v", why, err)
	}
}

func (p probe) peek(t *testing.T, why, key string, now time.Time, want attempt.Count) {
	t.Helper()
	got, err := p.peeker.Peek(p.ctx, key, now)
	if err != nil {
		t.Fatalf("%s: Peek at %v: %v", why, now, err)
	}
	requireCount(t, why+": Peek", got, want)
}

func (p probe) sweep(t *testing.T, why string, before time.Time, limit, want int) {
	t.Helper()
	got, err := p.sweeper.Sweep(p.ctx, before, limit)
	if err != nil {
		t.Fatalf("%s: Sweep before %v, limit %d: %v", why, before, limit, err)
	}
	if got != want {
		t.Fatalf("%s: Sweep before %v, limit %d, reported %d windows, want %d", why, before, limit, got, want)
	}
}

// requireRefusal fails unless err refuses the arguments: an error that a caller
// cannot mistake for a budget that ran out.
func requireRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, attempt.ErrExceeded) {
		t.Fatalf("%s: error = %v, want a refusal that does not match attempt.ErrExceeded", what, err)
	}
}

func hitsCountFromOne(t *testing.T, s probe) {
	key := newKey(t)
	for n := 1; n <= 3; n++ {
		s.hit(t, "hits at one instant", key, window, future, attempt.Count{N: n, ResetAt: future.Add(window)})
	}
}

// A column too small for a count, or one that clips what does not fit, stops
// counting, and no budget above that value is ever exceeded (CWE-307).
func hitsCountPastAByte(t *testing.T, s probe) {
	s.open(t, newKey(t), 300, future)
}

// A window that slides never closes for a client that keeps trying, and a
// refusal has no end that anyone can be told.
func closeNeverMoves(t *testing.T, s probe) {
	key := newKey(t)
	c := s.open(t, key, 1, future)
	for _, later := range []time.Duration{time.Minute, 30 * time.Minute, 59 * time.Minute} {
		c.N++
		s.hit(t, "a later hit inside the window", key, window, future.Add(later), c)
	}
}

func laterWindowIsIgnored(t *testing.T, s probe) {
	key := newKey(t)
	c := s.open(t, key, 1, future)
	for _, other := range []time.Duration{3 * window, time.Second, window} {
		c.N++
		s.hit(t, "a later hit with a window of "+other.String(), key, other, future.Add(time.Minute), c)
	}
}

func hitAtTheCloseReopens(t *testing.T, s probe) {
	before, at, after := newKey(t), newKey(t), newKey(t)
	held := attempt.Count{}
	for _, key := range []string{before, at, after} {
		held = s.open(t, key, 2, exact)
	}
	s.hit(t, "one microsecond before the close", before, window, held.ResetAt.Add(-time.Microsecond), attempt.Count{N: 3, ResetAt: held.ResetAt})
	for _, tc := range []struct {
		why, key string
		now      time.Time
	}{
		{"at the close", at, held.ResetAt},
		{"one microsecond after the close", after, held.ResetAt.Add(time.Microsecond)},
	} {
		s.hit(t, tc.why, tc.key, window, tc.now, attempt.Count{N: 1, ResetAt: tc.now.Add(window)})
		s.hit(t, "after the hit "+tc.why, tc.key, window, tc.now, attempt.Count{N: 2, ResetAt: tc.now.Add(window)})
	}

	// The instant a caller is told to come back at is one it can come back at.
	told := newKey(t)
	c, err := s.counter.Hit(s.ctx, told, window, future)
	if err != nil {
		t.Fatalf("Hit at %v: %v", future, err)
	}
	s.hit(t, "at the ResetAt the store returned", told, window, c.ResetAt, attempt.Count{N: 1, ResetAt: c.ResetAt.Add(window)})
}

// Two servers do not agree on the time, and a clock may be set back. Neither
// refills a budget (CWE-307).
func earlierNowKeepsTheWindow(t *testing.T, s probe) {
	key := newKey(t)
	c := s.open(t, key, 2, future)
	for _, now := range []time.Time{future.Add(-time.Second), future.Add(-window), future.Add(-10 * 365 * day), future} {
		c.N++
		s.hit(t, "after a hit at a later instant", key, window, now, c)
	}
}

// A store that reads its own clock sees every window of 2001 as closed and
// every one of 2100 as open, so it fails here whatever its clock says.
func instantsDecide(t *testing.T, s probe) {
	for _, year := range []time.Time{past, future} {
		for _, zone := range zones {
			now, key := year.In(zone), newKey(t)
			c := s.open(t, key, 1, now)
			c.N++
			s.hit(t, "one minute before the close", key, window, now.Add(59*time.Minute), c)
			later := now.Add(61 * time.Minute)
			s.hit(t, "one minute after the close", key, window, later, attempt.Count{N: 1, ResetAt: later.Add(window)})
		}
	}
}

func windowsOfEveryLength(t *testing.T, s probe) {
	for _, w := range []time.Duration{time.Second, 1500 * time.Millisecond, 31 * day, 90 * day} {
		key, closes := newKey(t), exact.Add(w)
		why := "a window of " + w.String()
		s.hit(t, why, key, w, exact, attempt.Count{N: 1, ResetAt: closes})
		s.hit(t, why+", one microsecond before its close", key, w, closes.Add(-time.Microsecond), attempt.Count{N: 2, ResetAt: closes})
		s.hit(t, why+", at its close", key, w, closes, attempt.Count{N: 1, ResetAt: closes.Add(w)})
	}
}

// A window opened at the zero instant is closed for every real now, so a
// caller that forgot its clock would never be counted (CWE-307).
func hitZeroNowRefused(t *testing.T, s probe) {
	fresh, held := newKey(t), newKey(t)
	c := s.open(t, held, 1, future)
	for _, key := range []string{fresh, held} {
		got, err := s.counter.Hit(s.ctx, key, window, time.Time{})
		requireRefusal(t, "Hit at a zero now", err)
		requireCount(t, "Hit at a zero now", got, attempt.Count{})
	}
	c.N++
	s.hit(t, "after a hit at a zero now", held, window, future, c)
	s.hit(t, "after a hit at a zero now of a fresh key", fresh, window, future, attempt.Count{N: 1, ResetAt: future.Add(window)})
}

// Resetting the keys of one account must refill nobody else's budget.
func resetForgetsOneKey(t *testing.T, s probe) {
	for _, target := range []func(key string) string{
		func(key string) string { return key },
		func(key string) string { return key + "%" },     // LIKE: every key that begins with this one
		func(key string) string { return "_" + key[1:] }, // LIKE: any first byte
	} {
		key := newKey(t)
		reset := target(key)
		keys := []string{key, key + "x", key + "%", "_" + key[1:], key[:len(key)-1]}
		c := attempt.Count{}
		for _, k := range keys {
			c = s.open(t, k, 2, future)
		}
		s.reset(t, "a held key", reset)
		now := future.Add(time.Minute)
		for _, k := range keys {
			if k == reset {
				s.hit(t, "after its reset", k, window, now, attempt.Count{N: 1, ResetAt: now.Add(window)})
				continue
			}
			s.hit(t, "after the reset of another key", k, window, now, attempt.Count{N: 3, ResetAt: c.ResetAt})
		}
	}
}

func resetUnknownIsNil(t *testing.T, s probe) {
	key := newKey(t)
	s.reset(t, "an unknown key", key)
	s.reset(t, "an unknown key again", key)
	s.open(t, key, 1, future)
	s.reset(t, "a held key", key)
	s.reset(t, "a key that was reset", key)
}

// spellings are keys that a collation which folds case or ignores padding
// merges (CWE-178).
func spellings(key string) []string { return []string{key, strings.ToUpper(key), key + " "} }

func keysCompareAsBytes(t *testing.T, s probe) {
	keys := spellings(newKey(t))
	c := attempt.Count{}
	for _, key := range keys {
		c = s.open(t, key, 2, future)
	}
	s.reset(t, "one spelling", keys[1])
	for _, key := range keys {
		want := attempt.Count{N: 3, ResetAt: c.ResetAt}
		if key == keys[1] {
			want.N = 1
		}
		s.hit(t, "after the reset of another spelling", key, window, future, want)
	}
}

// longKeys are two of the longest keys, which differ in their last byte only.
func longKeys(t *testing.T) [2]string {
	t.Helper()
	key := newKey(t)
	key += strings.Repeat("a", maxKey-1-len(key))
	return [2]string{key + "1", key + "2"}
}

// A column too short for a key cuts it, and two clients share one budget.
func keysOf256Bytes(t *testing.T, s probe) {
	for _, key := range longKeys(t) {
		s.open(t, key, 2, future)
	}
}

// The attack: guesses sent at the same moment, of which a store that reads and
// then writes counts one (CWE-307, CWE-367).
func concurrentHit(t *testing.T, s probe) {
	s.hitAtOnce(t, newKey(t), future)
}

func concurrentHitOverClosed(t *testing.T, s probe) {
	key := newKey(t)
	closed := s.open(t, key, 3, future)
	s.hitAtOnce(t, key, closed.ResetAt.Add(window))
}

// hitAtOnce hits a key with no open window at now from every caller together.
func (p probe) hitAtOnce(t *testing.T, key string, now time.Time) {
	t.Helper()
	counts, errs := make([]attempt.Count, raceCallers), make([]error, raceCallers)
	atOnce(raceCallers, func(i int) { counts[i], errs[i] = p.counter.Hit(p.ctx, key, window, now) })
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("%d concurrent hits: %v", raceCallers, err)
	}
	slices.SortFunc(counts, func(a, b attempt.Count) int { return a.N - b.N })
	for i, got := range counts {
		requireCount(t, "concurrent hits, sorted by count (each must be one atomic step, never a read then a write)",
			got, attempt.Count{N: i + 1, ResetAt: now.Add(window)})
	}
	p.hit(t, "after the concurrent hits", key, window, now, attempt.Count{N: raceCallers + 1, ResetAt: now.Add(window)})
}

// atOnce makes callers calls at the same moment and returns when all are done.
func atOnce(callers int, call func(caller int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range callers {
		wg.Go(func() {
			<-start
			call(i)
		})
	}
	close(start)
	wg.Wait()
}

func peekSpendsNothing(t *testing.T, s probe) {
	key, unknown := newKey(t), newKey(t)
	c := s.open(t, key, 2, future)
	for range 10 {
		s.peek(t, "a held key", key, future, c)
		s.peek(t, "an unknown key", unknown, future, attempt.Count{})
	}
	c.N++
	s.hit(t, "after ten peeks", key, window, future, c)
	now := future.Add(time.Second)
	s.hit(t, "after ten peeks while unknown", unknown, window, now, attempt.Count{N: 1, ResetAt: now.Add(window)})
}

func peekReadsAClosedWindowAsNone(t *testing.T, s probe) {
	for _, zone := range zones {
		key := newKey(t)
		c := s.open(t, key, 2, exact)
		s.peek(t, "one microsecond before the close", key, c.ResetAt.Add(-time.Microsecond).In(zone), c)
		s.peek(t, "at the close", key, c.ResetAt.In(zone), attempt.Count{})
		s.peek(t, "one microsecond after the close", key, c.ResetAt.Add(time.Microsecond).In(zone), attempt.Count{})
		s.peek(t, "a year after the close", key, c.ResetAt.Add(365*day).In(zone), attempt.Count{})
		// The clock that ran ahead must not take the window from the others.
		s.peek(t, "before the close again", key, exact.In(zone), c)
	}
}

func peekZeroNowRefused(t *testing.T, s probe) {
	held := newKey(t)
	c := s.open(t, held, 1, future)
	for _, key := range []string{newKey(t), held} {
		got, err := s.peeker.Peek(s.ctx, key, time.Time{})
		requireRefusal(t, "Peek at a zero now", err)
		requireCount(t, "Peek at a zero now", got, attempt.Count{})
	}
	s.peek(t, "after a peek at a zero now", held, future, c)
}

// visibleRounds is how often the subtests named ...IsVisibleAtOnce write and
// read. A store that answers before it commits is behind for a moment only.
const visibleRounds = 10

// The attack: the next request reads a budget that the last one has spent but
// not yet written (CWE-307). All but one of the readers use another connection
// than the writer.
func hitIsVisibleAtOnce(t *testing.T, s probe) {
	key := newKey(t)
	for n := range visibleRounds {
		c := attempt.Count{N: n + 1, ResetAt: future.Add(window)}
		s.hit(t, "a hit", key, window, future, c)
		counts, errs := make([]attempt.Count, raceCallers), make([]error, raceCallers)
		atOnce(raceCallers, func(i int) { counts[i], errs[i] = s.peeker.Peek(s.ctx, key, future) })
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("%d concurrent peeks: %v", raceCallers, err)
		}
		for _, got := range counts {
			requireCount(t, "a concurrent peek right after a hit", got, c)
		}
	}
}

func sweepTakesOnlyClosedWindows(t *testing.T, s probe) {
	for _, zone := range zones {
		closed, boundary, open := newKey(t), newKey(t), newKey(t)
		s.open(t, closed, 2, exact.Add(-time.Minute))
		at := s.open(t, boundary, 2, exact).ResetAt
		c := s.open(t, open, 2, exact.Add(time.Microsecond))
		s.sweep(t, "one window past its close, one at it and one before it", at.In(zone), 100, 2)
		c.N++
		s.hit(t, "a window that closes one microsecond later", open, window, at, c)
		// Still there, a closed window would count on for an earlier now.
		for _, key := range []string{closed, boundary} {
			now := exact.Add(-time.Second)
			s.hit(t, "a window that was swept", key, window, now, attempt.Count{N: 1, ResetAt: now.Add(window)})
			s.reset(t, "for the next zone", key)
		}
		s.reset(t, "for the next zone", open)
	}
}

func sweepHonoursTheLimit(t *testing.T, s probe) {
	keys := make([]string, 5)
	for i := range keys {
		keys[i] = newKey(t)
		s.open(t, keys[i], 2, future)
	}
	before := future.Add(2 * window)
	// SQLite reads a negative LIMIT as none (measured on version 3.54). A store may
	// refuse either.
	for _, limit := range []int{0, -1} {
		if got, err := s.sweeper.Sweep(s.ctx, before, limit); err == nil && got != 0 {
			t.Fatalf("Sweep with a limit of %d reported %d windows, want 0", limit, got)
		}
	}
	for _, want := range []int{2, 2, 1, 0} {
		s.sweep(t, "five closed windows, two at a time", before, 2, want)
	}
	for _, key := range keys {
		s.hit(t, "a window that was swept", key, window, future, attempt.Count{N: 1, ResetAt: future.Add(window)})
	}
}

func sweepZeroInstantRefused(t *testing.T, s probe) {
	key := newKey(t)
	c := s.open(t, key, 1, future)
	got, err := s.sweeper.Sweep(s.ctx, time.Time{}, 100)
	requireRefusal(t, "Sweep before a zero instant", err)
	if got != 0 {
		t.Fatalf("Sweep before a zero instant reported %d windows beside its error, want 0", got)
	}
	c.N++
	s.hit(t, "after a refused sweep", key, window, future, c)
}

// The attack: a sweep takes the window that a guess has just reopened, and the
// budget is whole again (CWE-307, CWE-367).
func concurrentSweepAndHit(t *testing.T, s probe) {
	const rounds, each = 20, 10
	for range rounds {
		keys := make([]string, each)
		for i := range keys {
			keys[i] = newKey(t)
			s.open(t, keys[i], 3, future)
		}
		now := future.Add(2 * window)
		counts, errs := make([]attempt.Count, each), make([]error, each+1)
		atOnce(each+1, func(i int) {
			if i == each {
				_, errs[i] = s.sweeper.Sweep(s.ctx, now, 10*each)
				return
			}
			counts[i], errs[i] = s.counter.Hit(s.ctx, keys[i], window, now)
		})
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("a sweep beside %d hits: %v", each, err)
		}
		c := attempt.Count{N: 1, ResetAt: now.Add(window)}
		for i, key := range keys {
			requireCount(t, "a hit of a closed window beside a sweep", counts[i], c)
			s.hit(t, "after a hit beside a sweep", key, window, now, attempt.Count{N: 2, ResetAt: c.ResetAt})
			s.reset(t, "for the next round", key)
		}
	}
}

// The interleaved subtests write their fixtures through the store with the
// seam, so each begins with a call that must not spend it. They accept the
// outcome of either order.

// raceHits races two hits of key at now and requires that the first count is
// free and the second one more, in either order, and that the next hit follows.
func (p probe) raceHits(t *testing.T, what, key string, now time.Time, first attempt.Count, race func(first, second func())) {
	t.Helper()
	var got [2]attempt.Count
	var errs [2]error
	race(
		func() { got[0], errs[0] = p.counter.Hit(p.ctx, key, window, now) },
		func() { got[1], errs[1] = p.counter.Hit(p.ctx, key, window, now) },
	)
	if err := errors.Join(errs[:]...); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if got[0].N > got[1].N {
		got[0], got[1] = got[1], got[0]
	}
	second := attempt.Count{N: first.N + 1, ResetAt: first.ResetAt}
	requireCount(t, what+": the lower count (Hit must be one atomic step, never a read then a write)", got[0], first)
	requireCount(t, what+": the higher count (Hit must be one atomic step, never a read then a write)", got[1], second)
	p.hit(t, what+": the next hit", key, window, now, attempt.Count{N: first.N + 2, ResetAt: first.ResetAt})
}

// hitInsideHitOfFreshKey is the attack of concurrentHit with the timing forced
// (CWE-367): the second hit runs between the two accesses of the first.
func hitInsideHitOfFreshKey(t *testing.T, s probe, race func(first, second func())) {
	other := newKey(t)
	c := s.open(t, other, 1, future)
	s.raceHits(t, "a hit inside a hit of a fresh key", newKey(t), future, c, race)
	c.N++
	s.hit(t, "another key", other, window, future, c)
}

func hitInsideHitOfOpenWindow(t *testing.T, s probe, race func(first, second func())) {
	key := newKey(t)
	c := s.open(t, key, 3, future)
	c.N++
	s.raceHits(t, "a hit inside a hit of an open window", key, future, c, race)
}

func hitInsideHitOfClosedWindow(t *testing.T, s probe, race func(first, second func())) {
	key := newKey(t)
	now := s.open(t, key, 3, future).ResetAt.Add(window)
	s.raceHits(t, "a hit inside a hit of a closed window", key, now, attempt.Count{N: 1, ResetAt: now.Add(window)}, race)
}

// A hit that writes back the count it read brings the attempts of an account
// back that has just signed in.
func resetInsideHit(t *testing.T, s probe, race func(first, second func())) {
	key := newKey(t)
	held := s.open(t, key, 3, future)
	now := future.Add(time.Minute)
	var got attempt.Count
	var hitErr, resetErr error
	race(
		func() { got, hitErr = s.counter.Hit(s.ctx, key, window, now) },
		func() { resetErr = s.counter.Reset(s.ctx, key) },
	)
	if err := errors.Join(hitErr, resetErr); err != nil {
		t.Fatalf("a reset inside a hit: %v", err)
	}
	fresh := attempt.Count{N: 1, ResetAt: now.Add(window)}
	if got.N == 1 { // the reset came first
		requireCount(t, "a hit after the reset", got, fresh)
		s.hit(t, "the next hit after the reset", key, window, now, attempt.Count{N: 2, ResetAt: fresh.ResetAt})
		return
	}
	requireCount(t, "a hit before the reset", got, attempt.Count{N: 4, ResetAt: held.ResetAt})
	s.hit(t, "the next hit after a reset that came last", key, window, now, fresh)
}

// A hit that read a closed row and updates it after a sweep deleted it writes
// nothing and answers that it counted (CWE-307).
func sweepInsideHit(t *testing.T, s probe, race func(first, second func())) {
	key := newKey(t)
	now := s.open(t, key, 3, future).ResetAt.Add(window)
	var got attempt.Count
	var hitErr, sweepErr error
	race(
		func() { got, hitErr = s.counter.Hit(s.ctx, key, window, now) },
		func() { _, sweepErr = s.sweeper.Sweep(s.ctx, now, 100) },
	)
	if err := errors.Join(hitErr, sweepErr); err != nil {
		t.Fatalf("a sweep inside a hit: %v", err)
	}
	requireCount(t, "a hit with a sweep inside it", got, attempt.Count{N: 1, ResetAt: now.Add(window)})
	s.hit(t, "the next hit", key, window, now, attempt.Count{N: 2, ResetAt: now.Add(window)})
}

// hitInsideSweep is the attack of concurrentSweepAndHit with the timing forced
// (CWE-367).
func hitInsideSweep(t *testing.T, s probe, race func(first, second func())) {
	key := newKey(t)
	now := s.open(t, key, 3, future).ResetAt.Add(window)
	var got attempt.Count
	var hitErr, sweepErr error
	race(
		func() { _, sweepErr = s.sweeper.Sweep(s.ctx, now, 100) },
		func() { got, hitErr = s.counter.Hit(s.ctx, key, window, now) },
	)
	if err := errors.Join(hitErr, sweepErr); err != nil {
		t.Fatalf("a hit inside a sweep: %v", err)
	}
	requireCount(t, "a hit inside a sweep", got, attempt.Count{N: 1, ResetAt: now.Add(window)})
	s.hit(t, "after a sweep in which the window was reopened (the delete must check the close again)",
		key, window, now, attempt.Count{N: 2, ResetAt: now.Add(window)})
}

func sweepInsideSweep(t *testing.T, s probe, race func(first, second func())) {
	const closed = 3
	for range closed {
		s.open(t, newKey(t), 1, future)
	}
	before := future.Add(2 * window)
	var got [2]int
	var errs [2]error
	race(
		func() { got[0], errs[0] = s.sweeper.Sweep(s.ctx, before, 100) },
		func() { got[1], errs[1] = s.sweeper.Sweep(s.ctx, before, 100) },
	)
	if err := errors.Join(errs[:]...); err != nil {
		t.Fatalf("a sweep inside a sweep: %v", err)
	}
	if got[0]+got[1] != closed {
		t.Fatalf("two sweeps over %d closed windows reported %d and %d, want %d in sum", closed, got[0], got[1], closed)
	}
}
