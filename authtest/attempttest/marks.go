package attempttest

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

var marks = Capabilities{Marks: true}

// marksSubtests are the rules of [attempt.Marks]. A mark that is lost lets
// guessing go on without a step-up; one that appears asks an owner for a step-up
// that nobody caused.
var marksSubtests = []subtest{
	{name: "MarkedAnswersOverAnyKey", needs: marks, run: markedAnswersOverAnyKey},
	{name: "MarksCompareAsBytes", needs: marks, run: marksCompareAsBytes},
	{name: "MarkZeroNowRefused", needs: marks, run: markZeroNowRefused},
	{name: "MarkIsVisibleAtOnce", needs: marks, run: markIsVisibleAtOnce},
	{name: "UnmarkRemovesAllAndOnlyThem", needs: marks, run: unmarkRemovesAllAndOnlyThem},
	{name: "MarksAndCountsAreApart", needs: marks, run: marksAndCountsAreApart},
	{name: "MarksOutliveASweep", needs: Capabilities{Sweep: true, Marks: true}, run: marksOutliveASweep},
	{name: "ConcurrentMark_AllSucceed", needs: marks, run: concurrentMark},
}

func (p probe) mark(t *testing.T, why, key string, now time.Time) {
	t.Helper()
	if err := p.marks.Mark(p.ctx, key, now); err != nil {
		t.Fatalf("%s: Mark at %v: %v", why, now, err)
	}
}

func (p probe) marked(t *testing.T, why string, want bool, keys ...string) {
	t.Helper()
	got, err := p.marks.Marked(p.ctx, keys)
	if err != nil {
		t.Fatalf("%s: Marked: %v", why, err)
	}
	if got != want {
		t.Fatalf("%s: Marked = %v, want %v", why, got, want)
	}
}

func (p probe) unmark(t *testing.T, why string, keys ...string) {
	t.Helper()
	if err := p.marks.Unmark(p.ctx, keys); err != nil {
		t.Fatalf("%s: Unmark: %v", why, err)
	}
}

// During a change of keys an identifier has one key for each key of the ring,
// and its mark may be under any of them.
func markedAnswersOverAnyKey(t *testing.T, s probe) {
	key, a, b, c := newKey(t), newKey(t), newKey(t), newKey(t)
	s.marked(t, "before any mark", false, key, a, b, c)
	s.mark(t, "a fresh key", key, future)
	for _, again := range []time.Time{future.Add(time.Hour), future.Add(-time.Hour), future} {
		s.mark(t, "a marked key", key, again)
	}
	s.marked(t, "the marked key alone", true, key)
	s.marked(t, "the marked key first", true, key, a, b, c)
	s.marked(t, "the marked key in the middle", true, a, key, b, c)
	s.marked(t, "the marked key last", true, a, b, c, key)
	s.marked(t, "four other keys", false, a, b, c, newKey(t))
}

func marksCompareAsBytes(t *testing.T, s probe) {
	key := newKey(t)
	s.mark(t, "a key", key, future)
	others := slices.Concat(spellings(key)[1:], []string{key + "x", key[:len(key)-1], key[:len(key)-1] + "%", "_" + key[1:], "%"})
	for _, other := range others {
		s.marked(t, "a key that differs in its bytes", false, other)
	}
	s.unmark(t, "the keys that differ", others...)
	s.marked(t, "after Unmark of the keys that differ", true, key)

	long := longKeys(t)
	s.mark(t, "a key of 256 bytes", long[0], future)
	s.marked(t, "a key of 256 bytes", true, long[0])
	s.marked(t, "a key of 256 bytes that differs in its last byte", false, long[1])
}

func markZeroNowRefused(t *testing.T, s probe) {
	key := newKey(t)
	requireRefusal(t, "Mark at a zero now", s.marks.Mark(s.ctx, key, time.Time{}))
	s.marked(t, "after a refused Mark", false, key)
}

// The attack: attempts sent right after the one that crossed the ceiling, on
// connections that do not see its mark yet (CWE-307).
func markIsVisibleAtOnce(t *testing.T, s probe) {
	for range visibleRounds {
		key := newKey(t)
		s.mark(t, "a fresh key", key, future)
		seen, errs := make([]bool, raceCallers), make([]error, raceCallers)
		atOnce(raceCallers, func(i int) { seen[i], errs[i] = s.marks.Marked(s.ctx, []string{key}) })
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("%d concurrent calls of Marked: %v", raceCallers, err)
		}
		for _, marked := range seen {
			if !marked {
				t.Fatal("a concurrent Marked right after Mark answered false, want true")
			}
		}
	}
}

func unmarkRemovesAllAndOnlyThem(t *testing.T, s probe) {
	a, b, c, stays := newKey(t), newKey(t), newKey(t), newKey(t)
	s.unmark(t, "unknown keys", a, b)
	for _, key := range []string{a, b, c, stays} {
		s.mark(t, "a fresh key", key, future)
	}
	s.unmark(t, "three marked keys and an unknown one", a, b, newKey(t), c)
	for _, key := range []string{a, b, c} {
		s.marked(t, "a key that was unmarked", false, key)
	}
	s.marked(t, "a key that was not", true, stays)
	s.unmark(t, "keys that were unmarked", a, b, c)
	s.mark(t, "a key that was unmarked", a, future)
	s.marked(t, "a key marked again", true, a)
}

// The guard keeps the mark of an identifier under the key of its count. A
// budget that closes or is reset must not take the mark along, and a mark is no
// attempt.
func marksAndCountsAreApart(t *testing.T, s probe) {
	key := newKey(t)
	s.mark(t, "a fresh key", key, future)
	c := s.open(t, key, 2, future)
	s.reset(t, "a key that is marked and counted", key)
	s.marked(t, "after the reset of its count", true, key)
	s.open(t, key, 2, future)
	s.unmark(t, "a key that is marked and counted", key)
	c.N = 3
	s.hit(t, "after Unmark", key, window, future, c)

	s.mark(t, "a key that is counted", key, future)
	closed := c.ResetAt.Add(window)
	s.hit(t, "after the window closed", key, window, closed, attempt.Count{N: 1, ResetAt: closed.Add(window)})
	s.marked(t, "after its window closed and another opened", true, key)
}

func marksOutliveASweep(t *testing.T, s probe) {
	key := newKey(t)
	s.mark(t, "a fresh key", key, future)
	s.open(t, key, 1, future)
	s.sweep(t, "one closed window under a marked key", future.Add(90*day), 100, 1)
	s.marked(t, "after a sweep 90 days later", true, key)
}

func concurrentMark(t *testing.T, s probe) {
	key := newKey(t)
	errs := make([]error, raceCallers)
	atOnce(raceCallers, func(i int) { errs[i] = s.marks.Mark(s.ctx, key, future) })
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("%d concurrent marks of one key: %v (marking a marked key is not an error)", raceCallers, err)
	}
	s.marked(t, "after concurrent marks", true, key)
}
