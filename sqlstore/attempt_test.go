package sqlstore_test

import (
	"database/sql/driver"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

var unstorable = map[string]string{
	"": "empty key", strings.Repeat("a", 257): "key longer than 256 bytes", "a\xff": "key is not valid UTF-8", "a\x00b": "key holds a NUL byte",
}

func newCounter(t *testing.T, h sqlstore.Handle) *sqlstore.Counter {
	t.Helper()
	c, err := sqlstore.NewCounter(h)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewCounter_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	c, err := sqlstore.NewCounter(sqlstore.Handle{})
	requireRefusal(t, "NewCounter of the zero handle", err, "NewCounter: the zero Handle")
	if c != nil {
		t.Error("NewCounter returned a store beside its error")
	}
}

func TestCounter_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, c := range []*sqlstore.Counter{nil, {}} {
		requireNilStores(t, map[string]func() ([]any, error){
			"Counter.Hit":    func() ([]any, error) { got, err := c.Hit(ctx, "k", time.Hour, now); return answers(got), err },
			"Counter.Reset":  func() ([]any, error) { return nil, c.Reset(ctx, "k") },
			"Counter.Peek":   func() ([]any, error) { got, err := c.Peek(ctx, "k", now); return answers(got), err },
			"Counter.Sweep":  func() ([]any, error) { n, err := c.Sweep(ctx, now, 1); return answers(n), err },
			"Counter.Mark":   func() ([]any, error) { return nil, c.Mark(ctx, "k", now) },
			"Counter.Marked": func() ([]any, error) { ok, err := c.Marked(ctx, []string{"k"}); return answers(ok), err },
			"Counter.Unmark": func() ([]any, error) { return nil, c.Unmark(ctx, []string{"k"}) },
		})
	}
}

// A window that closes at the zero instant, or whose close wraps around into the past, is
// closed for every real now, and no attempt would count (CWE-307).
func TestCounter_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		c := newCounter(t, h)
		hit := func(want, key string, window time.Duration, at time.Time) refused {
			return refused{"Hit", func() ([]any, error) { got, err := c.Hit(ctx, key, window, at); return answers(got), err }, "Counter.Hit: " + want}
		}
		last := time.UnixMicro(math.MaxInt64)
		calls := []refused{
			hit("now: zero instant", "", time.Hour, time.Time{}),
			hit("now: instant out of range", "k", time.Hour, outOfRange),
			hit("close of the window: instant out of range", "k", time.Microsecond, last),
			hit("close of the window: zero instant", "k", time.Hour, time.Time{}.Add(-time.Hour)),
			{"Peek", func() ([]any, error) { got, err := c.Peek(ctx, "", time.Time{}); return answers(got), err }, "Counter.Peek: now: zero instant"},
			{"Peek", func() ([]any, error) { got, err := c.Peek(ctx, "k", outOfRange); return answers(got), err }, "Counter.Peek: now: instant out of range"},
			{"Mark", func() ([]any, error) { return nil, c.Mark(ctx, "", time.Time{}) }, "Counter.Mark: now: zero instant"},
			{"Mark", func() ([]any, error) { return nil, c.Mark(ctx, "k", outOfRange) }, "Counter.Mark: now: instant out of range"},
			{"Sweep", func() ([]any, error) { n, err := c.Sweep(ctx, time.Time{}, 0); return answers(n), err }, "Counter.Sweep: before: zero instant"},
			{"Sweep", func() ([]any, error) { n, err := c.Sweep(ctx, outOfRange, 1); return answers(n), err }, "Counter.Sweep: before: instant out of range"},
			{"Sweep", func() ([]any, error) { n, err := c.Sweep(ctx, now, 0); return answers(n), err }, "Counter.Sweep: a limit below 1"},
			{"Sweep", func() ([]any, error) { n, err := c.Sweep(ctx, now, -1); return answers(n), err }, "Counter.Sweep: a limit below 1"},
		}
		for given, want := range unstorable {
			calls = append(calls,
				hit(want, given, time.Hour, now),
				refused{"Reset", func() ([]any, error) { return nil, c.Reset(ctx, given) }, "Counter.Reset: " + want},
				refused{"Peek", func() ([]any, error) { got, err := c.Peek(ctx, given, now); return answers(got), err }, "Counter.Peek: " + want},
				refused{"Mark", func() ([]any, error) { return nil, c.Mark(ctx, given, now) }, "Counter.Mark: " + want},
			)
			for _, list := range [][]string{{given}, {given, "k"}, {"k", given}, {"k", given, "l"}} {
				calls = append(calls,
					refused{"Marked", func() ([]any, error) { ok, err := c.Marked(ctx, list); return answers(ok), err }, "Counter.Marked: " + want},
					refused{"Unmark", func() ([]any, error) { return nil, c.Unmark(ctx, list) }, "Counter.Unmark: " + want},
				)
			}
		}
		requireRefused(t, u, calls)
		if marked, err := c.Marked(ctx, nil); marked || err != nil {
			t.Errorf("Marked of no keys = (%v, %v), want false", marked, err)
		}
		if err := c.Unmark(ctx, nil); err != nil {
			t.Errorf("Unmark of no keys = %v, want nil", err)
		}
		if len(u.ran) != 0 {
			t.Errorf("an empty list ran %q", u.ran)
		}
	}
	// What a rollback would undo is refused before the rest is looked at (CWE-307).
	for _, d := range dialects {
		s := &scripted{}
		c := newCounter(t, s.boundHandle(t, d))
		got, err := c.Hit(ctx, "", time.Hour, time.Time{})
		requireRefusal(t, "Hit in a transaction", err, "Counter.Hit: refused on a handle bound to a transaction")
		requireRefusal(t, "Mark in a transaction", c.Mark(ctx, "", time.Time{}), "Counter.Mark: refused on a handle bound to a transaction")
		if !allZero(answers(got)) || len(s.ran) != 0 {
			t.Errorf("dialect %d: %+v beside the refusal, and %+v ran", d, got, s.ran)
		}
	}
}

func TestCounter_StatementsOfTheDialect(t *testing.T) {
	t.Parallel()
	ctx, long := soon(t), strings.Repeat("a", 256)
	hit := func(h sqlstore.Handle) ([]any, error) {
		got, err := newCounter(t, h).Hit(ctx, long, time.Hour, now)
		return answers(got), err
	}
	peek := func(h sqlstore.Handle) ([]any, error) {
		got, err := newCounter(t, h).Peek(ctx, "k", now)
		return answers(got), err
	}
	marked := func(h sqlstore.Handle) ([]any, error) {
		ok, err := newCounter(t, h).Marked(ctx, []string{"k", "l"})
		return answers(ok), err
	}
	window := attempt.Count{N: 7, ResetAt: now.Add(time.Minute)}
	look := ran{"SELECT n, reset_at FROM goauth_attempts", []driver.Value{"k", micros}}
	anyMark := ran{"SELECT 1 FROM goauth_attempt_marks", []driver.Value{"k", "l"}}
	requireStatements(t, []statements{
		{
			name: "Hit", replies: []reply{row(int64(7), micros+hour/60)}, call: hit, answer: answers(window),
			want: []ran{{"INSERT INTO goauth_attempts", []driver.Value{long, micros + hour, micros, micros}}},
		},
		{
			name: "Reset", replies: []reply{oneRow}, want: []ran{{"DELETE FROM goauth_attempts WHERE k = ", []driver.Value{"k"}}},
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Reset(ctx, "k") },
		},
		{name: "Peek", replies: []reply{row(int64(7), micros+hour/60)}, call: peek, want: []ran{look}, answer: answers(window)},
		{
			name: "Peek of the highest count", replies: []reply{row(int64(math.MaxInt), micros)}, call: peek, want: []ran{look},
			answer: answers(attempt.Count{N: math.MaxInt, ResetAt: now}),
		},
		{name: "Peek of none", replies: []reply{nothing}, call: peek, want: []ran{look}, answer: answers(attempt.Count{})},
		{
			name: "Mark", replies: []reply{nothing}, want: []ran{{"INSERT INTO goauth_attempt_marks", []driver.Value{"k", micros}}},
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Mark(ctx, "k", now) },
		},
		{name: "Marked", replies: []reply{row(int64(1))}, call: marked, want: []ran{anyMark}, answer: answers(true)},
		{name: "Marked of none", replies: []reply{nothing}, call: marked, want: []ran{anyMark}, answer: answers(false)},
		{
			name: "Unmark", replies: []reply{{affected: 2}}, want: []ran{{"DELETE FROM goauth_attempt_marks", []driver.Value{"k", "l", "m"}}},
			call: func(h sqlstore.Handle) ([]any, error) {
				return nil, newCounter(t, h).Unmark(ctx, []string{"k", "l", "m"})
			},
		},
		{
			name: "Reset in a transaction", bound: true, replies: []reply{oneRow}, want: []ran{{"DELETE FROM goauth_attempts WHERE k = ", []driver.Value{"k"}}},
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Reset(ctx, "k") },
		},
	})
}

// On PostgreSQL the rows are locked as they are chosen, and those that somebody holds are
// left; SQLite knows no such lock.
func TestCounterSweep_StatementOfEachDialect(t *testing.T) {
	t.Parallel()
	for d, want := range map[sqlstore.Dialect]string{
		sqlstore.SQLite: "DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at <= ? LIMIT ?) AND reset_at <= ?",
		sqlstore.Postgres: "WITH due AS MATERIALIZED (SELECT k FROM goauth_attempts WHERE reset_at <= $1 LIMIT $2 FOR UPDATE SKIP LOCKED) " +
			"DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM due) AND reset_at <= $3",
	} {
		for limit, swept := range map[int]int64{1: 0, 5: 3} {
			s := &scripted{replies: []reply{{affected: swept}}}
			if n, err := newCounter(t, s.handle(t, d)).Sweep(soon(t), now, limit); n != int(swept) || err != nil {
				t.Errorf("dialect %d: Sweep of %d = (%d, %v), want %d", d, limit, n, err, swept)
			}
			if len(s.ran) != 1 || strings.Join(strings.Fields(s.ran[0].text), " ") != want {
				t.Fatalf("dialect %d: Sweep ran %+v, want %s", d, s.ran, want)
			}
			if args := []driver.Value{micros, int64(limit), micros}; !slices.Equal(s.ran[0].args, args) {
				t.Errorf("dialect %d: Sweep was given %v, want %v", d, s.ran[0].args, args)
			}
		}
	}
}

// A count that does not decode is a fault, never no attempts: those would open the gate
// (CWE-307).
func TestCounter_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx, stored := soon(t), row(int64(7), micros)
	negative := fault{"a negative count", []reply{changed(stored, 0, int64(-1))}}
	failing := []fault{{"the statement fails", []reply{{err: errScripted}}}}
	requireFaults(t, "Counter.Hit", append(broken(nil, stored, nil), negative, fault{"no row comes back", []reply{nothing}}), func(h sqlstore.Handle) ([]any, error) {
		got, err := newCounter(t, h).Hit(ctx, "k", time.Hour, now)
		return answers(got), err
	})
	requireFaults(t, "Counter.Peek", append(broken(nil, stored, nil), negative), func(h sqlstore.Handle) ([]any, error) {
		got, err := newCounter(t, h).Peek(ctx, "k", now)
		return answers(got), err
	})
	requireFaults(t, "Counter.Marked", broken(nil, row(int64(1)), nil), func(h sqlstore.Handle) ([]any, error) {
		ok, err := newCounter(t, h).Marked(ctx, []string{"k"})
		return answers(ok), err
	})
	requireFaults(t, "Counter.Reset", failing, func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Reset(ctx, "k") })
	requireFaults(t, "Counter.Mark", failing, func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Mark(ctx, "k", now) })
	requireFaults(t, "Counter.Unmark", failing, func(h sqlstore.Handle) ([]any, error) { return nil, newCounter(t, h).Unmark(ctx, []string{"k"}) })
	requireFaults(t, "Counter.Sweep", append(failing[:1:1], fault{"nobody counted", []reply{{uncounted: true}}}), func(h sqlstore.Handle) ([]any, error) {
		n, err := newCounter(t, h).Sweep(ctx, now, 1)
		return answers(n), err
	})
}
