package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// Counter is an [attempt.Counter], an [attempt.Peeker], an [attempt.Sweeper] and an
// [attempt.Marks]. It reads no clock. A key is 1 to 256 bytes of UTF-8 without a NUL
// byte.
type Counter struct{ h Handle }

var (
	_ attempt.PeekingCounter = (*Counter)(nil)
	_ attempt.Sweeper        = (*Counter)(nil)
	_ attempt.Marks          = (*Counter)(nil)
)

// NewCounter returns a Counter on h. [Counter.Hit] and [Counter.Mark] need a handle that
// is not bound to a transaction.
func NewCounter(h Handle) (*Counter, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewCounter", err)
	}
	return &Counter{h: h}, nil
}

func (c *Counter) handle() Handle {
	if c == nil {
		return Handle{}
	}
	return c.h
}

// The columns in the CASE expressions name their table: beside excluded, PostgreSQL
// refuses a bare one as ambiguous.
var hitAttempt = sqlkit.Q(`INSERT INTO goauth_attempts (k, n, reset_at) VALUES (?, 1, ?)
ON CONFLICT (k) DO UPDATE SET
  n = CASE WHEN goauth_attempts.reset_at <= ? THEN 1 ELSE goauth_attempts.n + 1 END,
  reset_at = CASE WHEN goauth_attempts.reset_at <= ? THEN excluded.reset_at ELSE goauth_attempts.reset_at END
RETURNING n, reset_at`)

var (
	resetAttempt = sqlkit.Q(`DELETE FROM goauth_attempts WHERE k = ?`)
	peekAttempt  = sqlkit.Q(`SELECT n, reset_at FROM goauth_attempts WHERE k = ? AND reset_at > ?`)
	// SQLite has one writer at a time.
	sweepAttempts = sqlkit.Q(`DELETE FROM goauth_attempts
WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at <= ? LIMIT ?) AND reset_at <= ?`)
	// PostgreSQL locks the rows as it chooses them, and leaves one that somebody holds. A
	// delete that waits for each row while it holds others keeps every Hit on those waiting,
	// and can end in a deadlock with a transaction that takes two keys or with a second sweep
	// whose plan has another order (measured on PostgreSQL 15.20, 17.12 and 19.0). The common
	// table expression is materialized so that it runs once and the limit holds.
	sweepUnheldAttempts = sqlkit.Q(`WITH due AS MATERIALIZED (SELECT k FROM goauth_attempts WHERE reset_at <= ? LIMIT ? FOR UPDATE SKIP LOCKED)
DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM due) AND reset_at <= ?`)
	markAttempt = sqlkit.Q(`INSERT INTO goauth_attempt_marks (k, marked_at) VALUES (?, ?)
ON CONFLICT (k) DO NOTHING`)
)

// Statements over a list of keys.
const (
	anyMark     = `SELECT 1 FROM goauth_attempt_marks WHERE k IN (...) LIMIT 1`
	removeMarks = `DELETE FROM goauth_attempt_marks WHERE k IN (...)`
)

// Hit counts one attempt, in one statement: it opens a window that closes at now+window
// when none is open, else it adds one and leaves the close where it is. It is refused on
// a handle bound to a transaction, whose rollback would forget the attempt.
func (c *Counter) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (attempt.Count, error) {
	const method = "Counter.Hit"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	if boundErr := h.refuseBound(method); boundErr != nil {
		return attempt.Count{}, boundErr
	}
	at, err := instantOf("now", now)
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	if err = checkAttemptKeys(key); err != nil {
		return attempt.Count{}, failed(method, err)
	}
	closes, err := instantOf("close of the window", now.Add(window))
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	count, err := readWindow(q.QueryRowContext(ctx, h.text(hitAttempt), key, closes, at, at))
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	return count, nil
}

// Reset forgets key. A key without a window is no error.
func (c *Counter) Reset(ctx context.Context, key string) error {
	const method = "Counter.Reset"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return failed(method, err)
	}
	if err = checkAttemptKeys(key); err != nil {
		return failed(method, err)
	}
	if _, err = q.ExecContext(ctx, h.text(resetAttempt), key); err != nil {
		return failed(method, err)
	}
	return nil
}

// Peek returns the window that is open at now, else the zero Count.
func (c *Counter) Peek(ctx context.Context, key string, now time.Time) (attempt.Count, error) {
	const method = "Counter.Peek"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	at, err := instantOf("now", now)
	if err != nil {
		return attempt.Count{}, failed(method, err)
	}
	if err = checkAttemptKeys(key); err != nil {
		return attempt.Count{}, failed(method, err)
	}
	count, err := readWindow(q.QueryRowContext(ctx, h.text(peekAttempt), key, at))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return attempt.Count{}, failed(method, err)
	}
	return count, nil
}

// Sweep deletes at most limit windows that closed at or before the instant, and returns
// how many. On PostgreSQL it waits for nobody: a window that somebody holds is left for
// the next run. It refuses a limit below 1, which SQLite reads as none. It removes no
// mark.
//
// The instant alone decides. One that is ahead of the clocks that call [Counter.Hit] also
// takes the windows that close in between: their failures are forgotten early, and those
// keys have their whole budget again. Run the sweep where the clock is disciplined, and
// give it the present instant less what the clocks may differ by.
func (c *Counter) Sweep(ctx context.Context, before time.Time, limit int) (int, error) {
	const method = "Counter.Sweep"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return 0, failed(method, err)
	}
	at, err := instantOf("before", before)
	if err != nil {
		return 0, failed(method, err)
	}
	if limit < 1 {
		return 0, failed(method, errors.New("a limit below 1"))
	}
	sweep := sweepAttempts
	if h.d == Postgres {
		sweep = sweepUnheldAttempts
	}
	res, err := q.ExecContext(ctx, h.text(sweep), at, int64(limit), at)
	if err != nil {
		return 0, failed(method, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, failed(method, err)
	}
	return int(n), nil
}

// Mark records key, also when it is marked already. It is refused on a handle bound to a
// transaction, whose rollback would forget the mark. A mark stays until Unmark.
func (c *Counter) Mark(ctx context.Context, key string, now time.Time) error {
	const method = "Counter.Mark"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return failed(method, err)
	}
	if boundErr := h.refuseBound(method); boundErr != nil {
		return boundErr
	}
	at, err := instantOf("now", now)
	if err != nil {
		return failed(method, err)
	}
	if err = checkAttemptKeys(key); err != nil {
		return failed(method, err)
	}
	if _, err = q.ExecContext(ctx, h.text(markAttempt), key, at); err != nil {
		return failed(method, err)
	}
	return nil
}

// Marked reports whether any of keys is marked.
func (c *Counter) Marked(ctx context.Context, keys []string) (bool, error) {
	const method = "Counter.Marked"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return false, failed(method, err)
	}
	if err = checkAttemptKeys(keys...); err != nil {
		return false, failed(method, err)
	}
	if len(keys) == 0 {
		return false, nil
	}
	var one sqlkit.Integer
	marked, err := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(sqlkit.In(anyMark, len(keys))), anyOf(keys)...), &one)
	if err != nil {
		return false, failed(method, err)
	}
	return marked, nil
}

// Unmark forgets all of keys. One that is not marked is no error.
func (c *Counter) Unmark(ctx context.Context, keys []string) error {
	const method = "Counter.Unmark"
	h := c.handle()
	q, err := h.ready()
	if err != nil {
		return failed(method, err)
	}
	if err = checkAttemptKeys(keys...); err != nil {
		return failed(method, err)
	}
	if len(keys) == 0 {
		return nil
	}
	if _, err = q.ExecContext(ctx, h.text(sqlkit.In(removeMarks, len(keys))), anyOf(keys)...); err != nil {
		return failed(method, err)
	}
	return nil
}

// maxAttemptBytes is how long a key may be.
const maxAttemptBytes = 256

func checkAttemptKeys(keys ...string) error {
	for _, key := range keys {
		switch {
		case key == "":
			return errors.New("empty key")
		case len(key) > maxAttemptBytes:
			return errors.New("key longer than 256 bytes")
		}
		if err := sqlkit.CheckText("key", key); err != nil {
			return err
		}
	}
	return nil
}

func anyOf(keys []string) []any {
	args := make([]any, len(keys))
	for i, key := range keys {
		args[i] = key
	}
	return args
}

// readWindow reads n and reset_at. Beside an error the Count is zero.
func readWindow(row *sql.Row) (attempt.Count, error) {
	var n, resetAt sqlkit.Integer
	if err := row.Scan(&n, &resetAt); err != nil {
		return attempt.Count{}, err
	}
	count, err := readCount(n)
	if err != nil {
		return attempt.Count{}, err
	}
	return attempt.Count{N: count, ResetAt: sqlkit.Time(int64(resetAt))}, nil
}
