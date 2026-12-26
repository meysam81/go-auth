package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// ready returns where a single statement of a store runs, or why there is no such
// place. h is the zero Handle for a nil and for a zero store.
func (h Handle) ready() (DBTX, error) {
	if err := h.check(); err != nil {
		return nil, err
	}
	q := h.Querier()
	if q == nil {
		return nil, errNoQuerier
	}
	return q, nil
}

// text returns q as the database reads it.
func (h Handle) text(q sqlkit.Query) string { return q.Text(h.d == Postgres) }

// locked runs fn as one unit that holds the subject's row from its first statement to
// the end of the transaction.
func (h Handle) locked(ctx context.Context, subject string, fn func(ctx context.Context, q DBTX) error) error {
	return h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		if _, err := sqlkit.LockSubject(ctx, q, h.d == Postgres, subject); err != nil {
			return err
		}
		return fn(ctx, q)
	})
}

func failed(method string, err error) error { return fmt.Errorf("sqlstore: %s: %w", method, err) }

// instantOf encodes the instant that an argument or a field holds.
func instantOf(name string, t time.Time) (int64, error) {
	v, err := sqlkit.Instant(t)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}

// optionalInstantOf encodes an instant that may be zero, as NULL then.
func optionalInstantOf(name string, t time.Time) (sql.NullInt64, error) {
	v, err := sqlkit.OptionalInstant(t)
	if err != nil {
		return sql.NullInt64{}, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}

// readCount decodes a column that counts.
func readCount(n sqlkit.Integer) (int, error) {
	v, err := sqlkit.ReadNumber(n)
	if err != nil {
		return 0, err
	}
	if v > math.MaxInt {
		return 0, errors.New("a stored count does not fit")
	}
	return int(v), nil
}

// eachRow calls read, which scans one row, for every row, and closes them. A statement
// that failed after its first rows fails here.
func eachRow(rows *sql.Rows, read func() error) error {
	var err error
	for err == nil && rows.Next() {
		err = read()
	}
	return errors.Join(err, rows.Err(), rows.Close())
}
