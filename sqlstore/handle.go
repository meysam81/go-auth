package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// Dialect of the database; the zero value is refused.
type Dialect uint8

const (
	// DialectUnset is refused: a handle names its database.
	DialectUnset Dialect = 0
	// SQLite is SQLite 3.37 or later.
	SQLite Dialect = 1
	// Postgres is PostgreSQL 15 or later.
	Postgres Dialect = 2
)

func (d Dialect) check() error {
	if d != SQLite && d != Postgres {
		return fmt.Errorf("unknown dialect %d: use SQLite or Postgres", d)
	}
	return nil
}

// DBTX is what a statement runs on; *sql.DB and *sql.Tx satisfy it.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Handle says where the statements of a store run. Its zero value is refused.
type Handle struct {
	db    *sql.DB // set when the handle is unbound
	tx    *sql.Tx // set when it is bound
	d     Dialect
	wraps []func(DBTX) DBTX // the last one is outermost
}

// New returns a handle on a database: every store method commits on its own.
func New(db *sql.DB, d Dialect) (Handle, error) {
	if db == nil {
		return Handle{}, errors.New("sqlstore: New: nil database")
	}
	if err := d.check(); err != nil {
		return Handle{}, fmt.Errorf("sqlstore: New: %w", err)
	}
	return Handle{db: db, d: d}, nil
}

// NewTx returns a handle bound to the caller's transaction: a store method commits
// with it or not at all. A write that must outlive a rollback is refused on such a
// handle; the package documentation lists them.
func NewTx(tx *sql.Tx, d Dialect) (Handle, error) {
	if tx == nil {
		return Handle{}, errors.New("sqlstore: NewTx: nil transaction")
	}
	if err := d.check(); err != nil {
		return Handle{}, fmt.Errorf("sqlstore: NewTx: %w", err)
	}
	return Handle{tx: tx, d: d}, nil
}

// Wrap returns a copy whose statements pass through w, for metrics or tracing. w
// receives whatever a statement runs on: the database, the transaction, or the
// connection of a SQLite unit. It does not change whether the handle is bound or
// how units of work are made: what begins and ends one does not pass through w. Of
// two wrappers the later one is outermost. With a nil w, or one that returns nil,
// every method of a store answers an error.
func (h Handle) Wrap(w func(DBTX) DBTX) Handle {
	h.wraps = append(slices.Clone(h.wraps), w)
	return h
}

// Bound reports whether h runs inside the caller's transaction.
func (h Handle) Bound() bool { return h.tx != nil }

// Dialect returns the dialect of h.
func (h Handle) Dialect() Dialect { return h.d }

// Querier returns where a single statement runs. It is nil on the zero handle, and
// when a wrapper is nil or returns nil.
func (h Handle) Querier() DBTX {
	switch {
	case h.db != nil:
		return h.wrap(h.db)
	case h.tx != nil:
		return h.wrap(h.tx)
	}
	return nil
}

func (h Handle) wrap(q DBTX) DBTX {
	for _, w := range h.wraps {
		if w == nil {
			return nil
		}
		if q = w(q); q == nil {
			return nil
		}
	}
	return q
}

var errNoQuerier = errors.New("a nil wrapper, or one that returned nil")

// check refuses the zero handle.
func (h Handle) check() error {
	if h.db == nil && h.tx == nil {
		return errors.New("the zero Handle: make one with New or NewTx")
	}
	return nil
}

// refuseBound refuses a write that must survive the failure of the request that
// made it: inside a caller's transaction, a rollback would undo it.
func (h Handle) refuseBound(method string) error {
	if h.Bound() {
		return fmt.Errorf("sqlstore: %s: refused on a handle bound to a transaction, whose rollback would undo it", method)
	}
	return nil
}
