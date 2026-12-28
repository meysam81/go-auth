package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
)

// Atomic runs fn as one unit: a transaction of its own on a database, a savepoint
// inside the caller's transaction on a bound handle. When fn returns an error
// nothing fn wrote remains, and Atomic returns that error. fn runs its statements
// on q, with the context it is given, and writes first: on SQLite and on PostgreSQL
// alike, a unit that reads and then writes acts on what may have changed.
//
// On PostgreSQL the transaction is READ COMMITTED whatever the server's default is.
// On SQLite it holds the write lock from its start, whatever the data source name
// asks for.
//
// A unit ends confirmed, or its connection is closed and never used again. On a
// bound handle, a savepoint that cannot be rolled back takes the caller's whole
// transaction with it; the error then says so and matches none that fn returned.
func (h Handle) Atomic(ctx context.Context, fn func(ctx context.Context, q DBTX) error) error {
	if err := h.check(); err != nil {
		return fmt.Errorf("sqlstore: Atomic: %w", err)
	}
	if fn == nil {
		return errors.New("sqlstore: Atomic: nil function")
	}
	if h.Bound() {
		return h.savepoint(ctx, fn)
	}
	return h.unit(ctx, fn)
}

// run calls fn on q through the wrappers. Its context ends with it, so that rows
// fn left open do not hold the connection.
func (h Handle) run(ctx context.Context, q DBTX, fn func(ctx context.Context, q DBTX) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wrapped := h.wrap(q)
	if wrapped == nil {
		return fmt.Errorf("sqlstore: Atomic: %w", errNoQuerier)
	}
	return fn(ctx, wrapped)
}

// unit runs fn in a transaction on a connection of its own.
func (h Handle) unit(ctx context.Context, fn func(ctx context.Context, q DBTX) error) error {
	conn, err := h.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlstore: Atomic: connect: %w", err)
	}
	var t transaction = &sqliteTx{conn: conn}
	if h.d == Postgres {
		t = &postgresTx{conn: conn}
	}
	clean := false
	defer func() {
		if !clean {
			// Also when fn panicked or ended its goroutine: whether the connection
			// is still inside the transaction is not worth asking.
			t.abandon()
			discard(conn)
		}
		conn.Close() //nolint:errcheck,gosec // it answers ErrConnDone for a discarded connection and nil for any other
	}()

	err = func() error {
		if beginErr := t.begin(ctx); beginErr != nil {
			return fmt.Errorf("sqlstore: Atomic: begin: %w", beginErr)
		}
		if fnErr := h.run(ctx, t.querier(), fn); fnErr != nil {
			return fnErr
		}
		if commitErr := t.commit(ctx); commitErr != nil {
			return fmt.Errorf("sqlstore: Atomic: commit: %w", commitErr)
		}
		return nil
	}()
	// A commit that failed may have left the transaction open, so only one that
	// ended well needs no rollback. One that fails is no error of its own: the
	// connection is closed, and the transaction with it.
	clean = err == nil || t.rollback(context.WithoutCancel(ctx)) == nil
	return err
}

// discard closes conn in place of returning it to the pool, where the next caller
// would find itself inside a transaction it did not begin.
//
// The end of a context closes the connection of a postgresTx too, on another goroutine.
// At that very moment Raw finds no connection and panics (Go 1.26.12), and what discard
// is for is done.
func discard(conn *sql.Conn) {
	defer func() { _ = recover() }() //nolint:errcheck // see above; the panic of a unit is not caught here
	//nolint:errcheck // it answers the error it is given, or that the connection is closed already
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

// transaction is what begins and ends a unit on a connection of its own.
type transaction interface {
	begin(ctx context.Context) error
	querier() DBTX
	commit(ctx context.Context) error
	// rollback answers nil only when the transaction is known to be over.
	rollback(ctx context.Context) error
	// abandon lets go of conn, which is closed next.
	abandon()
}

// sqliteTx is a transaction in statements: database/sql cannot ask for the write
// lock at the start, and a transaction that reads first and writes second fails at
// once, however long the busy timeout is.
type sqliteTx struct{ conn *sql.Conn }

func (t *sqliteTx) exec(ctx context.Context, statement string) error {
	_, err := t.conn.ExecContext(ctx, statement)
	return err
}

func (t *sqliteTx) begin(ctx context.Context) error    { return t.exec(ctx, "BEGIN IMMEDIATE") }
func (t *sqliteTx) querier() DBTX                      { return t.conn }
func (t *sqliteTx) commit(ctx context.Context) error   { return t.exec(ctx, "COMMIT") }
func (t *sqliteTx) rollback(ctx context.Context) error { return t.exec(ctx, "ROLLBACK") }
func (*sqliteTx) abandon()                             {}

type postgresTx struct {
	conn *sql.Conn
	tx   *sql.Tx
}

// begin names the isolation level: a server whose default is serializable would
// otherwise fail units under load.
func (t *postgresTx) begin(ctx context.Context) error {
	tx, err := t.conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	t.tx = tx
	return err
}

func (t *postgresTx) querier() DBTX { return t.tx }

// commit names the end of the context when that is what ended the transaction:
// database/sql says that, or only that the transaction is over, as it happens.
func (t *postgresTx) commit(ctx context.Context) error {
	err := t.tx.Commit()
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, sql.ErrTxDone) {
		return ctxErr
	}
	return err
}

// rollback fails after a commit that failed, and after a canceled context has
// ended the transaction: database/sql then says no more than that it is over.
func (t *postgresTx) rollback(context.Context) error {
	if t.tx == nil {
		return errors.New("no transaction")
	}
	return t.tx.Rollback()
}

// abandon ends the transaction for database/sql, which otherwise holds on to the
// connection until its context ends.
func (t *postgresTx) abandon() {
	if t.tx != nil {
		t.tx.Rollback() //nolint:errcheck,gosec // the connection is closed whatever it answers
	}
}

// savepoint runs fn as a part of the caller's transaction. Units do not nest under
// one name by accident: PostgreSQL and SQLite both mean the newest savepoint of it.
func (h Handle) savepoint(ctx context.Context, fn func(ctx context.Context, q DBTX) error) (err error) {
	exec := func(ctx context.Context, statement string) error {
		_, execErr := h.tx.ExecContext(ctx, statement)
		return execErr
	}
	// A savepoint that was not made, or was made and not reported, holds nothing.
	if beginErr := exec(ctx, "SAVEPOINT goauth_unit"); beginErr != nil {
		return fmt.Errorf("sqlstore: Atomic: savepoint: %w", beginErr)
	}
	released := false
	defer func() {
		if released {
			return
		}
		// A request that was canceled must not leave half a unit for the caller
		// to commit.
		detached := context.WithoutCancel(ctx)
		undo := exec(detached, "ROLLBACK TO SAVEPOINT goauth_unit")
		if undo == nil {
			undo = exec(detached, "RELEASE SAVEPOINT goauth_unit")
		}
		if undo != nil {
			// In words and not wrapped: a caller that found a sentinel in here would
			// take it for an answer and go on with a transaction that is gone.
			why := errors.Join(undo, h.tx.Rollback(), err).Error()
			err = errors.New("sqlstore: Atomic: the caller's transaction is rolled back, because its savepoint could not be: " + why)
		}
	}()
	if fnErr := h.run(ctx, h.tx, fn); fnErr != nil {
		return fnErr
	}
	if releaseErr := exec(ctx, "RELEASE SAVEPOINT goauth_unit"); releaseErr != nil {
		return fmt.Errorf("sqlstore: Atomic: release savepoint: %w", releaseErr)
	}
	released = true
	return nil
}
