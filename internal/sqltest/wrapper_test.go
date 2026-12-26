package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
)

// kind says what an event of a connection is. SQLite's units are statements of
// their own and PostgreSQL's are calls of the driver; both give the same events.
type kind string

const (
	begin      kind = "Begin"
	statement  kind = "Statement"
	savepoint  kind = "Savepoint"
	release    kind = "Release"
	rollbackTo kind = "RollbackTo"
	commit     kind = "Commit"
	rollback   kind = "Rollback"
)

type phase string

const (
	before phase = "before"
	after  phase = "after"
)

// event is one step of a connection, seen before it runs and after it ran.
type event struct {
	phase phase
	kind  kind
	conn  int64  // the connection's number
	pid   uint32 // the server process behind it, on PostgreSQL
	text  string // of a statement; the isolation level of a Begin on PostgreSQL
	nth   int    // of a statement: its place in its unit, from 1; 0 outside one
	seq   int64  // grows over every connection of the process
	args  []driver.NamedValue
	err   error // after: how it ended
}

// wrapper stands between database/sql and a driver. A hook sees every event; an
// error it returns before an event takes the place of running it, and after it the
// place of its result.
type wrapper struct {
	mu    sync.Mutex
	hooks []func(ctx context.Context, e event) error
	rules []*rule
	log   []event
	loose func(ctx context.Context) bool // for which calls each statement of a unit commits by itself, and a rollback takes nothing back
	inner func()                         // what seam runs, for a replacement that has two statements of its own
	dirty atomic.Int64                   // connections that came back to the pool inside a transaction
}

var (
	connNumber atomic.Int64
	eventSeq   atomic.Int64
)

// on adds a hook. Hooks run on the goroutine of the call, one after another.
func (w *wrapper) on(hook func(ctx context.Context, e event) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hooks = append(w.hooks, hook)
}

func (w *wrapper) emit(ctx context.Context, e event) error {
	e.seq = eventSeq.Add(1)
	w.mu.Lock()
	w.log = append(w.log, e)
	hooks := slices.Clone(w.hooks)
	w.mu.Unlock()
	for _, hook := range hooks {
		if err := hook(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

// unhook takes every hook away.
func (w *wrapper) unhook() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hooks = nil
}

func (w *wrapper) events() []event {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.log)
}

// forget empties the log.
func (w *wrapper) forget() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log = nil
}

// seam runs between before the second statement of every unit.
func (w *wrapper) seam(between func()) {
	w.inner = between
	w.on(func(_ context.Context, e event) error {
		if e.phase == before && e.kind == statement && e.nth == 2 {
			between()
		}
		return nil
	})
}

// between runs the seam from inside a replacement.
func (w *wrapper) between() {
	if w.inner != nil {
		w.inner()
	}
}

// failAt makes the nth event from now on, counted from 1, answer errInjected: in
// place of running, or after it ran. It returns how many events there were.
func (w *wrapper) failAt(nth int, when phase) (count func() int) {
	var n atomic.Int64
	w.on(func(_ context.Context, e event) error {
		// Both phases of one event have one number.
		if e.phase == before {
			n.Add(1)
		}
		if e.phase == when && int(n.Load()) == nth {
			return errInjected
		}
		return nil
	})
	return func() int { return int(n.Load()) }
}

var errInjected = errors.New("injected failure")

// rule replaces how one shipped statement runs, so that a broken variant of a store
// is the store itself with one statement broken.
type rule struct {
	pattern *regexp.Regexp
	run     replacement
	used    atomic.Int64
}

// answer is what a replaced statement gives back, read as a result or as rows.
type answer struct {
	affected int64
	columns  []string
	rows     [][]driver.Value
}

// replacement runs in place of a statement, on its connection.
type replacement func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error)

// newRule makes every statement that pattern matches run as run says, on the pools
// opened with the rule. The test fails when none ever did: the store no longer holds
// the statement that the variant breaks.
func newRule(tb testing.TB, pattern string, run replacement) *rule {
	r := &rule{pattern: regexp.MustCompile(pattern), run: run}
	tb.Cleanup(func() {
		switch {
		case r.used.Load() != 0, tb.Skipped():
		case isChild:
			// The subtest of a variant is meant to fail, so a failure here would pass for
			// the catch. A panic does not: mutant.Run refuses a child that died of one.
			panic("no statement ever matched the rule " + pattern)
		default:
			tb.Errorf("no statement ever matched the rule %s", pattern)
		}
	})
	return r
}

func (w *wrapper) ruleFor(text string) *rule {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range w.rules {
		if r.pattern.MatchString(text) {
			r.used.Add(1)
			return r
		}
	}
	return nil
}

// wrappedConnector opens the connections of one pool and counts them.
type wrappedConnector struct {
	inner   driver.Connector
	w       *wrapper
	counter *counter // nil when nobody counts
}

func (c *wrappedConnector) Driver() driver.Driver { return c.inner.Driver() }

func (c *wrappedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c.counter.add(1)
	inner, err := c.inner.Connect(ctx)
	if err != nil {
		c.counter.add(-1)
		return nil, err
	}
	conn := &wrappedConn{Conn: inner, w: c.w, number: connNumber.Add(1), counter: c.counter}
	if pg, ok := inner.(*stdlib.Conn); ok {
		conn.pid = pg.Conn().PgConn().PID()
	}
	return conn, nil
}

// wrappedConn is used by one goroutine at a time, as every driver.Conn.
type wrappedConn struct {
	driver.Conn
	w       *wrapper
	number  int64
	pid     uint32
	inUnit  bool
	nth     int // statements since the unit began
	counter *counter
	closed  sync.Once
}

func (c *wrappedConn) event(k kind, text string, args ...driver.NamedValue) event {
	return event{kind: k, conn: c.number, pid: c.pid, text: text, nth: c.nth, args: args}
}

// step emits an event around run.
func (c *wrappedConn) step(ctx context.Context, e event, run func() error) error {
	e.phase = before
	if err := c.w.emit(ctx, e); err != nil {
		return err
	}
	e.err = run()
	return c.finish(ctx, e)
}

func (c *wrappedConn) finish(ctx context.Context, e event) error {
	e.phase = after
	if e.err == nil {
		switch e.kind {
		case begin, savepoint:
			c.inUnit, c.nth = true, 0
		case commit, rollback:
			c.inUnit, c.nth = false, 0
		case statement, release, rollbackTo:
		}
	}
	if err := c.w.emit(ctx, e); err != nil {
		return err
	}
	return e.err
}

// classify returns the kind of a statement, and counts it when it is one of a unit.
func (c *wrappedConn) classify(text string) kind {
	for _, k := range []struct {
		prefix string
		kind   kind
	}{
		{"BEGIN", begin}, {"COMMIT", commit}, {"SAVEPOINT", savepoint}, {"RELEASE", release},
		{"ROLLBACK TO", rollbackTo}, {"ROLLBACK", rollback},
	} {
		if strings.HasPrefix(text, k.prefix) {
			return k.kind
		}
	}
	if c.inUnit {
		c.nth++
	}
	return statement
}

func (c *wrappedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	var result driver.Result
	err := c.step(ctx, c.event(c.classify(query), query, args...), func() (err error) {
		if r := c.w.ruleFor(query); r != nil {
			var a answer
			a, err = r.run(ctx, c, args)
			result = driver.RowsAffected(a.affected)
			return err
		}
		if c.w.loosens(ctx) && slices.Contains([]string{"BEGIN IMMEDIATE", "COMMIT", "ROLLBACK"}, query) {
			result = driver.RowsAffected(0)
			return nil
		}
		result, err = c.innerExec(ctx, query, args)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (c *wrappedConn) innerExec(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, errors.New("the driver has no ExecContext")
	}
	return execer.ExecContext(ctx, query, args)
}

func (c *wrappedConn) innerQuery(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("the driver has no QueryContext")
	}
	return queryer.QueryContext(ctx, query, args)
}

func (c *wrappedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	e := c.event(c.classify(query), query, args...)
	e.phase = before
	if err := c.w.emit(ctx, e); err != nil {
		return nil, err
	}
	var rows driver.Rows
	var err error
	if r := c.w.ruleFor(query); r != nil {
		var a answer
		a, err = r.run(ctx, c, args)
		rows = &madeUpRows{answer: a}
	} else {
		rows, err = c.innerQuery(ctx, query, args)
	}
	if err != nil {
		e.err = err
		return nil, c.finish(ctx, e)
	}
	return &wrappedRows{Rows: rows, ctx: ctx, conn: c, event: e}, nil
}

// wrappedRows ends its statement when the rows do: a statement that writes and
// returns rows commits only then, on either database.
type wrappedRows struct {
	driver.Rows
	ctx   context.Context
	conn  *wrappedConn
	event event
	ended bool
}

func (r *wrappedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil || r.ended {
		return err
	}
	r.ended = true
	if !errors.Is(err, io.EOF) {
		r.event.err = err
	}
	if finishErr := r.conn.finish(r.ctx, r.event); finishErr != nil {
		return finishErr
	}
	return err
}

func (r *wrappedRows) Close() error {
	err := r.Rows.Close()
	if r.ended {
		return err
	}
	r.ended = true
	r.event.err = err
	return r.conn.finish(r.ctx, r.event)
}

type madeUpRows struct {
	answer
	next int
}

func (r *madeUpRows) Columns() []string { return r.columns }
func (r *madeUpRows) Close() error      { return nil }
func (r *madeUpRows) Next(dest []driver.Value) error {
	if r.next == len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.next])
	r.next++
	return nil
}

func (c *wrappedConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("the wrapper sees no prepared statement: run it on the connection")
}

func (c *wrappedConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return c.Prepare(query)
}

func (c *wrappedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	beginner, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("the driver has no BeginTx")
	}
	var tx driver.Tx
	err := c.step(ctx, c.event(begin, sql.IsolationLevel(opts.Isolation).String()), func() (err error) {
		if c.w.loosens(ctx) {
			tx = noTx{}
			return nil
		}
		tx, err = beginner.BeginTx(ctx, opts)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &wrappedTx{inner: tx, conn: c}, nil
}

func (w *wrapper) loosens(ctx context.Context) bool { return w.loose != nil && w.loose(ctx) }

// noTx is the transaction of a loose unit.
type noTx struct{}

func (noTx) Commit() error   { return nil }
func (noTx) Rollback() error { return nil }

type wrappedTx struct {
	inner driver.Tx
	conn  *wrappedConn
}

func (t *wrappedTx) Commit() error {
	return t.conn.step(context.Background(), t.conn.event(commit, ""), t.inner.Commit)
}

func (t *wrappedTx) Rollback() error {
	return t.conn.step(context.Background(), t.conn.event(rollback, ""), t.inner.Rollback)
}

func (c *wrappedConn) Close() error {
	defer c.closed.Do(func() { c.counter.add(-1) })
	return c.Conn.Close()
}

func (c *wrappedConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

// ResetSession is called before a connection is used again. It counts one that is
// still inside a transaction, which pgx would close here and other drivers keep.
func (c *wrappedConn) ResetSession(ctx context.Context) error {
	if pg, ok := c.Conn.(*stdlib.Conn); ok && !pg.Conn().IsClosed() && pg.Conn().PgConn().TxStatus() != 'I' {
		c.w.dirty.Add(1)
	}
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *wrappedConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *wrappedConn) CheckNamedValue(v *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

// all runs a query on the connection itself, past every hook, and returns its rows.
func (c *wrappedConn) all(ctx context.Context, query string, args ...driver.Value) (answer, error) {
	named := make([]driver.NamedValue, len(args))
	for i, arg := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: arg}
	}
	rows, err := c.innerQuery(ctx, query, named)
	if err != nil {
		return answer{}, err
	}
	a := answer{columns: slices.Clone(rows.Columns())}
	for {
		row := make([]driver.Value, len(a.columns))
		if err = rows.Next(row); err != nil {
			break
		}
		for i := range row {
			if b, ok := row[i].([]byte); ok {
				row[i] = slices.Clone(b) // the driver may use it again
			}
		}
		a.rows = append(a.rows, row)
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err = errors.Join(err, rows.Close()); err != nil {
		return answer{}, fmt.Errorf("a replaced statement: %w", err)
	}
	return a, nil
}

// exec runs a statement on the connection itself, past every hook, and returns how
// many rows it affected.
func (c *wrappedConn) exec(ctx context.Context, query string, args ...driver.Value) (int64, error) {
	named := make([]driver.NamedValue, len(args))
	for i, arg := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: arg}
	}
	res, err := c.innerExec(ctx, query, named)
	if err != nil {
		return 0, fmt.Errorf("a replaced statement: %w", err)
	}
	return res.RowsAffected()
}
