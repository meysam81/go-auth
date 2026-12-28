package sqlstore_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

var errScripted = errors.New("a failure of the script")

// reply is what the scripted database answers to one statement.
type reply struct {
	rows     [][]driver.Value
	affected int64
	err      error // in place of an answer
	last     error // after the last row
	closing  error // when the rows are closed

	uncounted bool // the driver does not know how many rows were affected
}

func (r reply) LastInsertId() (int64, error) { return 0, errScripted }
func (r reply) RowsAffected() (int64, error) {
	if r.uncounted {
		return 0, errScripted
	}
	return r.affected, nil
}

func row(values ...driver.Value) reply { return reply{rows: [][]driver.Value{values}} }

var (
	nothing = reply{}
	oneRow  = reply{affected: 1}
	locked  = row(nil) // the subject's row, never purged
)

// ran is one statement that reached the scripted database.
type ran struct {
	text string
	args []driver.Value
}

// scripted is a database that answers its replies in turn, whatever is asked. What
// begins and ends a unit is noted and needs no reply.
type scripted struct {
	driver.Conn
	replies []reply
	ran     []ran
	units   []string
	begun   string // how the last unit began

	// closed counts the connections that were not kept. Where a context ends, database/sql
	// closes one on a goroutine of its own, beside the Close of the pool.
	closed atomic.Int64

	failing string // what begins or ends a unit and fails: COMMIT or ROLLBACK

	rolledBack chan struct{} // closed by the first Rollback of a driver's transaction; may be nil
}

func (s *scripted) unit(what string) error {
	s.units = append(s.units, what)
	if what == s.failing {
		return errScripted
	}
	return nil
}

// soon returns the context of a test whose units run on the scripted database. A unit
// that leaves its transaction open blocks at the end until the context does.
func soon(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (s *scripted) Connect(context.Context) (driver.Conn, error) { return s, nil }
func (*scripted) Driver() driver.Driver                          { return nil }
func (s *scripted) Close() error                                 { s.closed.Add(1); return nil }
func (*scripted) IsValid() bool                                  { return true }

func (s *scripted) next(query string, args []driver.NamedValue) (reply, error) {
	r := ran{text: query}
	for _, arg := range args {
		r.args = append(r.args, arg.Value)
	}
	s.ran = append(s.ran, r)
	if len(s.replies) == 0 {
		return reply{}, fmt.Errorf("no reply is left for %s", query)
	}
	answer := s.replies[0]
	s.replies = s.replies[1:]
	return answer, answer.err
}

func (s *scripted) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	for _, unit := range []string{"BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE"} {
		if strings.HasPrefix(query, unit) {
			if unit == "BEGIN" {
				s.begun = query
			}
			if err := s.unit(unit); err != nil {
				return nil, err
			}
			return driver.RowsAffected(0), nil
		}
	}
	answer, err := s.next(query, args)
	if err != nil {
		return nil, err
	}
	return answer, nil
}

func (s *scripted) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	answer, err := s.next(query, args)
	if err != nil {
		return nil, err
	}
	return &scriptedRows{reply: answer}, nil
}

func (s *scripted) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	s.begun = sql.IsolationLevel(opts.Isolation).String()
	s.units = append(s.units, "BEGIN")
	return scriptedTx{s}, nil
}

type scriptedTx struct{ s *scripted }

func (t scriptedTx) Commit() error { return t.s.unit("COMMIT") }
func (t scriptedTx) Rollback() error {
	err := t.s.unit("ROLLBACK")
	if t.s.rolledBack != nil {
		close(t.s.rolledBack)
	}
	return err
}

type scriptedRows struct {
	reply
	at int
}

func (r *scriptedRows) Columns() []string {
	if len(r.rows) == 0 {
		return nil
	}
	return make([]string, len(r.rows[0]))
}

func (r *scriptedRows) Close() error { return r.closing }

func (r *scriptedRows) Next(into []driver.Value) error {
	if r.at == len(r.rows) {
		if r.last != nil {
			return r.last
		}
		return io.EOF
	}
	copy(into, r.rows[r.at])
	r.at++
	return nil
}

func (s *scripted) open(t *testing.T) *sql.DB {
	t.Helper()
	db := sql.OpenDB(s)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

// handle returns an unbound handle on s.
func (s *scripted) handle(t *testing.T, d sqlstore.Dialect) sqlstore.Handle {
	t.Helper()
	h, err := sqlstore.New(s.open(t), d)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// boundHandle returns one that is bound to a transaction on s.
func (s *scripted) boundHandle(t *testing.T, d sqlstore.Dialect) sqlstore.Handle {
	t.Helper()
	tx, err := s.open(t).BeginTx(context.WithoutCancel(t.Context()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() }) //nolint:errcheck,gosec // it may be over
	h, err := sqlstore.NewTx(tx, d)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// answers is what a method returned beside its error.
func answers(results ...any) []any { return results }

func allZero(results []any) bool {
	return !slices.ContainsFunc(results, func(v any) bool { return !reflect.ValueOf(v).IsZero() })
}

// refused is a call that a store must refuse on its own, and a part of its error.
type refused struct {
	name string
	call func() ([]any, error)
	want string
}

// requireRefused runs calls whose store stands on u, and fails for one that reached it
// or answered something beside its error.
func requireRefused(t *testing.T, u *unreachable, calls []refused) {
	t.Helper()
	for _, c := range calls {
		results, err := c.call()
		requireRefusal(t, c.name, err, c.want)
		if !allZero(results) {
			t.Errorf("%s: %+v beside the error", c.name, results)
		}
	}
	if len(u.ran) != 0 {
		t.Errorf("a refused call ran %q", u.ran)
	}
}

// requireNilStores fails unless every call on a nil and on a zero store is refused with
// the name of its method.
func requireNilStores(t *testing.T, calls map[string]func() ([]any, error)) {
	t.Helper()
	for name, call := range calls {
		results, err := call()
		requireRefusal(t, name, err, name+": the zero Handle")
		if !allZero(results) {
			t.Errorf("%s: %+v beside the error", name, results)
		}
	}
}

// statements is one call, what the database answers to it, and what it must have been
// asked: the begin of each statement and all its arguments.
type statements struct {
	name    string
	bound   bool
	replies []reply
	call    func(h sqlstore.Handle) ([]any, error)
	want    []ran
	units   string // what began and ended, "" for a single statement
	answer  []any
	err     error
}

// requireStatements runs each case on both dialects.
func requireStatements(t *testing.T, cases []statements) {
	t.Helper()
	for _, d := range dialects {
		for i := range cases {
			tc := &cases[i]
			s := &scripted{replies: slices.Clone(tc.replies)}
			h := s.handle(t, d)
			if tc.bound {
				h = s.boundHandle(t, d)
				s.units = nil
			}
			results, err := tc.call(h)
			if !errors.Is(err, tc.err) || tc.err == nil && err != nil {
				t.Errorf("dialect %d, %s: error = %v, want %v", d, tc.name, err, tc.err)
			}
			if tc.err != nil && !allZero(results) || tc.err == nil && !reflect.DeepEqual(results, tc.answer) {
				t.Errorf("dialect %d, %s = %+v, want %+v", d, tc.name, results, tc.answer)
			}
			if units := strings.Join(s.units, " "); units != tc.units {
				t.Errorf("dialect %d, %s: the unit is %q, want %q", d, tc.name, units, tc.units)
			}
			// SQLite takes the write lock at the start, and PostgreSQL is told the level
			// whatever its default is.
			if begun := map[sqlstore.Dialect]string{sqlstore.SQLite: "BEGIN IMMEDIATE", sqlstore.Postgres: "Read Committed"}[d]; !tc.bound && tc.units != "" && s.begun != begun {
				t.Errorf("dialect %d, %s: the unit begins with %q, want %q", d, tc.name, s.begun, begun)
			}
			if s.closed.Load() != 0 {
				t.Errorf("dialect %d, %s: a unit that ended well closed its connection", d, tc.name)
			}
			if len(s.replies) != 0 || len(s.ran) != len(tc.want) {
				t.Errorf("dialect %d, %s ran %d statements, want %d: %+v", d, tc.name, len(s.ran), len(tc.want), s.ran)
				continue
			}
			for n, want := range tc.want {
				got := s.ran[n]
				if text := strings.Join(strings.Fields(got.text), " "); !strings.HasPrefix(text, want.text) {
					t.Errorf("dialect %d, %s: statement %d is %s, want %s...", d, tc.name, n+1, text, want.text)
				}
				if !reflect.DeepEqual(got.args, want.args) {
					t.Errorf("dialect %d, %s: statement %d is given %#v, want %#v", d, tc.name, n+1, got.args, want.args)
				}
				requirePlaceholders(t, d, got)
			}
		}
	}
}

// requirePlaceholders fails unless the statement marks as many arguments as it is given,
// in the way of the dialect.
func requirePlaceholders(t *testing.T, d sqlstore.Dialect, r ran) {
	t.Helper()
	marks, numbers := strings.Count(r.text, "?"), strings.Count(r.text, "$")
	if d == sqlstore.SQLite && (marks != len(r.args) || numbers != 0) || d == sqlstore.Postgres && (numbers != len(r.args) || marks != 0) {
		t.Errorf("dialect %d: %d arguments for %s", d, len(r.args), r.text)
	}
	for i := range r.args {
		if d == sqlstore.Postgres && !strings.Contains(r.text, fmt.Sprintf("$%d", i+1)) {
			t.Errorf("no $%d in %s", i+1, r.text)
		}
	}
}

// fault is one answer of a database that no caller may take for an answer of the store.
type fault struct {
	name    string
	replies []reply
}

// broken returns, for a statement that answers good after the replies before it, every
// way in which that answer can fail: the statement, its end, and each of its integer
// columns holding something that is no integer.
func broken(before []reply, good reply, after []reply) []fault {
	with := func(name string, r reply) fault {
		return fault{name, slices.Concat(before, []reply{r}, after)}
	}
	closing, failing := good, reply{err: errScripted}
	closing.closing = errScripted
	faults := []fault{with("the statement fails", failing), with("its rows do not close", closing)}
	for i, value := range good.rows[0] {
		if _, ok := value.(int64); !ok {
			continue
		}
		for _, other := range []driver.Value{[]byte("7"), "7", 7.5, true} {
			bad := slices.Clone(good.rows[0])
			bad[i] = other
			faults = append(faults, with(fmt.Sprintf("column %d holds a %T", i, other), row(bad...)))
		}
	}
	return faults
}

// changed is good with one column replaced.
func changed(good reply, column int, value driver.Value) reply {
	bad := slices.Clone(good.rows[0])
	bad[column] = value
	return row(bad...)
}

// requireFaults runs a call against every fault: an error that matches no sentinel, and
// nothing beside it. A unit is taken back.
func requireFaults(t *testing.T, name string, faults []fault, call func(h sqlstore.Handle) ([]any, error)) {
	t.Helper()
	for _, d := range dialects {
		for _, f := range faults {
			s := &scripted{replies: slices.Clone(f.replies)}
			results, err := call(s.handle(t, d))
			if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) || !allZero(results) {
				t.Errorf("dialect %d, %s, %s = (%+v, %v), want an error of its own and nothing beside it", d, name, f.name, results, err)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "sqlstore: "+name+": ") {
				t.Errorf("dialect %d, %s, %s: the error does not name the method: %v", d, name, f.name, err)
			}
			if units := strings.Join(s.units, " "); units != "" && units != "BEGIN ROLLBACK" {
				t.Errorf("dialect %d, %s, %s: the unit is %q, want it rolled back", d, name, f.name, units)
			}
			if s.closed.Load() != 0 {
				t.Errorf("dialect %d, %s, %s: a unit that was rolled back closed its connection", d, name, f.name)
			}
		}
	}
}

// A wrapper that is nil, or returns nil, leaves a store without a place for its
// statements: the call fails, and does not run around the wrapper.
func TestCredentialStores_NilWrapperRefuses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		for name, wrap := range map[string]func(sqlstore.DBTX) sqlstore.DBTX{
			"nil": nil, "returns nil": func(sqlstore.DBTX) sqlstore.DBTX { return nil },
		} {
			db, u := newUnreachable(t)
			h, err := sqlstore.New(db, d)
			if err != nil {
				t.Fatal(err)
			}
			h = h.Wrap(wrap)
			_, found := newTokenStore(t, h).Find(ctx, "reset", twoKinds, now)
			_, peeked := newCounter(t, h).Peek(ctx, "k", now)
			_, current := newTOTPStore(t, h).Current(ctx, "s")
			for method, err := range map[string]error{
				"Find": found, "Peek": peeked, "Current": current, "Delete": newRecoveryStore(t, h).Delete(ctx, "s", now),
			} {
				requireRefusal(t, method+" through a wrapper that is or "+name, err, "a nil wrapper")
			}
			if len(u.ran) != 0 {
				t.Errorf("%q ran around the wrapper", u.ran)
			}
		}
	}
}

// A connection goes back to the pool only when its unit is known to be over: the next
// caller would otherwise find itself inside a transaction it did not begin.
func TestAtomic_KeepsOnlyAConnectionWithoutAUnit(t *testing.T) {
	t.Parallel()
	good, bad := func(context.Context, sqlstore.DBTX) error { return nil }, func(context.Context, sqlstore.DBTX) error { return errReached }
	for _, tc := range []struct {
		name    string
		fn      func(context.Context, sqlstore.DBTX) error
		failing string
		want    error
		closed  map[sqlstore.Dialect]int64
	}{
		{"committed", good, "", nil, nil},
		{"rolled back", bad, "", errReached, nil},
		{"rolled back, and the rollback fails", bad, "ROLLBACK", errReached, map[sqlstore.Dialect]int64{sqlstore.SQLite: 1, sqlstore.Postgres: 1}},
		// database/sql lets nobody roll back a transaction whose commit failed.
		{"the commit fails", good, "COMMIT", errScripted, map[sqlstore.Dialect]int64{sqlstore.Postgres: 1}},
	} {
		for _, d := range dialects {
			s := &scripted{failing: tc.failing}
			h, ctx := s.handle(t, d), soon(t)
			if err := h.Atomic(ctx, tc.fn); !errors.Is(err, tc.want) || tc.want == nil && err != nil {
				t.Errorf("dialect %d, %s: %v, want %v", d, tc.name, err, tc.want)
			}
			if got := s.closed.Load(); got != tc.closed[d] {
				t.Errorf("dialect %d, %s: %d connections are closed, want %d", d, tc.name, got, tc.closed[d])
			}
			if ctx.Err() != nil {
				t.Errorf("dialect %d, %s: the call returned only when its context ended", d, tc.name)
			}
		}
	}
}

// A context that ends inside a unit has ended the transaction, and the answer says so:
// database/sql says that, or that the transaction is over, as it happens.
func TestAtomic_NamesTheEndOfTheContext(t *testing.T) {
	t.Parallel()
	s := &scripted{rolledBack: make(chan struct{})}
	h := s.handle(t, sqlstore.Postgres)
	limit := soon(t)
	ctx, cancel := context.WithCancel(limit)
	err := h.Atomic(ctx, func(context.Context, sqlstore.DBTX) error {
		cancel()
		select {
		case <-s.rolledBack:
		case <-limit.Done():
			t.Error("the end of the context did not end the transaction")
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a unit whose context ended = %v, want context.Canceled", err)
	}
}

// A function that panics never ends its unit. The connection is closed at once, and does
// not wait for the context to end.
func TestAtomic_PanicClosesTheConnection(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		s := &scripted{}
		h, ctx := s.handle(t, d), soon(t)
		func() {
			defer func() {
				if r := recover(); r != any(errReached) {
					t.Errorf("dialect %d: recovered %v, want what the function panicked with", d, r)
				}
			}()
			h.Atomic(ctx, func(context.Context, sqlstore.DBTX) error { panic(errReached) }) //nolint:errcheck,gosec // it panics
		}()
		if got := s.closed.Load(); got != 1 || ctx.Err() != nil {
			t.Errorf("dialect %d: %d connections are closed, and the context is %v, want 1 and still open", d, got, ctx.Err())
		}
	}
}
