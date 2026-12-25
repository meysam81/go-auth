package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

var errUnit = errors.New("the unit failed")

// requireClean fails when a connection of the pool is inside a transaction, or when
// the next unit on the pool does not work. It writes the note with this id.
func requireClean(t *testing.T, p *pool, id int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), overlapLimit)
	defer cancel()
	// One connection held at a time, until each has been seen.
	conns := make([]*sql.Conn, 0, p.Stats().OpenConnections)
	for range cap(conns) {
		conn, err := p.Conn(ctx)
		if err != nil {
			t.Fatalf("a connection of the pool: %v", err)
		}
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		if p.d.dialect == sqlstore.SQLite {
			for _, text := range []string{"BEGIN IMMEDIATE", "ROLLBACK"} {
				if _, err := conn.ExecContext(ctx, text); err != nil {
					t.Errorf("a connection of the pool is not usable: %s: %v", text, err)
				}
			}
		}
	}
	for _, conn := range conns {
		if err := conn.Close(); err != nil {
			t.Errorf("return the connection: %v", err)
		}
	}
	if n := p.w.dirty.Load(); n != 0 {
		t.Errorf("%d connections came back inside a transaction", n)
	}
	if err := p.handle(t).Atomic(ctx, insertNotes(id)); err != nil {
		t.Errorf("the next unit: %v", err)
	}
	if n := p.count(t, "notes WHERE id = "+strconv.Itoa(id)); n != 1 {
		t.Error("the next unit left nothing")
	}
}

func newBound(t *testing.T, p *pool, ctx context.Context) (*sql.Tx, sqlstore.Handle) { //nolint:revive // t comes first, as in the testing package
	t.Helper()
	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	t.Cleanup(func() { tx.Rollback() }) //nolint:errcheck,gosec // it is over by then, unless the test failed
	h, err := sqlstore.NewTx(tx, p.d.dialect)
	if err != nil {
		t.Fatalf("NewTx: %v", err)
	}
	return tx, h
}

func TestAtomic_CommitsOrLeavesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		failing := func(ctx context.Context, q sqlstore.DBTX) error {
			if err := insertNotes(3, 4)(ctx, q); err != nil {
				return err
			}
			return fmt.Errorf("wrapped: %w", errUnit)
		}
		for _, bound := range []bool{false, true} {
			h, finish := p.handle(t), func() error { return nil }
			if bound {
				var tx *sql.Tx
				tx, h = newBound(t, p, t.Context())
				finish = tx.Commit
			}
			if err := h.Atomic(t.Context(), insertNotes(1, 2)); err != nil {
				t.Errorf("bound %v: a unit that succeeds: %v", bound, err)
			}
			if err := h.Atomic(t.Context(), failing); !errors.Is(err, errUnit) {
				t.Errorf("bound %v: a unit that fails = %v, want the function's error", bound, err)
			}
			if err := finish(); err != nil {
				t.Fatal(err)
			}
			if kept, undone := p.count(t, "notes WHERE id IN (1, 2)"), p.count(t, "notes WHERE id IN (3, 4)"); kept != 2 || undone != 0 {
				t.Errorf("bound %v: %d rows of the unit that succeeded and %d of the one that failed, want 2 and 0", bound, kept, undone)
			}
			mustExec(t, p, `DELETE FROM notes`)
		}
		requireClean(t, p, 5)
	})
}

// The attack: a request ends in the middle of a unit, and its connection goes back to
// the pool inside the transaction. The next caller reads rows that were never
// committed and writes into a transaction nobody commits, and on SQLite every other
// writer is shut out (CWE-404, CWE-460).
func TestAtomic_CancelledContextLeavesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		type setup struct {
			p   *pool
			ctx context.Context
			end func() // between the end of the unit and the checks
		}
		cases := map[string]struct {
			params map[string]string
			run    func(t *testing.T, s *setup)
		}{
			"canceled before the commit": {nil, func(t *testing.T, s *setup) {
				ctx, cancel := context.WithCancel(s.ctx)
				defer cancel()
				err := s.p.handle(t).Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
					defer cancel()
					return insertNotes(1)(ctx, q)
				})
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Atomic = %v, want context.Canceled", err)
				}
			}},
			"a panic": {nil, func(t *testing.T, s *setup) {
				func() {
					defer func() {
						if recover() == nil {
							t.Error("the panic was swallowed")
						}
					}()
					_ = s.p.handle(t).Atomic(s.ctx, func(ctx context.Context, q sqlstore.DBTX) error { //nolint:errcheck // it panics
						if err := insertNotes(1)(ctx, q); err != nil {
							return err
						}
						panic("in the unit")
					})
				}()
			}},
			"the goroutine ends": {nil, func(t *testing.T, s *setup) {
				h, done := s.p.handle(t), make(chan struct{})
				go func() {
					defer close(done)
					err := h.Atomic(s.ctx, func(ctx context.Context, q sqlstore.DBTX) error {
						if err := insertNotes(1)(ctx, q); err != nil {
							return err
						}
						runtime.Goexit()
						return nil
					})
					t.Errorf("Atomic returned %v from a goroutine that ended", err)
				}()
				<-done
			}},
		}
		if d.dialect == sqlstore.Postgres {
			// database/sql ends the transaction by itself, on a goroutine of its own.
			cases["rolled back before the commit"] = struct {
				params map[string]string
				run    func(t *testing.T, s *setup)
			}{nil, func(t *testing.T, s *setup) {
				ctx, cancel := context.WithCancel(s.ctx)
				defer cancel()
				over := make(chan struct{})
				s.p.w.on(func(_ context.Context, e event) error {
					if e.kind == rollback && e.phase == after {
						close(over)
					}
					return nil
				})
				err := s.p.handle(t).Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
					if err := insertNotes(1)(ctx, q); err != nil {
						return err
					}
					cancel()
					select {
					case <-over:
						return nil
					case <-time.After(overlapLimit):
						return errors.New(noOverlap)
					}
				})
				s.p.w.unhook()
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Atomic = %v, want context.Canceled", err)
				}
			}}
		}
		if d.dialect == sqlstore.SQLite {
			// Outside WAL a commit waits for the readers, and fails when they stay.
			cases["a busy commit"] = struct {
				params map[string]string
				run    func(t *testing.T, s *setup)
			}{map[string]string{"journal_mode": "DELETE", "busy_timeout": "1"}, func(t *testing.T, s *setup) {
				reader, err := s.p.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				var n int
				if err = reader.QueryRowContext(t.Context(), `SELECT count(*) FROM notes`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				s.end = func() {
					if endErr := reader.Rollback(); endErr != nil {
						t.Error(endErr)
					}
				}
				if err = s.p.handle(t).Atomic(s.ctx, insertNotes(1)); err == nil || !strings.Contains(err.Error(), "commit") || !strings.Contains(err.Error(), "SQLITE_BUSY") {
					t.Errorf("Atomic = %v, want the busy commit", err)
				}
			}}
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				pools := d.open(t, options{conns: 2, params: tc.params}, options{conns: 1, params: tc.params})
				mustExec(t, pools[0], `CREATE TABLE notes (id INTEGER PRIMARY KEY, note TEXT)`)
				s := &setup{p: pools[0], ctx: t.Context(), end: func() {}}
				tc.run(t, s)
				s.end()
				mustExec(t, pools[1], `INSERT INTO notes (id) VALUES (2)`)
				for _, p := range pools {
					if n := p.count(t, "notes WHERE id = 1"); n != 0 {
						t.Errorf("%d rows of a unit that did not commit are seen", n)
					}
				}
				requireClean(t, pools[0], 3)
			})
		}
	})
}

// Whatever fails at either end of a unit, on its own or together with something else,
// the pool gets back no connection that is inside a transaction.
func TestAtomic_EveryEndIsConfirmedOrDiscarded(t *testing.T) {
	t.Parallel()
	type end struct {
		kind  kind
		phase phase
	}
	ends := make([]end, 0, 6)
	for _, k := range []kind{begin, commit, rollback} {
		ends = append(ends, end{k, before}, end{k, after})
	}
	var sets [][]end
	for i, one := range ends {
		sets = append(sets, []end{one})
		for _, two := range ends[i+1:] {
			sets = append(sets, []end{one, two})
		}
	}
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		var failing []end
		var committed, failed bool
		p.w.on(func(_ context.Context, e event) error {
			if slices.Contains(failing, end{e.kind, e.phase}) {
				failed = true
				return errInjected
			}
			if e.kind == commit && e.phase == after && e.err == nil {
				committed = true
			}
			return nil
		})
		id := 0
		for _, set := range sets {
			for _, result := range []error{nil, errUnit} {
				id += 2
				failing, committed, failed = set, false, false
				err := p.handle(t).Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
					if insertErr := insertNotes(id)(ctx, q); insertErr != nil {
						return insertErr
					}
					return result
				})
				failing = nil
				if succeeded := err == nil; succeeded != (result == nil && !failed) {
					t.Errorf("%v fail, the function returns %v: Atomic = %v", set, result, err)
				}
				if slices.Contains(set, end{commit, after}) && !slices.Contains(set, end{begin, before}) && !slices.Contains(set, end{begin, after}) &&
					!slices.Contains(set, end{commit, before}) && result == nil {
					committed = true // it ran, and the failure came after it
				}
				want := 0
				if committed {
					want = 1
				}
				if n := p.count(t, "notes WHERE id = "+strconv.Itoa(id)); n != want {
					t.Errorf("%v fail, the function returns %v: %d rows, want %d", set, result, n, want)
				}
				requireClean(t, p, id+1)
			}
		}
	})
}

func TestAtomic_PanicKeepsItsValue(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		_, bound := newBound(t, p, t.Context())
		for name, h := range map[string]sqlstore.Handle{"unbound": p.handle(t), "bound": bound} {
			value := &struct{ name string }{name}
			func() {
				defer func() {
					if got := recover(); got != value {
						t.Errorf("%s: recovered %v, want the value of the panic", name, got)
					}
				}()
				_ = h.Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error { panic(value) }) //nolint:errcheck // it panics
			}()
		}
	})
}

// A function that leaves its rows open must not hold the connection for ever.
func TestAtomic_RowsLeftOpen(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		mustExec(t, p, `INSERT INTO notes (id) VALUES (1), (2), (3)`)
		for _, panics := range []bool{false, true} {
			h := p.handle(t)
			call := started(func() error {
				defer func() { _ = recover() }()                                                                    //nolint:errcheck // the panic of the test
				_ = h.Atomic(context.WithoutCancel(t.Context()), func(ctx context.Context, q sqlstore.DBTX) error { //nolint:errcheck // it may fail; it must return
					rows, err := q.QueryContext(ctx, `SELECT id FROM notes`) //nolint:rowserrcheck,sqlclosecheck // that is the test
					if err != nil {
						return err
					}
					rows.Next()
					if panics {
						panic("with rows open")
					}
					return nil
				})
				return nil
			})
			if err := call.wait(t); err != nil {
				t.Error(err)
			}
		}
		requireClean(t, p, 4)
	})
}

// A unit that reads first and asks for the lock later fails at once with
// SQLITE_BUSY, however long the busy timeout is.
func TestAtomic_SQLiteTakesTheWriteLockFirst(t *testing.T) {
	t.Parallel()
	p := withTable(t, onSQLite, 1)[0]
	if err := p.handle(t).Atomic(t.Context(), insertNotes(1)); err != nil {
		t.Fatal(err)
	}
	if first := p.w.events()[0]; first.kind != begin || first.text != "BEGIN IMMEDIATE" {
		t.Errorf("a unit begins with %s %q, want BEGIN IMMEDIATE", first.kind, first.text)
	}
}

func TestAtomic_PostgresIsReadCommitted(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"serializable", "repeatable read", "read committed"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			p := onPostgres.open(t, options{params: map[string]string{"default_transaction_isolation": level}})[0]
			var server, unit string
			if err := p.QueryRowContext(t.Context(), `SHOW transaction_isolation`).Scan(&server); err != nil || server != level {
				t.Fatalf("the server's default = (%q, %v), want %q", server, err, level)
			}
			if err := p.handle(t).Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
				return q.QueryRowContext(ctx, `SHOW transaction_isolation`).Scan(&unit)
			}); err != nil || unit != "read committed" {
				t.Errorf("a unit runs at (%q, %v), want read committed", unit, err)
			}
		})
	}
}

func TestAtomic_BoundIsASavepoint(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		tx, h := newBound(t, p, t.Context())
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (1)`)
		for i := range 2 { // twice: a savepoint that stayed behind would show
			err := h.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
				if insertErr := insertNotes(10+i)(ctx, q); insertErr != nil {
					return insertErr
				}
				return errUnit
			})
			if !errors.Is(err, errUnit) {
				t.Fatalf("Atomic = %v, want the function's error", err)
			}
			if err = h.Atomic(t.Context(), insertNotes(20+i)); err != nil {
				t.Fatalf("a unit after one that failed: %v", err)
			}
		}
		// The statement itself fails, which ends a transaction on PostgreSQL unless a
		// savepoint stands before it.
		if err := h.Atomic(t.Context(), insertNotes(1)); err == nil {
			t.Error("a repeated key was accepted")
		}
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (2)`)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if kept, undone := p.count(t, "notes WHERE id IN (1, 2, 20, 21)"), p.count(t, "notes WHERE id IN (10, 11)"); kept != 4 || undone != 0 {
			t.Errorf("%d rows kept and %d of failed units, want 4 and 0", kept, undone)
		}
	})
}

// A request that is canceled in the middle of a unit must not leave the half of it
// for the caller to commit.
func TestAtomic_BoundCancelledContext(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		tx, h := newBound(t, p, t.Context())
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (1)`)
		request, hangUp := context.WithCancel(t.Context())
		err := h.Atomic(request, func(ctx context.Context, q sqlstore.DBTX) error {
			defer hangUp()
			return insertNotes(2)(ctx, q)
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Atomic = %v, want context.Canceled", err)
		}
		// A request that is over before the unit begins costs the caller nothing.
		if err = h.Atomic(request, insertNotes(3)); !errors.Is(err, context.Canceled) {
			t.Errorf("Atomic with a canceled context = %v, want context.Canceled", err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatalf("the caller's commit: %v", err)
		}
		if kept, undone := p.count(t, "notes WHERE id = 1"), p.count(t, "notes WHERE id IN (2, 3)"); kept != 1 || undone != 0 {
			t.Errorf("%d rows of the caller and %d of the units, want 1 and 0", kept, undone)
		}
	})
}

func TestAtomic_BoundRollbackThatFailsEndsTheTransaction(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for _, failing := range []kind{rollbackTo, release} {
			for _, when := range []phase{before, after} {
				t.Run(string(failing)+" "+string(when), func(t *testing.T) {
					t.Parallel()
					p := withTable(t, d, 1)[0]
					tx, h := newBound(t, p, t.Context())
					mustExec(t, tx, `INSERT INTO notes (id) VALUES (1)`)
					p.w.on(func(_ context.Context, e event) error {
						if e.kind == failing && e.phase == when {
							return errInjected
						}
						return nil
					})
					err := h.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
						if insertErr := insertNotes(2)(ctx, q); insertErr != nil {
							return insertErr
						}
						return store.ErrDuplicate
					})
					if err == nil || errors.Is(err, store.ErrDuplicate) || errors.Is(err, errInjected) || !strings.Contains(err.Error(), "the caller's transaction is rolled back") {
						t.Errorf("Atomic = %v, want an error that matches nothing and names the caller's transaction", err)
					}
					if err = tx.Commit(); err == nil {
						t.Error("the caller could still commit")
					}
					if n := p.count(t, "notes"); n != 0 {
						t.Errorf("%d rows are left, want none", n)
					}
				})
			}
		}
	})
}

// recording notes what a wrapper is given and what passes through it.
type recording struct {
	sqlstore.DBTX
	seen *[]string
}

func (r recording) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	*r.seen = append(*r.seen, query)
	return r.DBTX.ExecContext(ctx, query, args...)
}

func TestAtomic_WrapSeesStatementsOnly(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		var seen []string
		wrap := func(q sqlstore.DBTX) sqlstore.DBTX {
			seen = append(seen, fmt.Sprintf("%T", q))
			return recording{DBTX: q, seen: &seen}
		}
		unit := map[string]string{"sqlite": "*sql.Conn", "postgres": "*sql.Tx"}[d.name]
		check := func(what string, h sqlstore.Handle, wantErr error, want ...string) {
			t.Helper()
			seen = nil
			if err := h.Wrap(wrap).Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
				if _, err := q.ExecContext(ctx, `DELETE FROM notes`); err != nil {
					return err
				}
				return wantErr
			}); !errors.Is(err, wantErr) {
				t.Errorf("%s: Atomic = %v", what, err)
			}
			if !slices.Equal(seen, want) {
				t.Errorf("%s: the wrapper saw %q, want %q", what, seen, want)
			}
		}
		check("a unit", p.handle(t), nil, unit, `DELETE FROM notes`)
		check("a unit that fails", p.handle(t), errUnit, unit, `DELETE FROM notes`)
		seen = nil
		p.handle(t).Wrap(wrap).Querier()
		if !slices.Equal(seen, []string{"*sql.DB"}) {
			t.Errorf("a single statement on a database: %q", seen)
		}
		refuse := func(what string, h sqlstore.Handle) {
			t.Helper()
			err := h.Wrap(nil).Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error { t.Error("the function ran"); return nil })
			if err == nil || !strings.Contains(err.Error(), "nil wrapper") {
				t.Errorf("%s: Atomic with a nil wrapper = %v", what, err)
			}
		}
		refuse("unbound", p.handle(t))
		_, bound := newBound(t, p, t.Context())
		check("a savepoint", bound, nil, "*sql.Tx", `DELETE FROM notes`)
		check("a savepoint that fails", bound, errUnit, "*sql.Tx", `DELETE FROM notes`)
		seen = nil
		if _, err := bound.Wrap(wrap).Querier().ExecContext(t.Context(), `DELETE FROM notes`); err != nil || !slices.Equal(seen, []string{"*sql.Tx", `DELETE FROM notes`}) {
			t.Errorf("a single statement in a transaction: (%q, %v)", seen, err)
		}
		refuse("bound", bound)
	})
}

// The rollback of a canceled request runs with a context of its own. With the
// request's it would fail each time, and cost a connection.
func TestAtomic_SQLiteRollsBackWithoutTheCanceledContext(t *testing.T) {
	t.Parallel()
	p := withTable(t, onSQLite, 1)[0]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := p.handle(t).Atomic(ctx, func(context.Context, sqlstore.DBTX) error { cancel(); return errUnit }); !errors.Is(err, errUnit) {
		t.Errorf("Atomic = %v, want the function's error", err)
	}
	events := p.w.events()
	if last := events[len(events)-1]; last.kind != rollback || last.phase != after || last.err != nil {
		t.Errorf("the unit ended with %s, %v, want a rollback that ran", describe(last), last.err)
	}
}

// writing receives one value for each call of the SQL function writing(), which a
// trigger makes in the middle of a write.
var writing = make(chan struct{}, 1)

func init() {
	sqlite.MustRegisterScalarFunction("writing", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		writing <- struct{}{}
		return int64(1), nil
	})
}

// SQLite ends the whole transaction when a write in it is interrupted. What the package
// tells an application, to make no further call on the handle, rests on this.
func TestBoundHandle_InterruptedWriteEndsTheTransaction(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{conns: 2})
	// The write goes on until it is interrupted.
	mustExec(t, p, `CREATE TRIGGER endless BEFORE INSERT ON goauth_flows WHEN NEW.kind = 'endless' BEGIN
SELECT writing(); SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c); END`)
	tx, h := newBound(t, p, context.WithoutCancel(t.Context()))
	s := newStores(t, h)
	put := func(ctx context.Context, id, kind string) error {
		return s.flows.Put(ctx, id, store.Flow{Kind: kind, ExpiresAt: t0.Add(time.Hour)}, t0)
	}
	if err := put(t.Context(), "first", "k"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	write := started(func() error { return put(ctx, "second", "endless") })
	select {
	case <-writing:
	case <-time.After(overlapLimit):
		t.Fatal("the write never began")
	}
	cancel()
	requireFault(t, "the interrupted write", nil, write.wait(t))
	if _, err := s.handles.Ensure(t.Context(), "later", []byte{1}); err != nil {
		t.Errorf("a later call on the handle: %v", err)
	}
	if err := tx.Commit(); err == nil {
		t.Error("the caller could still commit")
	}
	if flows, handles := p.count(t, "goauth_flows"), p.count(t, "goauth_webauthn_handles"); flows != 0 || handles != 1 {
		t.Errorf("%d flows and %d handles are left, want none of the transaction and the later one", flows, handles)
	}
}
