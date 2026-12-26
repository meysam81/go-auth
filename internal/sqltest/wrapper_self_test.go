package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// recorder is a test that may fail without failing the one that made it.
type recorder struct {
	testing.TB
	name     string
	mu       sync.Mutex
	failures []string
	cleanups []func()
	skipped  bool
}

func (r *recorder) Name() string  { return r.name }
func (r *recorder) Helper()       {}
func (r *recorder) Skipped() bool { return r.skipped }
func (r *recorder) Cleanup(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanups = append(r.cleanups, f)
}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

// end runs the cleanups, the last one first.
func (r *recorder) end() {
	r.mu.Lock()
	cleanups := slices.Clone(r.cleanups)
	r.cleanups = nil
	r.mu.Unlock()
	for _, f := range slices.Backward(cleanups) {
		f()
	}
}

// failuresOf runs f as a test named name, to its end, and returns why it failed.
func failuresOf(t *testing.T, name string, f func(tb testing.TB)) string {
	t.Helper()
	r := &recorder{TB: t, name: name}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer r.end()
		f(r)
	}()
	<-done
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.failures, "; ")
}

// withTable opens n pools of two connections on one database with the table notes.
func withTable(t *testing.T, d db, n int) []*pool {
	t.Helper()
	opts := make([]options, n)
	for i := range opts {
		opts[i].conns = 2
	}
	pools := d.open(t, opts...)
	mustExec(t, pools[0], `CREATE TABLE notes (id INTEGER PRIMARY KEY, note TEXT)`)
	pools[0].w.forget()
	return pools
}

func insertNotes(ids ...int) func(ctx context.Context, q sqlstore.DBTX) error {
	return func(ctx context.Context, q sqlstore.DBTX) error {
		for _, id := range ids {
			if _, err := q.ExecContext(ctx, `INSERT INTO notes (id) VALUES (`+strconv.Itoa(id)+`)`); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestWrapper_ForwardsTheDriver(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		ctx := t.Context()
		res, err := p.ExecContext(ctx, d.marks(`INSERT INTO notes (id, note) VALUES (?, ?), (?, ?)`), 1, nil, 2, "two")
		if err != nil {
			t.Fatalf("insert: %v", err)
		}
		if n, rowsErr := res.RowsAffected(); rowsErr != nil || n != 2 {
			t.Errorf("RowsAffected = (%d, %v), want 2", n, rowsErr)
		}
		var note sql.NullString
		if err = p.QueryRowContext(ctx, d.marks(`UPDATE notes SET note = note WHERE id = ? RETURNING note`), 1).Scan(&note); err != nil || note.Valid {
			t.Errorf("RETURNING a NULL = (%v, %v)", note, err)
		}
		if err = p.QueryRowContext(ctx, d.marks(`SELECT note FROM notes WHERE id = ?`), 3).Scan(&note); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("no row = %v, want sql.ErrNoRows", err)
		}
		if _, err = p.ExecContext(ctx, `INSERT INTO nowhere VALUES (1)`); err == nil {
			t.Error("a statement on a missing table succeeded")
		}
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err = p.ExecContext(canceled, `DELETE FROM notes`); !errors.Is(err, context.Canceled) {
			t.Errorf("a statement with a canceled context = %v, want context.Canceled", err)
		}
		if n := p.count(t, "notes"); n != 2 {
			t.Errorf("%d rows, want 2", n)
		}
		if d.dialect == sqlstore.Postgres {
			tx, txErr := p.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
			if txErr != nil {
				t.Fatalf("BeginTx: %v", txErr)
			}
			var level string
			if err = tx.QueryRowContext(ctx, `SHOW transaction_isolation`).Scan(&level); err != nil || level != "serializable" {
				t.Errorf("the isolation level = (%q, %v), want serializable", level, err)
			}
			if err = tx.Rollback(); err != nil {
				t.Errorf("Rollback: %v", err)
			}
		}
		// A connection that the driver's own reset refuses is not used again.
		conn, err := p.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = conn.Raw(func(c any) error { return c.(*wrappedConn).Conn.Close() }); err != nil { //nolint:errcheck // the wrapper made it
			t.Fatalf("close the connection below the pool: %v", err)
		}
		if err = conn.Close(); err != nil && !errors.Is(err, driver.ErrBadConn) {
			t.Fatalf("return the connection: %v", err)
		}
		for range 4 {
			if n := p.count(t, "notes"); n != 2 {
				t.Errorf("%d rows after a connection was lost, want 2", n)
			}
		}
	})
}

func TestWrapper_SameEventsOnBothDatabases(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		broken := errors.New("broken")
		if err := p.handle(t).Atomic(t.Context(), insertNotes(1, 2)); err != nil {
			t.Fatal(err)
		}
		if err := p.handle(t).Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error { return broken }); !errors.Is(err, broken) {
			t.Fatal(err)
		}
		tx, err := p.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := sqlstore.NewTx(tx, d.dialect)
		if err != nil {
			t.Fatal(err)
		}
		if err = bound.Atomic(t.Context(), insertNotes(3)); err != nil {
			t.Fatal(err)
		}
		if err = bound.Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error { return broken }); !errors.Is(err, broken) {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"Begin", "INSERT INTO notes (id) VALUES (1)", "INSERT INTO notes (id) VALUES (2)", "Commit",
			"Begin", "Rollback",
			"Begin", "Savepoint", "INSERT INTO notes (id) VALUES (3)", "Release", "Savepoint", "RollbackTo", "Release", "Commit",
		}
		if got := p.w.trace(); !slices.Equal(got, want) {
			t.Errorf("the events are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

func TestWrapper_SeamRunsOnlyInsideAUnit(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := withTable(t, d, 1)[0]
		var ran []string
		p.w.seam(func() { ran = append(ran, strings.Join(p.w.trace(), " ")) })
		mustExec(t, p, `INSERT INTO notes (id) VALUES (10)`)
		mustExec(t, p, `INSERT INTO notes (id) VALUES (11)`)
		if err := p.handle(t).Atomic(t.Context(), insertNotes(12)); err != nil {
			t.Fatal(err)
		}
		if len(ran) != 0 {
			t.Errorf("the seam ran %d times before a unit of two statements", len(ran))
		}
		p.w.forget()
		if err := p.handle(t).Atomic(t.Context(), insertNotes(1, 2, 3)); err != nil {
			t.Fatal(err)
		}
		// The second statement has been announced and has not run.
		want := "Begin INSERT INTO notes (id) VALUES (1) INSERT INTO notes (id) VALUES (2)"
		if len(ran) != 1 || ran[0] != want {
			t.Errorf("the seam ran after %q, want it once, after %q", ran, want)
		}
	})
}

func TestWrapper_HoldStopsBeforeCommit(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := withTable(t, d, 2)
		h := pools[0].w.hold(t)
		handle := pools[0].handle(t)
		done := started(func() error { return handle.Atomic(t.Context(), insertNotes(1)) })
		h.wait(t)
		if n := pools[1].count(t, "notes"); n != 0 {
			t.Errorf("another connection sees %d rows of a unit that is held", n)
		}
		h.release()
		if err := done.wait(t); err != nil {
			t.Fatal(err)
		}
		if n := pools[1].count(t, "notes"); n != 1 {
			t.Errorf("another connection sees %d rows after the commit, want 1", n)
		}
	})
}

func TestWrapper_HoldThatNobodyReachesFails(t *testing.T) {
	t.Parallel()
	p := withTable(t, onSQLite, 1)[0]
	got := failuresOf(t, "nobody comes", func(tb testing.TB) { p.w.holdFor(tb, time.Millisecond).waitFor(tb, time.Millisecond) })
	if !strings.Contains(got, noOverlap) {
		t.Errorf("a hold that no unit reached failed with %q, want %q", got, noOverlap)
	}
	got = failuresOf(t, "nobody releases", func(tb testing.TB) {
		p.w.holdFor(tb, time.Millisecond)
		if err := p.handle(t).Atomic(t.Context(), insertNotes(1)); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(got, noOverlap) {
		t.Errorf("a hold that nobody released failed with %q, want %q", got, noOverlap)
	}
}

func TestWrapper_RuleThatNeverMatchesFails(t *testing.T) {
	t.Parallel()
	nothing := func(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) { return answer{}, nil }
	p := withTable(t, onSQLite, 1)[0]
	got := failuresOf(t, "never", func(tb testing.TB) {
		p.w.rules = []*rule{newRule(tb, `^DELETE FROM notes`, nothing)}
		mustExec(t, p, `INSERT INTO notes (id) VALUES (1)`)
	})
	if !strings.Contains(got, "no statement ever matched the rule ^DELETE FROM notes") {
		t.Errorf("a rule that never matched failed with %q", got)
	}
	got = failuresOf(t, "once", func(tb testing.TB) {
		p.w.rules = []*rule{newRule(tb, `^UPDATE notes`, nothing)}
		mustExec(t, p, `UPDATE notes SET id = 2`)
	})
	if got != "" {
		t.Errorf("a rule that matched failed with %q", got)
	}
	if n := p.count(t, "notes WHERE id = 1"); n != 1 {
		t.Error("the replaced statement ran")
	}
	// Without a server the tests of PostgreSQL skip, those with a rule too.
	got = failuresOf(t, "skipped", func(tb testing.TB) {
		newRule(tb, `^DELETE FROM notes`, nothing)
		tb.(*recorder).skipped = true //nolint:errcheck // failuresOf made it
	})
	if got != "" {
		t.Errorf("a rule of a test that was skipped failed with %q", got)
	}
}

// ruleHelperEnv asks TestHelperUnmatchedRule to make a rule.
const ruleHelperEnv = "GOAUTH_TEST_HELPER_RULE"

// TestHelperUnmatchedRule is a broken variant whose broken statement never runs, and
// whose subtest fails, as that of a variant must.
func TestHelperUnmatchedRule(t *testing.T) {
	t.Parallel()
	if os.Getenv(ruleHelperEnv) != "" {
		newRule(t, `^DELETE FROM notes`, nil)
		t.Error("the subtest fails")
	}
}

// A variant that broke nothing must not count as caught because its subtest fails.
func TestWrapper_UnmatchedRuleEndsAVariant(t *testing.T) {
	t.Parallel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestHelperUnmatchedRule$") //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), ruleHelperEnv+"=1", "GOAUTH_MUTANT=Unmatched")
	if out, runErr := cmd.CombinedOutput(); runErr == nil || !strings.Contains(string(out), "\npanic: no statement ever matched the rule ^DELETE FROM notes") {
		t.Errorf("a variant whose rule never matched ended with %v, want a panic, which mutant.Run refuses:\n%s", runErr, out)
	}
}

func TestWrapper_FailsTheEventItIsTold(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for _, when := range []phase{before, after} {
			t.Run(string(when), func(t *testing.T) {
				t.Parallel()
				p := withTable(t, d, 1)[0]
				p.w.failAt(2, when)
				mustExec(t, p, `INSERT INTO notes (id) VALUES (1)`)
				if _, err := p.ExecContext(t.Context(), `INSERT INTO notes (id) VALUES (2)`); !errors.Is(err, errInjected) {
					t.Errorf("the second statement = %v, want the injected failure", err)
				}
				mustExec(t, p, `INSERT INTO notes (id) VALUES (3)`)
				want := map[phase]int{before: 2, after: 3}[when]
				if n := p.count(t, "notes"); n != want {
					t.Errorf("%d rows, want %d: a failure before the statement keeps it from running, one after it does not", n, want)
				}
			})
		}
	})
}

func TestBlockedBy_SeesTheWaiterAndOnlyIt(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := withTable(t, d, 3)
		admin, holder, waiter := pools[0], pools[1], pools[2]
		mustExec(t, admin, `INSERT INTO notes (id) VALUES (1), (2)`)
		update := func(id int) func(ctx context.Context, q sqlstore.DBTX) error {
			return func(ctx context.Context, q sqlstore.DBTX) error {
				_, err := q.ExecContext(ctx, `UPDATE notes SET note = 'x' WHERE id = `+strconv.Itoa(id))
				return err
			}
		}
		h := holder.w.hold(t)
		holding, waiting := holder.handle(t), waiter.handle(t)
		holds := started(func() error { return holding.Atomic(t.Context(), update(1)) })
		h.wait(t)
		if d.dialect == sqlstore.Postgres { // SQLite has one writer, whatever row it writes
			if err := waiting.Atomic(t.Context(), update(2)); err != nil {
				t.Fatal(err)
			}
			if lock := lockHeldBy(t, admin, waiter.w, h); lock != "" {
				t.Errorf("a call that waits for nothing is said to wait for %q", lock)
			}
		}
		blocked := started(func() error { return waiting.Atomic(t.Context(), update(1)) })
		if lock := blockedBy(t, admin, waiter, blocked, h); lock != map[string]string{"sqlite": "", "postgres": "transactionid"}[d.name] {
			t.Errorf("the waiter waits for %q", lock)
		}
		h.release()
		if err := errors.Join(holds.wait(t), blocked.wait(t)); err != nil {
			t.Fatal(err)
		}
	})
}

// helperEnv asks TestHelperOpen, in a child process, to open PostgreSQL.
const helperEnv = "GOAUTH_TEST_HELPER_OPEN"

func TestHelperOpen(t *testing.T) {
	t.Parallel()
	if os.Getenv(helperEnv) != "" {
		onPostgres.open(t, options{})
	}
}

func TestOpen_WithoutAnAddress(t *testing.T) {
	t.Parallel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ci, want string
		fails    bool
	}{{"", "--- SKIP: TestHelperOpen", false}, {"true", "--- FAIL: TestHelperOpen", true}} {
		cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestHelperOpen$", "-test.v") //nolint:gosec // G204: this test binary
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool {
			return strings.HasPrefix(v, addressVar+"=") || strings.HasPrefix(v, "CI=")
		}), helperEnv+"=1", "CI="+tc.ci)
		out, runErr := cmd.CombinedOutput()
		if (runErr != nil) != tc.fails || !strings.Contains(string(out), tc.want) {
			t.Errorf("with CI=%q and no address: %v, want %q\n%s", tc.ci, runErr, tc.want, out)
		}
	}
}

func openConnections(t *testing.T, want int) {
	t.Helper()
	each(t, func(t *testing.T, d db) {
		if got := d.open(t, options{conns: suitePool})[0].Stats(); got.OpenConnections != want || got.Idle != want {
			t.Errorf("%d connections are open and %d idle, want %d", got.OpenConnections, got.Idle, want)
		}
	})
}

func TestOpen_HoldsTheConnectionsItPromises(t *testing.T) { //nolint:paralleltest // it reserves connections for a child
	if !isChild {
		t.Run("here", func(t *testing.T) { openConnections(t, suitePool) })
	}
	postgresAddress(t)
	connections.takeForChildren(t, isChild, 1, parallelFlag(t))
	mutant.Run(t, mutant.Mutant{Name: "Child", Fails: "Small", Suite: func(t *testing.T) {
		openConnections(t, childPool)
		if !t.Failed() {
			t.Run("Small", func(t *testing.T) { t.Error("a child opened four connections, as it must") }) //nolint:paralleltest // it only fails
		}
	}})
}

// waitQueued waits until n requests wait for the budget.
func waitQueued(t *testing.T, b *budget, n int) {
	t.Helper()
	for deadline := time.Now().Add(overlapLimit); b.queue() != n; {
		pause(t, deadline, "nobody waits for the budget")
	}
}

func TestBudget_Table(t *testing.T) {
	t.Parallel()
	t.Run("grants what fits, in order", func(t *testing.T) {
		t.Parallel()
		b := newBudget(10)
		var order []string
		var mu sync.Mutex
		var wg sync.WaitGroup
		ask := func(name string, n int, until <-chan struct{}) {
			wg.Go(func() {
				if got := failuresOf(t, name, func(tb testing.TB) {
					b.take(tb, n)
					mu.Lock()
					order = append(order, name)
					mu.Unlock()
					<-until
				}); got != "" {
					t.Errorf("%s: %s", name, got)
				}
			})
		}
		served := func(n int) {
			t.Helper()
			for deadline := time.Now().Add(overlapLimit); ; pause(t, deadline, "a request that fits was not granted") {
				mu.Lock()
				got := len(order)
				mu.Unlock()
				if got == n {
					return
				}
			}
		}
		first, rest := make(chan struct{}), make(chan struct{})
		ask("first", 7, first)
		served(1)
		ask("large", 8, rest)
		waitQueued(t, b, 1)
		ask("small", 2, rest) // it would fit, and must not overtake
		waitQueued(t, b, 2)
		close(first)
		served(3)
		close(rest)
		wg.Wait()
		if order[0] != "first" || b.free != 10 || len(b.holders) != 0 {
			t.Errorf("order %v, %d free, holders %v, want first, 10 and none", order, b.free, b.holders)
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		b := newBudget(10)
		if got := failuresOf(t, "greedy", func(tb testing.TB) { b.take(tb, 11) }); !strings.Contains(got, "11 connections asked for, and the budget is 10") {
			t.Errorf("a request above the budget: %q", got)
		}
		if got := failuresOf(t, "all", func(tb testing.TB) { b.take(tb, 10) }); got != "" {
			t.Errorf("a request for the whole budget: %q", got)
		}
		got := failuresOf(t, "parent", func(tb testing.TB) {
			b.take(tb, 1)
			for _, name := range []string{"parent", "parent/child", "parent/child/grandchild"} {
				if again := failuresOf(t, name, func(tb testing.TB) { b.take(tb, 1) }); !strings.Contains(again, "parent holds a share") {
					t.Errorf("a second request of %s: %q", name, again)
				}
			}
			if other := failuresOf(t, "parents", func(tb testing.TB) { b.take(tb, 1) }); other != "" {
				t.Errorf("a request of another test with a like name: %q", other)
			}
		})
		if got != "" || b.free != 10 {
			t.Errorf("the parent failed with %q, and %d are free", got, b.free)
		}
	})
}

func TestBudget_ReservesForTheChildren(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		parallel, variants, want int
	}{{1, 7, 8}, {4, 7, 32}, {5, 7, 40}, {12, 3, 24}} {
		b := newBudget(processBudget)
		if got := failuresOf(t, "parent", func(tb testing.TB) {
			b.takeForChildren(tb, false, tc.variants, tc.parallel)
			if held := b.size - b.free; held != tc.want {
				t.Errorf("-parallel %d with %d variants reserves %d, want %d", tc.parallel, tc.variants, held, tc.want)
			}
		}); got != "" {
			t.Errorf("-parallel %d: %s", tc.parallel, got)
		}
	}
	b := newBudget(processBudget)
	if got := failuresOf(t, "parent", func(tb testing.TB) { b.takeForChildren(tb, false, 7, 6) }); !strings.Contains(got, "smaller -parallel") {
		t.Errorf("-parallel 6 failed with %q, want the flag named", got)
	}
	if got := failuresOf(t, "child", func(tb testing.TB) {
		b.takeForChildren(tb, true, 7, 12)
		if b.free != b.size {
			t.Error("a child reserved a share")
		}
	}); got != "" {
		t.Errorf("a child: %s", got)
	}
}

// No order of the tests may take more connections than the budget. Three siblings ask
// for nearly all of them at once.
func TestBudget_BoundsTheServer(t *testing.T) {
	t.Parallel()
	postgresAddress(t)
	var most, serving atomic.Int64
	for range 3 {
		t.Run("sibling", func(t *testing.T) {
			t.Parallel()
			p := onPostgres.open(t, options{conns: suitePool})[0]
			if n := serving.Add(1); n != 1 {
				t.Errorf("%d siblings hold %d connections each", n, suitePool+1)
			}
			defer serving.Add(-1)
			var n int64
			if err := p.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE application_name = $1`, applicationName).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > processBudget {
				t.Errorf("the server holds %d connections of this process, and the budget is %d", n, processBudget)
			}
			most.Store(max(most.Load(), n))
		})
	}
	t.Cleanup(func() {
		if got := most.Load(); got < suitePool {
			t.Errorf("the server was seen to hold %d connections of this process, want at least the %d of one sibling", got, suitePool)
		}
	})
}

// fullAt answers "too many connections" to the nth connection of each of the first
// rounds tries.
type fullAt struct {
	sqliteConnector
	nth, rounds int
	round, now  int
	open, most  int
}

type countedConn struct {
	driver.Conn
	c *fullAt
}

func (c countedConn) Close() error {
	c.c.open--
	return c.Conn.Close()
}

func (c *fullAt) Connect(ctx context.Context) (driver.Conn, error) {
	c.now++
	if c.round < c.rounds && c.now == c.nth {
		c.round, c.now = c.round+1, 0
		return nil, &pgconn.PgError{Code: "53300"}
	}
	conn, err := c.sqliteConnector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	c.open++
	c.most = max(c.most, c.open)
	return countedConn{Conn: conn, c: c}, nil
}

// Half a pool kept while waiting for the rest is what two processes would wait for
// each other with.
func TestOpen_FullServerIsTriedAgainWhole(t *testing.T) {
	t.Parallel()
	c := &fullAt{sqliteConnector: "file::memory:", nth: 20, rounds: 2}
	p := openAll(t, c, suitePool)
	if c.round != 2 || c.most != suitePool || c.open != suitePool || p.Stats().OpenConnections != suitePool {
		t.Errorf("after %d refusals %d connections are open, %d at most, want %d: those opened before a refusal are closed", c.round, c.open, c.most, suitePool)
	}
	never := &fullAt{sqliteConnector: "file::memory:", nth: 1, rounds: 1 << 30}
	got := failuresOf(t, "full", func(tb testing.TB) { openAllWithin(tb, never, 2, 0) })
	if !strings.Contains(got, "no room for 2 connections") || !strings.Contains(got, "it holds") {
		t.Errorf("a server that stays full: %q, want its count named", got)
	}
}

func TestVersions(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		query, oldest := `SELECT sqlite_version(), sqlite_version() >= '3.37'`, "3.37"
		if d.dialect == sqlstore.Postgres {
			query, oldest = `SELECT current_setting('server_version'), current_setting('server_version_num')::int >= 150000`, "15"
		}
		var version string
		var supported bool
		if err := d.open(t, options{})[0].QueryRowContext(t.Context(), query).Scan(&version, &supported); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s %s", d.name, version)
		if !supported {
			t.Errorf("%s %s is older than %s", d.name, version, oldest)
		}
	})
}
