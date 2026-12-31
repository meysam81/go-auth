package sqltest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// addressVar holds the address of a PostgreSQL server the tests may create schemas
// in.
const addressVar = "GOAUTH_TEST_POSTGRES_DSN"

// db is one of the two databases every test runs on.
type db struct {
	name    string
	dialect sqlstore.Dialect
}

var (
	onSQLite   = db{"sqlite", sqlstore.SQLite}
	onPostgres = db{"postgres", sqlstore.Postgres}
)

// each runs a test as the subtests sqlite and postgres.
func each(t *testing.T, run func(t *testing.T, d db)) {
	t.Helper()
	for _, d := range []db{onSQLite, onPostgres} {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			run(t, d)
		})
	}
}

// options is one pool on a database.
type options struct {
	conns  int               // how many connections; all are open before the test starts. 0 is 1
	params map[string]string // PostgreSQL: run-time parameters. SQLite: pragmas, over those of sqlitePragmas
	rules  []*rule           // what breaks the statements of the store
}

// pragma returns the setting of a SQLite pool.
func (o options) pragma(name string) string {
	if given, ok := o.params[name]; ok {
		return given
	}
	return sqlitePragmas[name]
}

// pool is a database/sql pool with the wrapper its statements pass through.
type pool struct {
	*sql.DB
	w *wrapper
	d db
}

func (p *pool) handle(tb testing.TB) sqlstore.Handle {
	tb.Helper()
	h, err := sqlstore.New(p.DB, p.d.dialect)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return h
}

// The tests see no power cut, which is all that synchronous changes. Without the disk
// syncs a queue of 32 writers is over in milliseconds; with them it takes seconds,
// and a busy timeout becomes a bet on the disk. The settings the package documents
// have tests of their own.
var sqlitePragmas = map[string]string{"busy_timeout": "60000", "synchronous": "OFF", "journal_mode": "WAL"}

// memoryDir is a directory in memory, on Linux. A database without disk syncs is kept
// there: a disk that stands still for ten seconds stops one thread of SQLite with a
// lock of the WAL index in its hands, and every other one answers "locking protocol",
// however long the busy timeout is (TestBusy_StalledIndexIsAnInfrastructureError).
const memoryDir = "/dev/shm"

// runDirVar names, in the environment of this process and of its children, the folder in
// memory that holds every database of the run.
const runDirVar = "GOAUTH_TEST_RUN_DIR"

// ownRunDir makes that folder and returns it, or "" where a parent process has made it or the
// machine has none. TestMain removes it: a child that dies, as a broken variant does, runs
// none of its cleanups.
func ownRunDir() (string, error) {
	if info, err := os.Stat(memoryDir); os.Getenv(runDirVar) != "" || err != nil || !info.IsDir() {
		return "", nil
	}
	dir, err := os.MkdirTemp(memoryDir, "sqltest-")
	if err != nil {
		return "", err
	}
	return dir, os.Setenv(runDirVar, dir)
}

func sqliteDir(tb testing.TB, synchronous string) string {
	tb.Helper()
	if info, err := os.Stat(memoryDir); synchronous != "OFF" || err != nil || !info.IsDir() {
		return tb.TempDir()
	}
	dir, err := os.MkdirTemp(os.Getenv(runDirVar), "sqltest-") //nolint:usetesting // TempDir is on the disk
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil { //nolint:gosec // G703: MkdirTemp made it
			tb.Errorf("remove the database: %v", err)
		}
	})
	return dir
}

// open returns one pool for each of opts, all on one new and empty database. It asks
// for the connections of all of them at once.
func (d db) open(tb testing.TB, opts ...options) []*pool {
	tb.Helper()
	conns := make([]int, len(opts))
	for i := range opts {
		conns[i] = max(opts[i].conns, 1)
		if isChild {
			conns[i] = min(conns[i], childPool)
		}
	}
	var connect connect
	if d.dialect == sqlstore.SQLite {
		connect = d.sqliteFile(tb, opts[0].pragma("synchronous"))
	} else {
		total := 1 // the administration of the schema
		for _, n := range conns {
			total += n
		}
		connect = d.postgresSchema(tb, total)
	}
	pools := make([]*pool, len(opts))
	for i, o := range opts {
		p := &pool{w: &wrapper{rules: o.rules}, d: d}
		p.DB = openAll(tb, connect(tb, p.w, o.params), conns[i])
		pools[i] = p
	}
	return pools
}

// migrated is open for one pool, with the schema in place and an empty event log.
func (d db) migrated(tb testing.TB, o options) *pool {
	tb.Helper()
	return d.migratedAll(tb, o)[0]
}

func (d db) migratedAll(tb testing.TB, opts ...options) []*pool {
	tb.Helper()
	pools := d.open(tb, opts...)
	if err := sqlstore.Migrate(tb.Context(), pools[0].DB, d.dialect); err != nil {
		tb.Fatalf("Migrate: %v", err)
	}
	pools[0].w.forget()
	return pools
}

// tables counts the tables of the library.
func (p *pool) tables(tb testing.TB) int {
	tb.Helper()
	if p.d.dialect == sqlstore.SQLite {
		return p.count(tb, `sqlite_master WHERE type = 'table' AND name LIKE 'goauth%'`)
	}
	return p.count(tb, `pg_tables WHERE schemaname = current_schema() AND tablename LIKE 'goauth%'`)
}

// connect returns the connector of a pool on the database that made it.
type connect func(tb testing.TB, w *wrapper, params map[string]string) driver.Connector

func (d db) sqliteFile(tb testing.TB, synchronous string) connect {
	tb.Helper()
	path := filepath.Join(sqliteDir(tb, synchronous), "auth.db")
	return func(_ testing.TB, w *wrapper, params map[string]string) driver.Connector {
		q := url.Values{}
		// In this order: the change to WAL syncs the disk unless it was told not to.
		for _, name := range []string{"busy_timeout", "synchronous", "journal_mode"} {
			q.Add("_pragma", name+"("+options{params: params}.pragma(name)+")")
		}
		return &wrappedConnector{inner: sqliteConnector("file:" + path + "?" + q.Encode()), w: w}
	}
}

// sqliteConnector is a data source name for the SQLite driver, which has no connector
// of its own.
type sqliteConnector string

func (c sqliteConnector) Connect(context.Context) (driver.Conn, error) {
	return c.Driver().Open(string(c))
}

func (sqliteConnector) Driver() driver.Driver { return sqliteDriver }

// sqliteDriver is the one that database/sql knows, with the functions that tests
// registered.
var sqliteDriver = func() driver.Driver {
	db, err := sql.Open("sqlite", "")
	if err != nil {
		panic(err)
	}
	defer db.Close() //nolint:errcheck // it opened nothing
	return db.Driver()
}()

// postgresAddress skips the test when no server is given, and fails it in CI.
func postgresAddress(tb testing.TB) string {
	tb.Helper()
	address := os.Getenv(addressVar)
	if address == "" {
		if os.Getenv("CI") == "true" {
			tb.Fatalf("%s is not set, and CI is true: nothing would be proved on PostgreSQL", addressVar)
		}
		tb.Skipf("%s is not set", addressVar)
	}
	return address
}

var applicationName = fmt.Sprintf("sqltest-%d", os.Getpid())

// postgresSchema makes a schema that is dropped when the test ends. total is every
// connection the test opens.
func (d db) postgresSchema(tb testing.TB, total int) connect {
	tb.Helper()
	address := postgresAddress(tb)
	connections.take(tb, total)
	schema := "goauth_" + strings.ToLower(rand.Text())
	connector := func(tb testing.TB, params map[string]string) driver.Connector {
		tb.Helper()
		cfg, err := pgx.ParseConfig(address)
		if err != nil {
			tb.Fatalf("%s cannot be parsed", addressVar) // the error may repeat it
		}
		cfg.RuntimeParams["search_path"] = `"` + schema + `"`
		cfg.RuntimeParams["application_name"] = applicationName
		for name, value := range params {
			cfg.RuntimeParams[name] = value
		}
		return stdlib.GetConnector(*cfg)
	}
	admin := openAll(tb, &wrappedConnector{inner: connector(tb, nil), w: &wrapper{}, counter: opened}, 1)
	mustExec(tb, admin, `CREATE SCHEMA "`+schema+`"`)
	tb.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := admin.ExecContext(ctx, `DROP SCHEMA "`+schema+`" CASCADE`); err != nil {
			tb.Errorf("drop the schema: %v", err)
		}
	})
	return func(tb testing.TB, w *wrapper, params map[string]string) driver.Connector {
		tb.Helper()
		return &wrappedConnector{inner: connector(tb, params), w: w, counter: opened}
	}
}

// fullServerLimit is how long openAll waits for a server that others fill.
const fullServerLimit = time.Minute

// openAll returns a pool whose n connections are open: opened on demand, the callers
// of a race would come one after another.
func openAll(tb testing.TB, c driver.Connector, n int) *sql.DB {
	tb.Helper()
	return openAllWithin(tb, c, n, fullServerLimit)
}

func openAllWithin(tb testing.TB, c driver.Connector, n int, limit time.Duration) *sql.DB {
	tb.Helper()
	deadline := time.Now().Add(limit)
	for {
		pool, err := tryOpenAll(tb.Context(), c, n)
		if err == nil {
			tb.Cleanup(func() {
				if closeErr := pool.Close(); closeErr != nil {
					tb.Errorf("close the pool: %v", closeErr)
				}
			})
			return pool
		}
		if refused, ok := errors.AsType[*pgconn.PgError](err); !ok || refused.Code != "53300" { // too_many_connections
			tb.Fatalf("open %d connections: %v", n, err)
		}
		if time.Now().After(deadline) {
			tb.Fatalf("the server had no room for %d connections within %v; it holds %s", n, limit, heldConnections(tb, c))
		}
		time.Sleep(100 * time.Millisecond) // set-up: nothing is asserted about the time
	}
}

// tryOpenAll opens n connections, or none.
func tryOpenAll(ctx context.Context, c driver.Connector, n int) (*sql.DB, error) {
	pool := sql.OpenDB(c)
	pool.SetMaxOpenConns(n)
	pool.SetMaxIdleConns(n)
	held := make([]*sql.Conn, 0, n)
	var err error
	for range n {
		var conn *sql.Conn
		if conn, err = pool.Conn(ctx); err != nil {
			break
		}
		held = append(held, conn)
	}
	for _, conn := range held {
		err = errors.Join(err, conn.Close()) // back to the pool
	}
	if err != nil {
		return nil, errors.Join(err, pool.Close())
	}
	return pool, nil
}

// heldConnections asks the server how many connections it holds, once there is room
// to ask.
func heldConnections(tb testing.TB, c driver.Connector) string {
	tb.Helper()
	pool := sql.OpenDB(c)
	defer pool.Close() //nolint:errcheck // the test has failed already
	var n int
	if err := pool.QueryRowContext(tb.Context(), `SELECT count(*) FROM pg_stat_activity`).Scan(&n); err != nil {
		return "too many to ask it: " + err.Error()
	}
	return fmt.Sprintf("%d", n)
}

func mustExec(tb testing.TB, q sqlstore.DBTX, statement string, args ...any) {
	tb.Helper()
	if _, err := q.ExecContext(tb.Context(), statement, args...); err != nil {
		tb.Fatalf("%.60s: %v", statement, err)
	}
}

// marks writes a statement with question marks as the dialect reads it.
func (d db) marks(statement string) string {
	if d.dialect == sqlstore.SQLite {
		return statement
	}
	var out []byte
	n := 0
	for i := range len(statement) {
		if statement[i] != '?' {
			out = append(out, statement[i])
			continue
		}
		n++
		out = fmt.Appendf(out, "$%d", n)
	}
	return string(out)
}

// count returns the number of rows a condition selects.
func (p *pool) count(tb testing.TB, from string, args ...any) int {
	tb.Helper()
	var n int
	if err := p.QueryRowContext(tb.Context(), p.d.marks(`SELECT count(*) FROM `+from), args...).Scan(&n); err != nil {
		tb.Fatalf("count %s: %v", from, err)
	}
	return n
}

// applicationSchema returns the schema that a pool's search path names.
func applicationSchema(tb testing.TB, p *pool) string {
	tb.Helper()
	var schema string
	if err := p.QueryRowContext(context.WithoutCancel(tb.Context()), `SELECT current_schema()`).Scan(&schema); err != nil {
		tb.Fatalf("current_schema: %v", err)
	}
	return strings.TrimPrefix(schema, "other_")
}

// requireSame fails unless err is nil and got equals want, field for field.
func requireSame(tb testing.TB, what string, got, want any, err error) {
	tb.Helper()
	if err != nil {
		tb.Errorf("%s: %v", what, err)
	} else if field := roundtrip.Diff(got, want); field != "" {
		tb.Errorf("%s: %s differs: got %+v, want %+v", what, field, got, want)
	}
}
