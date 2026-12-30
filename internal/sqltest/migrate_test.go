package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/webauthnstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// libraryTables is how many tables Migrate creates: those of the steps and its own.
const libraryTables = 15

// newest is the schema version this release makes.
const newest = 2

func (p *pool) migrate(tb testing.TB) error {
	tb.Helper()
	return sqlstore.Migrate(tb.Context(), p.DB, p.d.dialect)
}

func (p *pool) requireVersion(tb testing.TB, want int) {
	tb.Helper()
	if got, err := sqlstore.SchemaVersion(tb.Context(), p, p.d.dialect); err != nil || got != want {
		tb.Fatalf("SchemaVersion = (%d, %v), want %d", got, err, want)
	}
}

// Replicas start together. Those that read first and lock later fail on SQLite, and on
// PostgreSQL those that take no lock fail on CREATE TABLE IF NOT EXISTS.
func TestMigrate_ConcurrentStarts(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		levels := []string{""}
		if d.dialect == sqlstore.Postgres {
			levels = []string{"read committed", "serializable"}
		}
		for _, level := range levels {
			t.Run("default "+level, func(t *testing.T) {
				t.Parallel()
				opts := make([]options, 8)
				for i := range opts {
					if level != "" {
						opts[i].params = map[string]string{"default_transaction_isolation": level}
					}
				}
				pools := d.open(t, opts...)
				start := make(chan struct{})
				waits := make([]*running, len(pools))
				for i, p := range pools {
					waits[i] = started(func() error { <-start; return p.migrate(t) })
				}
				close(start)
				for i, wait := range waits {
					if err := wait.wait(t); err != nil {
						t.Errorf("start %d: %v", i, err)
					}
				}
				pools[0].requireVersion(t, newest)
				if n := pools[0].tables(t); n != libraryTables {
					t.Errorf("%d tables, want %d", n, libraryTables)
				}
			})
		}
	})
}

// startsTogether holds the first of two starts before its commit and lets the second
// begin. That the second is blocked proves little on PostgreSQL: CREATE TABLE blocks
// it too, on the first one's row in the catalog, and then fails. The kind of lock and
// the outcome tell the two apart.
func startsTogether(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	pools := d.open(t, options{}, options{rules: rules}, options{rules: rules})
	admin, first, second := pools[0], pools[1], pools[2]
	h := first.w.hold(t)
	firstStart := started(func() error { return first.migrate(t) })
	h.wait(t)
	secondStart := started(func() error { return second.migrate(t) })
	lock := blockedBy(t, admin, second, secondStart, h)
	ran := second.w.trace()
	h.release()
	if err := firstStart.wait(t); err != nil {
		t.Errorf("the first start: %v", err)
	}
	if err := secondStart.wait(t); err != nil {
		t.Errorf("the second start: %v", err)
	}
	want, wantRan := "", []string{"Begin"}
	if d.dialect == sqlstore.Postgres {
		want, wantRan = "advisory", []string{"Begin", "SELECT pg_advisory_xact_lock($1)"}
	}
	if lock != want || !slices.Equal(ran, wantRan) {
		t.Errorf("the second start waited for the lock %q after %q, want %q after %q", lock, ran, want, wantRan)
	}
	admin.requireVersion(t, newest)
}

func TestMigrate_SecondStartWaitsForTheLock(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		t.Run("Held", func(t *testing.T) { startsTogether(t, d) }) //nolint:paralleltest // its parent is parallel
	})
}

// processes returns pools of one connection on a file that none of them has opened yet,
// with the busy timeout and the journal that the package documents, as the replicas of an
// application have them. The syncs are off for the reason given at sqlitePragmas.
func processes(t *testing.T, path string, n int) []*sql.DB {
	t.Helper()
	pools := make([]*sql.DB, n)
	for i := range pools {
		db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout("+strconv.Itoa(int(documentedTimeout.Milliseconds()))+")&_pragma=journal_mode(WAL)&_pragma=synchronous(OFF)")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		pools[i] = db
	}
	return pools
}

const documentedTimeout = time.Minute

// requireBusy fails unless a start met another connection, which is an outage.
func requireBusy(t *testing.T, what string, err error) {
	t.Helper()
	requireFault(t, what, nil, err)
	if err == nil || !strings.Contains(err.Error(), "SQLITE_BUSY") {
		t.Errorf("%s = %v, want the busy database", what, err)
	}
}

// SQLite does not wait for the busy timeout when a connection changes a new file to WAL
// while another one writes, so a start on a new file can fail where one on a file in WAL
// waits. It has written nothing and can be made again.
func TestMigrate_NewSQLiteFileIsBusyAtOnce(t *testing.T) {
	t.Parallel()
	path := filepath.Join(sqliteDir(t, "OFF"), "auth.db")
	other, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close() //nolint:errcheck // closed below when all went well
	conn, err := other.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, conn, "BEGIN IMMEDIATE") // held until the start has answered
	starting := processes(t, path, 1)[0]
	began := time.Now()
	requireBusy(t, "Migrate beside a writer of a new file", sqlstore.Migrate(t.Context(), starting, sqlstore.SQLite))
	if took := time.Since(began); took >= documentedTimeout {
		t.Errorf("it waited for %v, so the busy timeout covers it and the documentation is wrong", took)
	}
	mustExec(t, conn, "ROLLBACK")
	if err := errors.Join(conn.Close(), other.Close()); err != nil {
		t.Fatal(err)
	}
	if err := sqlstore.Migrate(t.Context(), starting, sqlstore.SQLite); err != nil {
		t.Errorf("Migrate again = %v", err)
	}
}

// Replicas that open the file and migrate at the same moment. On a file in WAL each waits
// for the one before it. On a new one a start may be refused as busy, and works again
// once the others are done.
func TestMigrate_StartsTogetherOnASQLiteFile(t *testing.T) {
	t.Parallel()
	for name, inWAL := range map[string]bool{"in WAL": true, "new": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 20 {
				path := filepath.Join(sqliteDir(t, "OFF"), "auth.db")
				if inWAL { // the file stays so when nobody has it open
					first := processes(t, path, 1)[0]
					if err := errors.Join(first.PingContext(t.Context()), first.Close()); err != nil {
						t.Fatal(err)
					}
				}
				pools := processes(t, path, 4)
				failed := make([]error, len(pools))
				if err := together(len(pools), func(i int) error {
					failed[i] = sqlstore.Migrate(t.Context(), pools[i], sqlstore.SQLite)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				for i, err := range failed {
					switch {
					case err == nil:
						continue
					case inWAL:
						t.Errorf("start %d of a file in WAL: %v", i, err)
					default:
						requireBusy(t, "a start on a new file", err)
					}
					if err := sqlstore.Migrate(t.Context(), pools[i], sqlstore.SQLite); err != nil {
						t.Errorf("start %d again: %v", i, err)
					}
				}
				if got, err := sqlstore.SchemaVersion(t.Context(), pools[0], sqlstore.SQLite); err != nil || got != newest {
					t.Fatalf("SchemaVersion = (%d, %v), want %d", got, err, newest)
				}
			}
		})
	}
}

func setVersion(tb testing.TB, p *pool, version, readable int) {
	tb.Helper()
	mustExec(tb, p, p.d.marks(`UPDATE goauth_schema SET version = ?, readable_from = ?`), version, readable)
}

func TestMigrate_FirstStatementTakesTheLock(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.open(t, options{})[0]
		var keys []driver.Value
		for _, state := range []string{"empty", "migrated", "newer"} {
			if state == "newer" {
				setVersion(t, p, 99, 99)
			}
			p.w.forget()
			if err := p.migrate(t); (err != nil) != (state == "newer") {
				t.Fatalf("%s: Migrate = %v", state, err)
			}
			events := slices.DeleteFunc(p.w.events(), func(e event) bool { return e.phase == after })
			if d.dialect == sqlstore.SQLite {
				if events[0].kind != begin || events[0].text != "BEGIN IMMEDIATE" {
					t.Errorf("%s: it begins with %s", state, describe(events[0]))
				}
				continue
			}
			if events[0].kind != begin || events[0].text != "Read Committed" || events[1].text != "SELECT pg_advisory_xact_lock($1)" || len(events[1].args) != 1 {
				t.Fatalf("%s: it begins with %s and %s", state, describe(events[0]), describe(events[1]))
			}
			keys = append(keys, events[1].args[0].Value)
		}
		for _, key := range keys {
			if key != keys[0] {
				t.Errorf("the keys of the lock are %v, want one", keys)
			}
		}
	})
}

var releasedAt = time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)

// fillReleased writes a row into every table that a store of today reads, as a
// release at schema version one left it. Its statements never change.
func fillReleased(tb testing.TB, p *pool) {
	tb.Helper()
	at := releasedAt.UnixMicro()
	for _, s := range []struct {
		text string
		args []any
	}{
		{`INSERT INTO goauth_flows (id, kind, payload, expires_at, used_at) VALUES (?, ?, ?, ?, NULL)`, []any{"live", "k", []byte{1, 2}, at + 1}},
		{`INSERT INTO goauth_flows (id, kind, payload, expires_at, used_at) VALUES (?, ?, ?, ?, ?)`, []any{"taken", "k", []byte{}, at + 1, at}},
		{`INSERT INTO goauth_families
  (family, subject, state, generation, methods, proofs, fingerprint, stand_in, auth_time, created_at, activate_by, last_seen_at,
   expires_at, revoked_at, attrs, attrs_version, attrs_rev)
  VALUES (?, ?, 2, 2, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, ?, 3, 4)`, []any{
			"family", "owner", `["pwd","otp"]`, `[{"k":1,"id":"_w"},{"k":3,"id":""}]`, "stamp", at, at + 1, at + 2, at + 3, at + 4, []byte{5},
		}},
		{`INSERT INTO goauth_session_tokens (digest, family, generation, state, created_at, rotated_at, successor) VALUES (?, ?, 1, 3, ?, ?, ?)`, []any{
			[]byte{1}, "family", at + 1, at + 2, []byte{6},
		}},
		{`INSERT INTO goauth_session_tokens (digest, family, generation, state, created_at, rotated_at, successor) VALUES (?, ?, 2, 1, ?, NULL, NULL)`, []any{
			[]byte{2}, "family", at + 2,
		}},
		{`INSERT INTO goauth_subjects (subject, rev, purged_at) VALUES (?, 2, ?)`, []any{"erased", at}},
		{`INSERT INTO goauth_challenges
  (id, token, subject, class, action, session, stage, methods, proofs, since, facts, attempts, created_at, expires_at, hard_expires_at)
  VALUES (?, ?, ?, 3, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?)`, []any{
			"challenge", []byte{3}, "owner", "act", "family", "stage", `["pwd"]`, `[]`, "stamp", []byte{7}, at, at + 1, at + 2,
		}},
		{`INSERT INTO goauth_challenge_counters (subject, class, session, used, window_ends) VALUES (?, 3, ?, 4, ?)`, []any{"owner", "", at + 1}},
		{`INSERT INTO goauth_subjects (subject, rev, purged_at) VALUES (?, 3, NULL)`, []any{"owner"}},
		{`INSERT INTO goauth_webauthn_handles (subject, handle) VALUES (?, ?)`, []any{"owner", []byte{7}}},
		{`INSERT INTO goauth_webauthn_credentials
  (credential_id, subject, rp_id, version, public_key, algorithm, aaguid, transports, sign_count,
   backup_eligible, backup_state, uv_initialized, confirmation, discoverable, created_at, last_used_at, clone_suspected_at)
  VALUES (?, ?, ?, 2, ?, -7, ?, ?, 4294967295, 1, 0, 1, 2, 1, ?, ?, ?)`, []any{
			[]byte{9}, "owner", "example.test", []byte{8}, make([]byte, 16), `["usb","nfc"]`, at, at + 1, at + 2,
		}},
	} {
		mustExec(tb, p, p.d.marks(s.text), s.args...)
	}
	fillReleasedCredentials(tb, p)
}

// readReleased reads what fillReleased wrote back through the stores.
func readReleased(t *testing.T, p *pool) {
	t.Helper()
	ctx, h := t.Context(), p.handle(t)
	flows, err := sqlstore.NewFlowStore(h)
	if err != nil {
		t.Fatal(err)
	}
	f, err := flows.Take(ctx, "live", "k", releasedAt)
	requireSame(t, "the flow", f, store.Flow{Kind: "k", Payload: []byte{1, 2}, ExpiresAt: releasedAt.Add(time.Microsecond)}, err)
	if _, err = flows.Take(ctx, "taken", "k", releasedAt); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a taken flow after the upgrade = %v, want store.ErrNotFound", err)
	}
	readReleasedSession(t, h)
	readReleasedChallenge(t, h)
	handles, err := webauthnstore.NewHandleStore(h)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := handles.Subject(ctx, []byte{7})
	requireSame(t, "the handle", subject, "owner", err)
	creds, err := webauthnstore.NewCredentialStore(h)
	if err != nil {
		t.Fatal(err)
	}
	known := true
	list, err := creds.List(ctx, "owner", "example.test")
	requireSame(t, "the credential", list, []webauthn.Credential{{
		Version: 2, ID: []byte{9}, Subject: "owner", RPID: "example.test", PublicKey: []byte{8}, Algorithm: -7,
		Transports: []string{"usb", "nfc"}, SignCount: 4294967295, BackupEligible: true, UVInitialized: true,
		Confirmation: webauthn.Unconfirmed, Discoverable: &known, CreatedAt: releasedAt,
		LastUsedAt: releasedAt.Add(time.Microsecond), CloneSuspectedAt: releasedAt.Add(2 * time.Microsecond),
	}}, err)
	readReleasedCredentials(t, p)
}

// released reads the frozen text of one step, or of the version table for step 0.
func released(tb testing.TB, d db, step int) string {
	tb.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "schema", d.name, fmt.Sprintf("%04d.sql", step)))
	if err != nil {
		tb.Fatalf("step %d has no frozen text: %v", step, err)
	}
	return string(text)
}

func TestMigrate_FromEveryReleasedVersion(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		steps, err := sqlstore.Schema(d.dialect)
		if err != nil {
			t.Fatal(err)
		}
		for version := 1; version <= len(steps); version++ {
			t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
				t.Parallel()
				p := d.open(t, options{})[0]
				for step := range version + 1 {
					for text := range strings.SplitSeq(released(t, d, step), ";\n") {
						if text != "" {
							mustExec(t, p, text)
						}
					}
				}
				mustExec(t, p, d.marks(`INSERT INTO goauth_schema (id, version, readable_from) VALUES (1, ?, 1)`), version)
				p.requireVersion(t, version)
				fillReleased(t, p)
				if err := p.migrate(t); err != nil {
					t.Fatal(err)
				}
				p.requireVersion(t, len(steps))
				readReleased(t, p)
			})
		}
	})
}

// A database made by a release is never made again, so an edit of a step reaches none
// of them.
func TestSchema_ReleasedStepsAreFrozen(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		steps, err := sqlstore.Schema(d.dialect)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if got := strings.Join(step.Statements, ";\n") + ";\n"; got != released(t, d, step.Version) {
				t.Errorf("step %d differs from its frozen text; a correction is a step of its own:\n%s", step.Version, got)
			}
		}
		p := d.open(t, options{})[0]
		if err = p.migrate(t); err != nil {
			t.Fatal(err)
		}
		for _, e := range p.w.events() {
			if strings.Contains(e.text, "CREATE TABLE IF NOT EXISTS goauth_schema") && e.text+";\n" != released(t, d, 0) {
				t.Errorf("the version table differs from its frozen text:\n%s", e.text)
			}
		}
		if !strings.Contains(released(t, d, 0), "CREATE TABLE IF NOT EXISTS goauth_schema") {
			t.Error("the frozen text of the version table creates something else")
		}
	})
}

func TestMigrate_TwiceChangesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		fillReleased(t, p)
		if err := p.migrate(t); err != nil {
			t.Fatal(err)
		}
		p.requireVersion(t, newest)
		if n := p.count(t, "goauth_schema WHERE id = 1 AND readable_from = 1"); n != 1 {
			t.Errorf("%d records of the version, want 1 that says readable from 1", n)
		}
		readReleased(t, p)
	})
}

func TestMigrate_NewerSchema(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		for _, tc := range []struct {
			version, readable int
			accepted          bool
		}{{99, 1, true}, {99, newest + 1, false}, {newest + 1, newest + 1, false}, {-1, 0, false}, {1, 0, false}, {0, 1, false}} {
			setVersion(t, p, tc.version, tc.readable)
			if err := p.migrate(t); (err == nil) != tc.accepted {
				t.Errorf("version %d readable from %d: Migrate = %v, want accepted %v", tc.version, tc.readable, err, tc.accepted)
			}
			if n := p.count(t, "goauth_schema WHERE version = ? AND readable_from = ?", tc.version, tc.readable); n != 1 {
				t.Errorf("version %d readable from %d was changed", tc.version, tc.readable)
			}
		}
		// Tables and no record: the steps would fail on them, and nothing may be lost.
		mustExec(t, p, `DELETE FROM goauth_schema`)
		if err := p.migrate(t); err == nil {
			t.Error("a schema without its record was accepted")
		}
		if n := p.count(t, "goauth_schema"); n != 0 {
			t.Error("a refused Migrate left a record of the version")
		}
	})
}

// catalog describes every table and index of the library in the pool's schema.
func (p *pool) catalog(t *testing.T) []string {
	t.Helper()
	query := `SELECT type || ' ' || name || ': ' || coalesce(sql, '') FROM sqlite_master WHERE tbl_name <> 'goauth_schema' ORDER BY 1`
	if p.d.dialect == sqlstore.Postgres {
		query = `SELECT 'column ' || c.relname || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || coalesce(o.collname, '')
  FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid LEFT JOIN pg_collation o ON o.oid = a.attcollation
  WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND a.attnum > 0
UNION ALL SELECT 'constraint ' || conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE connamespace = current_schema()::regnamespace
UNION ALL SELECT 'index ' || indexname || ' ' || replace(indexdef, current_schema(), '') FROM pg_indexes WHERE schemaname = current_schema()
ORDER BY 1`
	}
	rows, err := p.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err is checked
	var out []string
	for rows.Next() {
		var line string
		if err = rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(line, " goauth_schema") {
			out = append(out, line)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSchema_StatementsCreateWhatMigrateCreates(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		var want, got []string
		t.Run("migrated", func(t *testing.T) { want = d.migrated(t, options{}).catalog(t) }) //nolint:paralleltest // the next one reads its result
		t.Run("copied", func(t *testing.T) {                                                 //nolint:paralleltest // see above
			p := d.open(t, options{})[0]
			steps, err := sqlstore.Schema(d.dialect)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range steps {
				for _, text := range step.Statements {
					mustExec(t, p, text)
				}
			}
			got = p.catalog(t)
			if n := p.tables(t); n != libraryTables-1 {
				t.Errorf("the statements create %d tables, want %d", n, libraryTables-1)
			}
			p.requireVersion(t, 0)
		})
		if len(want) < 25 || !slices.Equal(got, want) {
			t.Errorf("the statements create\n%s\nand Migrate\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

func TestSchemaVersion_Table(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.open(t, options{conns: 2})[0]
		p.requireVersion(t, 0)
		tx, _ := newBound(t, p, t.Context())
		if got, err := sqlstore.SchemaVersion(t.Context(), tx, d.dialect); err != nil || got != 0 {
			t.Errorf("inside a transaction: (%d, %v), want 0", got, err)
		}
		mustExec(t, tx, `CREATE TABLE of_the_caller (id INTEGER)`)
		if err := tx.Commit(); err != nil {
			t.Errorf("the caller's transaction is not usable after SchemaVersion: %v", err)
		}
		if err := p.migrate(t); err != nil {
			t.Fatal(err)
		}
		p.requireVersion(t, newest)
		setVersion(t, p, 0, 0)
		p.requireVersion(t, 0)
		setVersion(t, p, -1, 0)
		if got, err := sqlstore.SchemaVersion(t.Context(), p, d.dialect); err == nil || got != 0 {
			t.Errorf("a negative version: (%d, %v), want 0 and an error", got, err)
		}
		mustExec(t, p, `DELETE FROM goauth_schema`)
		if got, err := sqlstore.SchemaVersion(t.Context(), p, d.dialect); err == nil || got != 0 {
			t.Errorf("a table without its row: (%d, %v), want 0 and an error", got, err)
		}
		if got, err := sqlstore.SchemaVersion(t.Context(), nil, d.dialect); err == nil || got != 0 {
			t.Errorf("a nil database: (%d, %v), want 0 and an error", got, err)
		}
		if got, err := sqlstore.SchemaVersion(t.Context(), p, sqlstore.DialectUnset); err == nil || got != 0 {
			t.Errorf("no dialect: (%d, %v), want 0 and an error", got, err)
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if got, err := sqlstore.SchemaVersion(canceled, p, d.dialect); !errors.Is(err, context.Canceled) || got != 0 {
			t.Errorf("a canceled context: (%d, %v), want 0 and context.Canceled", got, err)
		}
	})
}

func TestMigrate_FailureLeavesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.open(t, options{})[0]
		steps, err := sqlstore.Schema(d.dialect)
		if err != nil {
			t.Fatal(err)
		}
		named := 0
		fails := func(nth int) bool {
			p.w.unhook()
			p.w.forget()
			p.w.failAt(nth, before)
			err := p.migrate(t)
			p.w.unhook()
			if err != nil && !errors.Is(err, errInjected) {
				t.Fatalf("event %d: %v, want the injected failure", nth, err)
			}
			// Whoever reads the log learns which statement of which step it was.
			ran := slices.DeleteFunc(p.w.events(), func(e event) bool { return e.phase == after })
			if i := slices.Index(steps[0].Statements, ran[min(nth, len(ran))-1].text); err != nil && i >= 0 {
				named++
				if want := fmt.Sprintf("step 1, statement %d:", i+1); !strings.Contains(err.Error(), want) {
					t.Errorf("event %d: %v, want %q named", nth, err, want)
				}
			}
			return err != nil
		}
		event := 1
		for ; fails(event); event++ {
			if n := p.tables(t); n != 0 {
				t.Fatalf("%d tables are left after event %d failed", n, event)
			}
			if event > 100 {
				t.Fatal("Migrate never succeeds")
			}
		}
		// The last run had fewer events than the one that was to fail, so it succeeded:
		// the second run after a failure, for every event.
		if named != len(steps[0].Statements) {
			t.Errorf("%d failures of a statement of the step were seen, want %d", named, len(steps[0].Statements))
		}
		if event < 28 {
			t.Errorf("%d events failed in turn, want one for each statement and both ends", event-1)
		}
		p.requireVersion(t, newest)
		if n := p.tables(t); n != libraryTables {
			t.Errorf("%d tables, want %d", n, libraryTables)
		}
	})
}

// PostgreSQL: the application chooses the schema through search_path.
func TestMigrate_UsesTheSearchPath(t *testing.T) {
	t.Parallel()
	p := onPostgres.open(t, options{conns: 1})[0]
	mustExec(t, p, `CREATE SCHEMA other_`+applicationSchema(t, p))
	t.Cleanup(func() {
		if _, err := p.ExecContext(context.WithoutCancel(t.Context()), `DROP SCHEMA other_`+applicationSchema(t, p)+` CASCADE`); err != nil {
			t.Errorf("drop the other schema: %v", err)
		}
	})
	if err := p.migrate(t); err != nil {
		t.Fatal(err)
	}
	fillReleased(t, p)
	own := applicationSchema(t, p)
	mustExec(t, p, `SET search_path TO other_`+own)
	p.requireVersion(t, 0)
	if err := p.migrate(t); err != nil {
		t.Fatal(err)
	}
	p.requireVersion(t, newest)
	if tables, rows := p.tables(t), p.count(t, "goauth_flows"); tables != libraryTables || rows != 0 {
		t.Errorf("the other schema has %d tables and %d flows, want %d and none", tables, rows, libraryTables)
	}
	mustExec(t, p, `SET search_path TO "`+own+`"`)
	readReleased(t, p)
}

// The attack: a schema that stands before the one holding the tables on search_path
// gets a second, empty set of tables at the next start, and every passkey, revocation
// and mark drops out of sight without an error. With the server's default path
// ("$user", public) a schema named after the role is enough (CWE-426, CWE-636).
func TestMigrate_NeverShadowsTheSchemaInUse(t *testing.T) {
	t.Parallel()
	// The second pool has run no statement of the library: a driver that keeps
	// prepared statements would otherwise go on reading the old table.
	pools := onPostgres.open(t, options{conns: 1}, options{conns: 1})
	first, second := pools[0], pools[1]
	own := applicationSchema(t, first)
	if err := first.migrate(t); err != nil {
		t.Fatal(err)
	}
	fillReleased(t, first)
	mustExec(t, first, `CREATE SCHEMA other_`+own)
	t.Cleanup(func() {
		if _, err := first.ExecContext(context.WithoutCancel(t.Context()), `DROP SCHEMA other_`+own+` CASCADE`); err != nil {
			t.Errorf("drop the other schema: %v", err)
		}
	})
	mustExec(t, second, `SET search_path TO other_`+own+`, "`+own+`"`)

	// An operator reads this one line: it names the schema and says what to do with it.
	want := fmt.Sprintf("sqlstore: Migrate: the tables in use are in schema %q, and new ones in the first schema of search_path would hide them: name %q first in search_path", own, own)
	err := second.migrate(t)
	if err == nil || err.Error() != want {
		t.Errorf("Migrate = %v\nwant %s", err, want)
	}
	if n := second.count(t, "pg_tables WHERE schemaname = current_schema() AND tablename LIKE 'goauth%'"); n != 0 {
		t.Errorf("Migrate = %v, and it made %d tables in front of the ones in use", err, n)
	}
	readReleased(t, second)

	// A set of its own in the first schema is the one the stores use, whatever stands later.
	mustExec(t, first, `SET search_path TO other_`+own)
	if err = first.migrate(t); err != nil {
		t.Fatal(err)
	}
	mustExec(t, first, `SET search_path TO other_`+own+`, "`+own+`"`)
	if err = first.migrate(t); err != nil {
		t.Errorf("Migrate with the tables in the first schema and others in the second: %v", err)
	}
}

// A role that may read and write the tables and not create any cannot migrate, also when
// nothing is missing, and can still ask for the version.
func TestMigrate_NeedsTheRightToCreate(t *testing.T) {
	t.Parallel()
	p := onPostgres.migrated(t, options{})
	mustExec(t, p, `SET ROLE pg_read_all_data`)
	p.requireVersion(t, newest)
	if err := p.migrate(t); err == nil || !strings.Contains(err.Error(), "version table") {
		t.Errorf("Migrate without the right to create = %v, want it to fail on the version table", err)
	}
	mustExec(t, p, `RESET ROLE`)
	if err := p.migrate(t); err != nil {
		t.Errorf("Migrate with the right: %v", err)
	}
}

func TestMigrate_RefusesIncomplete(t *testing.T) {
	t.Parallel()
	p := onSQLite.open(t, options{})[0]
	if err := sqlstore.Migrate(t.Context(), nil, sqlstore.SQLite); err == nil {
		t.Error("Migrate of a nil database succeeded")
	}
	for _, d := range []sqlstore.Dialect{sqlstore.DialectUnset, 3} {
		if err := sqlstore.Migrate(t.Context(), p.DB, d); err == nil || len(p.w.events()) != 0 {
			t.Errorf("Migrate of dialect %d = %v after %d events, want a refusal before any", d, err, len(p.w.events()))
		}
	}
}
