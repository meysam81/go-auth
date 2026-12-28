package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// migrateLock is the key of the advisory lock every Migrate takes on PostgreSQL.
const migrateLock int64 = 0x676f61757468 // "goauth"

const (
	insertVersion = `INSERT INTO goauth_schema (id, version, readable_from) VALUES (1, 0, 0) ON CONFLICT (id) DO NOTHING`
	selectVersion = `SELECT version, readable_from FROM goauth_schema WHERE id = 1`
)

var (
	takeMigrateLock = sqlkit.Q(`SELECT pg_advisory_xact_lock(?)`)
	updateVersion   = sqlkit.Q(`UPDATE goauth_schema SET version = ?, readable_from = ? WHERE id = 1`)
)

// Migrate applies the missing steps in one transaction. It refuses a database that
// a newer release has migrated past what this release can use.
//
// Replicas may start it together: each waits for the one before it. On SQLite that holds
// for a file that is in WAL mode already, with a busy timeout on every connection. The
// first connections to a new file change it to WAL, and SQLite refuses that change at once
// while another connection writes, whatever the busy timeout is: Migrate then answers a
// busy database, has written nothing and can be called again. So let one process open a
// new file before the others start (measured on SQLite 3.54.1).
//
// A database at a newer version is accepted, and left alone, while the steps this release
// does not know say that it can still be used.
//
// On PostgreSQL it needs the right to create tables in the first schema of search_path,
// also when no step is missing (measured on PostgreSQL 15.20, 17.12 and 19.0): run it as
// a role that has it, and let a role without it read [SchemaVersion]. It refuses a
// database whose tables stand in a later schema of search_path, and the error names the
// schema to put first.
func Migrate(ctx context.Context, db *sql.DB, d Dialect) error {
	if db == nil {
		return errors.New("sqlstore: Migrate: nil database")
	}
	steps, err := Schema(d)
	if err != nil {
		return fmt.Errorf("sqlstore: Migrate: %w", err)
	}
	h, err := New(db, d)
	if err != nil {
		return fmt.Errorf("sqlstore: Migrate: %w", err)
	}
	if err := h.Atomic(ctx, func(ctx context.Context, q DBTX) error { return migrate(ctx, q, d, steps) }); err != nil {
		return fmt.Errorf("sqlstore: Migrate: %w", err)
	}
	return nil
}

// migrate runs inside a unit. On SQLite the unit began with the write lock; on
// PostgreSQL the first statement is a lock of its own, without which replicas that
// start together fail on CREATE TABLE IF NOT EXISTS.
func migrate(ctx context.Context, q DBTX, d Dialect, steps []Migration) error {
	numbered := d == Postgres
	exec := func(what, query string, args ...any) error {
		if _, err := q.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}
	if d == Postgres {
		if err := exec("lock", takeMigrateLock.Text(numbered), migrateLock); err != nil {
			return err
		}
	}
	if d == Postgres {
		// CREATE TABLE creates in the first schema of search_path, while a name is
		// looked up in all of them: a second set of tables would hide the first.
		var elsewhere string
		if err := q.QueryRowContext(ctx, postgresVersionElsewhere).Scan(&elsewhere); err != nil {
			return fmt.Errorf("find the version table: %w", err)
		}
		if elsewhere != "" {
			return fmt.Errorf("the tables in use are in schema %q, and new ones in the first schema of search_path would hide them: name %q first in search_path", elsewhere, elsewhere)
		}
	}
	for _, statement := range statements(versionTable, d) {
		if err := exec("version table", statement); err != nil {
			return err
		}
	}
	if err := exec("version row", insertVersion); err != nil {
		return err
	}
	var version, readable int
	if err := q.QueryRowContext(ctx, selectVersion).Scan(&version, &readable); err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	todo, version, readable, err := pending(steps, version, readable)
	if err != nil || len(todo) == 0 {
		return err
	}
	for _, step := range todo {
		for i, statement := range step.Statements {
			if err := exec(fmt.Sprintf("step %d, statement %d", step.Version, i+1), statement); err != nil {
				return err
			}
		}
	}
	return exec("record version", updateVersion.Text(numbered), version, readable)
}

// pending returns the steps a database at version still needs, and what to record
// once they have run. readable is the largest ReadableFrom of the steps applied so
// far and never falls: a later additive step must not reopen the database to a
// release that an earlier one shut out.
func pending(steps []Migration, version, readable int) (todo []Migration, newVersion, newReadable int, err error) {
	newest := 0
	if len(steps) > 0 {
		newest = steps[len(steps)-1].Version
	}
	switch {
	case version < 0, readable > version, version > 0 && readable < 1:
		return nil, 0, 0, fmt.Errorf("the schema record is not valid: version %d, readable from %d", version, readable)
	case readable > newest: // and so is version
		return nil, 0, 0, fmt.Errorf("the database is at schema version %d, which only releases that know version %d can use; this one knows %d", version, readable, newest)
	}
	newVersion, newReadable = version, readable
	for _, step := range steps {
		if step.Version > version {
			todo = append(todo, step)
			newVersion, newReadable = step.Version, max(newReadable, step.ReadableFrom)
		}
	}
	return todo, newVersion, newReadable, nil
}

// The catalog is asked for the table: a statement that fails because it is missing
// would end a caller's transaction on PostgreSQL.
const (
	sqliteHasVersion   = `SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'goauth_schema')`
	postgresHasVersion = `SELECT to_regclass('goauth_schema') IS NOT NULL`

	// The schema that holds the version table when it is not the first of search_path.
	postgresVersionElsewhere = `SELECT coalesce((SELECT n.nspname::text FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.oid = to_regclass('goauth_schema') AND n.nspname <> current_schema()), '')`
)

// SchemaVersion returns the applied version, 0 for a database without the schema.
func SchemaVersion(ctx context.Context, q DBTX, d Dialect) (int, error) {
	if q == nil {
		return 0, errors.New("sqlstore: SchemaVersion: nil database")
	}
	if err := d.check(); err != nil {
		return 0, fmt.Errorf("sqlstore: SchemaVersion: %w", err)
	}
	hasVersion := sqliteHasVersion
	if d == Postgres {
		hasVersion = postgresHasVersion
	}
	var exists bool
	if err := q.QueryRowContext(ctx, hasVersion).Scan(&exists); err != nil {
		return 0, fmt.Errorf("sqlstore: SchemaVersion: %w", err)
	}
	if !exists {
		return 0, nil
	}
	var version, readable int
	if err := q.QueryRowContext(ctx, selectVersion).Scan(&version, &readable); err != nil {
		return 0, fmt.Errorf("sqlstore: SchemaVersion: %w", err)
	}
	if version < 0 {
		return 0, fmt.Errorf("sqlstore: SchemaVersion: the schema record is not valid: version %d", version)
	}
	return version, nil
}
