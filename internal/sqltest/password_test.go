package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/hashtest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
)

// passwordColumn is what an application writes over its own table: sqlstore keeps no
// table of users. An empty string is NULL.
type passwordColumn struct{ p *pool }

const (
	writeEncoded = `UPDATE app_subjects SET encoded = ?, encoded_version = encoded_version + 1 WHERE id = ? AND encoded_version = ?`
	swapEncoded  = `UPDATE app_subjects SET encoded = ? WHERE id = ? AND encoded = ?`
)

func (c passwordColumn) Add(ctx context.Context, subject string) error {
	_, err := c.p.ExecContext(ctx, c.p.d.marks(`INSERT INTO app_subjects (id, encoded, encoded_version) VALUES (?, NULL, 0)`), subject)
	return err
}

func (c passwordColumn) Read(ctx context.Context, subject string) (string, uint64, error) {
	var encoded sql.NullString
	var version uint64
	err := c.p.QueryRowContext(ctx, c.p.d.marks(`SELECT encoded, encoded_version FROM app_subjects WHERE id = ?`), subject).Scan(&encoded, &version)
	if errors.Is(err, sql.ErrNoRows) {
		err = store.ErrNotFound
	}
	return encoded.String, version, err
}

func (c passwordColumn) Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error) {
	return c.write(ctx, writeEncoded, sql.NullString{String: encoded, Valid: encoded != ""}, subject, version)
}

func (c passwordColumn) Swap(ctx context.Context, subject, old, encoded string) (bool, error) {
	if old == "" {
		return false, nil // no password is no string to swap
	}
	return c.write(ctx, swapEncoded, encoded, subject, old)
}

func (c passwordColumn) write(ctx context.Context, statement string, args ...any) (bool, error) {
	res, err := c.p.ExecContext(ctx, c.p.d.marks(statement), args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

var atomicEncoded = []string{"Write", "Swap"}

func passwordSuite(d db, atomic []string, rules ...*rule) func(t *testing.T) {
	open := func(t *testing.T) *pool {
		t.Helper()
		p := d.open(t, options{conns: suitePool, rules: rules})[0]
		collate := map[db]string{onPostgres: ` COLLATE "C"`}[d]
		mustExec(t, p, `CREATE TABLE app_subjects (id TEXT NOT NULL PRIMARY KEY`+collate+`, encoded TEXT`+collate+`, encoded_version BIGINT NOT NULL)`)
		return p
	}
	return hashtest.Suite(hashtest.Harness{
		New:        func(t *testing.T) hashtest.Store { return passwordColumn{open(t)} },
		NewSubject: func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
		Seam: func(t *testing.T, between func()) hashtest.Store {
			p := open(t)
			p.w.seam(between)
			return passwordColumn{p}
		},
		Atomic: atomic,
	})
}

func TestPasswordWrites_PassSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { passwordSuite(d, atomicEncoded)(t) })
}
