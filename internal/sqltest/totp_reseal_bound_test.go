package sqltest

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/totp"
)

// resealWorld enrolls a current and a pending secret under one key, and returns a
// manager whose active key is a newer one.
func resealWorld(t *testing.T, s stores) *totp.Manager {
	t.Helper()
	older, newer := ringKey(t, "one"), ringKey(t, "two")
	manager := func(r *keyring.Ring) *totp.Manager {
		m, err := totp.New(totp.Config{Ring: r, Audit: audit.Discard(), Issuer: "Example", PendingTTL: 10 * time.Minute, MaxFailures: 5})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	was := manager(ring(t, older))
	e, err := was.Enrol(t.Context(), s.totps, "owner-1", "account", t0)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totptest.Code(e.Secret.Reveal(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = was.Confirm(t.Context(), s.totps, "owner-1", code, t0); err != nil {
		t.Fatal(err)
	}
	if _, err = was.Enrol(t.Context(), s.totps, "owner-1", "account", t0); err != nil {
		t.Fatal(err)
	}
	return manager(ring(t, newer, older))
}

// The package comment of sqlstore: after any other error of a store, make no further call
// on the handle. The application cannot keep that between the two secrets of a Reseal.
func TestInTransaction_ResealStopsAfterAStoreError(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		m := resealWorld(t, newStores(t, p.handle(t)))
		_, h := newBound(t, p, context.WithoutCancel(t.Context()))
		bound := newStores(t, h).totps
		var statements int
		var further []string
		p.w.on(func(_ context.Context, e event) error {
			if e.phase != before || e.kind != statement {
				return nil
			}
			statements++
			if statements == 1 {
				return errInjected
			}
			further = append(further, e.text)
			return nil
		})
		err := m.Reseal(t.Context(), bound, "owner-1", t0)
		p.w.unhook()
		if err == nil {
			t.Fatal("the failure was not answered")
		}
		if len(further) != 0 {
			t.Errorf("after the store failed, Reseal ran %d more statements on the bound handle, the last: %.60q", len(further), further[len(further)-1])
		}
	})
}

// CWE-754: SQLite ends the transaction with some errors (a full disk, an I/O error, a
// trigger that raises ROLLBACK, which stands in for them here), and what is written on
// the handle afterwards stays although the transaction does not.
func TestInTransaction_ResealWritesNothingOutsideTheTransaction(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{conns: 2})
	m := resealWorld(t, newStores(t, p.handle(t)))
	mustExec(t, p, `CREATE TRIGGER full BEFORE UPDATE ON goauth_totp WHEN OLD.slot = 1
BEGIN SELECT RAISE(ROLLBACK, 'the database or disk is full'); END`)
	current := func() (sealed []byte) {
		if err := p.QueryRowContext(t.Context(), `SELECT secret FROM goauth_totp WHERE slot = 2`).Scan(&sealed); err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	was := current()
	tx, err := p.BeginTx(context.WithoutCancel(t.Context()), nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := sqlstore.NewTx(tx, sqlstore.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Reseal(t.Context(), newStores(t, h).totps, "owner-1", t0); err == nil {
		t.Fatal("the failure was not answered")
	}
	commit := tx.Commit()
	if commit == nil {
		t.Fatal("the transaction outlived the error, and the test proves nothing")
	}
	if !bytes.Equal(current(), was) {
		t.Errorf("the transaction did not commit (%v), and the current secret was rewritten all the same", commit)
	}
}
