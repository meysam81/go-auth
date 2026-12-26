package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/recoverytest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

func recoverySuite(d db, rules ...*rule) func(t *testing.T) {
	plain, seamed := opener(d, rules...)
	return recoverytest.Suite(recoverytest.Harness{
		New:        func(t *testing.T) recovery.Store { return plain(t).sheets },
		NewSubject: func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
		Seam:       func(t *testing.T, between func()) recovery.Store { return seamed(t, between).sheets },
	})
}

func TestRecoveryStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { recoverySuite(d)(t) })
}

// spendBesideOthers spends a code and then takes the subject's lock once more, in one
// transaction, while another call for the subject waits. An application does so when it
// commits the code with the step of the sign-in that it completes. The call that stands
// in here for that step is TokenStore.Invalidate, which takes the same lock.
func spendBesideOthers(t *testing.T, other spendCompetitor, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{rules: rules}, options{})
	admin, spending, competing := pools[0], pools[1], pools[2]
	s, ctx, a := newStores(t, admin.handle(t)), t.Context(), holder(1)
	if err := s.sheets.Replace(ctx, a.sheet(), t0); err != nil {
		t.Fatal(err)
	}
	tx := credentialBegin(t, spending, sql.LevelDefault)
	if left, err := tx.sheets.Spend(ctx, a.subject, a.digests(), t0); err != nil || left.Remaining != 1 {
		t.Fatalf("Spend = (%+v, %v), want 1 code left", left, err)
	}
	handle := competing.handle(t)
	outside := newStores(t, handle)
	call := started(func() error { return other(ctx, handle, outside, a) })
	blockedBy(t, admin, competing, call, tx.held)
	_, laterErr := tx.tokens.Invalidate(ctx, resetPurpose, a.subject, t0)
	if laterErr != nil {
		t.Errorf("the later step of the transaction: %v", laterErr)
	}
	end := tx.Commit
	if laterErr != nil {
		end = tx.Rollback
	}
	if err := errors.Join(tx.end(end), call.wait(t)); err != nil {
		t.Error(err)
	}
}

type spendCompetitor func(ctx context.Context, h sqlstore.Handle, s stores, a arg) error

// spendCompetitors are the calls that take the subject's lock and then the sheet.
var spendCompetitors = map[string]spendCompetitor{
	"Replace": func(ctx context.Context, _ sqlstore.Handle, s stores, a arg) error {
		next := a.sheet()
		next.ID = "next"
		return s.sheets.Replace(ctx, next, t0)
	},
	"Delete": func(ctx context.Context, _ sqlstore.Handle, s stores, a arg) error {
		return s.sheets.Delete(ctx, a.subject, t0)
	},
	"Set": func(ctx context.Context, h sqlstore.Handle, _ stores, a arg) error {
		return credentialSetRemoval(ctx, h, a.subject)
	},
}

// credentialSetRemoval deletes the rows of the four stores as a set, the subject's row
// first, as the package documentation tells an application to.
func credentialSetRemoval(ctx context.Context, h sqlstore.Handle, subject string) error {
	return h.Atomic(ctx, func(ctx context.Context, q sqlstore.DBTX) error {
		for _, statement := range []string{lockSubject, `DELETE FROM goauth_tokens WHERE subject = ?`, deleteTOTP, lockSheet, deleteCodes, deleteSheet} {
			if _, err := q.ExecContext(ctx, db{dialect: h.Dialect()}.marks(statement), subject); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestRecoverySpend_WithAdvanceNeverDeadlocks(t *testing.T) {
	t.Parallel()
	for name, other := range spendCompetitors {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			spendBesideOthers(t, other)
		})
	}
}

// failingAudit records nothing and says so.
type failingAudit struct{ fails bool }

func (a *failingAudit) Log(context.Context, audit.Event) error {
	if a.fails {
		return errInjected
	}
	return nil
}

func TestLog_FailureInAUnitUndoesTheSpend(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx, log := newStores(t, p.handle(t)), t.Context(), &failingAudit{}
		m, err := recovery.New(recovery.Config{Ring: ring(t, ringKey(t, "one")), Audit: log, Count: 8, Method: "written-code"})
		if err != nil {
			t.Fatal(err)
		}
		sheet, err := m.Generate(ctx, s.sheets, "s", t0)
		if err != nil {
			t.Fatal(err)
		}
		tx, h := newBound(t, p, ctx)
		log.fails = true
		verified, err := m.Spend(ctx, newStores(t, h).sheets, "s", sheet.Codes[0].Reveal(), t0)
		if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, recovery.ErrInvalidCode) || !isZero(verified) {
			t.Errorf("Spend without a record of it = (%+v, %v), want audit.ErrNotRecorded and no fact", verified, err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if n := p.count(t, "goauth_recovery_codes WHERE used_at IS NULL"); n != 8 {
			t.Errorf("%d codes are unused after the rollback, want all 8", n)
		}
		log.fails = false
		if verified, err = m.Spend(ctx, s.sheets, "s", sheet.Codes[0].Reveal(), t0); err != nil || verified.Remaining != 7 {
			t.Errorf("Spend once more = (%+v, %v), want 7 codes left", verified, err)
		}
	})
}

// No method answers when a code was used, so its row is read.
func TestRecoverySpend_RecordsTheInstant(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, a, at := newStores(t, p.handle(t)), t.Context(), holder(1), t0.Add(90*time.Minute)
		if err := s.sheets.Replace(ctx, a.sheet(), t0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.sheets.Spend(ctx, a.subject, a.digests(), at); err != nil {
			t.Fatal(err)
		}
		if n := p.count(t, "goauth_recovery_codes WHERE digest = ? AND used_at = ?", []byte(a.digest()), at.UnixMicro()); n != 1 {
			t.Error("the spent code does not hold the instant of its use")
		}
		if n := p.count(t, "goauth_recovery_codes WHERE used_at IS NULL"); n != 1 {
			t.Errorf("%d codes hold no instant, want the 1 that was not spent", n)
		}
	})
}

// secondReplace starts a second sheet while the first one stands before its commit. The
// attack: both sheets are left valid, and codes that were given up go on working.
func secondReplace(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{rules: rules}, options{rules: rules})
	admin, first, second := pools[0], pools[1], pools[2]
	ctx, a, next := t.Context(), holder(1), holder(2)
	one, two := newStores(t, first.handle(t)), newStores(t, second.handle(t))
	sheet := next.sheet()
	sheet.ID = "second"
	h := first.w.hold(t)
	holding := started(func() error { return one.sheets.Replace(ctx, a.sheet(), t0) })
	h.wait(t)
	waiting := started(func() error { return two.sheets.Replace(ctx, sheet, t0) })
	blockedBy(t, admin, second, waiting, h)
	h.release()
	if err := errors.Join(holding.wait(t), waiting.wait(t)); err != nil {
		t.Fatal(err)
	}
	s := newStores(t, admin.handle(t))
	status, err := s.sheets.Status(ctx, a.subject)
	requireSame(t, "the sheet", status, recovery.Status{SheetID: "second", Remaining: 2, CreatedAt: sheet.CreatedAt}, err)
	if _, err = s.sheets.Find(ctx, a.subject, a.digests(), t0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a code of the first sheet = %v, want it void", err)
	}
	if n := admin.count(t, "goauth_recovery_codes"); n != 2 {
		t.Errorf("%d codes are stored, want the 2 of the second sheet", n)
	}
}

func TestRecoveryReplace_SecondLeavesOneSheet(t *testing.T) {
	t.Parallel()
	secondReplace(t)
}

// deleteLeavesNoRow looks at the tables: through the store, codes without a sheet show as
// nothing, and a sheet that is made later would find them.
func deleteLeavesNoRow(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	p := d.migrated(t, options{rules: rules})
	s, ctx, a, other := newStores(t, p.handle(t)), t.Context(), holder(1), arg{subject: "other", id: []byte{2}}
	if err := errors.Join(s.sheets.Replace(ctx, a.sheet(), t0), s.sheets.Replace(ctx, other.sheet(), t0), s.sheets.Delete(ctx, a.subject, t0)); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"goauth_recovery_sheets": 1, "goauth_recovery_codes": 2} {
		if n := p.count(t, table+" WHERE subject = ?", a.subject); n != 0 {
			t.Errorf("%s holds %d rows of the subject, want none", table, n)
		}
		if n := p.count(t, table+" WHERE subject = ?", other.subject); n != want {
			t.Errorf("%s holds %d rows of the other subject, want %d", table, n, want)
		}
	}
}

func TestRecoveryDelete_LeavesNoRow(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { deleteLeavesNoRow(t, d) })
}

func TestRecoveryReplace_RefusedSheetChangesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		mustExec(t, p, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
		s, ctx, a := newStores(t, p.handle(t)), t.Context(), holder(1)
		if err := s.sheets.Replace(ctx, a.sheet(), t0); err != nil {
			t.Fatal(err)
		}
		twice := holder(2).sheet()
		twice.Digests = []keyring.Digest{twice.Digests[0], twice.Digests[1], twice.Digests[0]}
		was := p.snapshot(t)
		requireFault(t, "Replace by a sheet that holds a digest twice", nil, s.sheets.Replace(ctx, twice, t0))
		p.requireUnchanged(t, "the refused sheet", was)
		tx, h := newBound(t, p, ctx)
		requireFault(t, "the same in a transaction", nil, newStores(t, h).sheets.Replace(ctx, twice, t0))
		mustExec(t, tx, `INSERT INTO notes (id) VALUES (1)`)
		if err := tx.Commit(); err != nil {
			t.Fatalf("the caller's commit: %v", err)
		}
		p.requireUnchanged(t, "the refused sheet in a transaction", was)
		if n := p.count(t, "notes"); n != 1 {
			t.Error("the caller's own row is gone")
		}
		if left, err := s.sheets.Spend(ctx, a.subject, a.digests(), t0); err != nil || left.Remaining != 1 {
			t.Errorf("Spend from the old sheet = (%+v, %v), want it to work", left, err)
		}
	})
}
