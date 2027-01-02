package sqltest

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// The sweep of pending authenticators beside an open transaction that replaces or confirms
// the expired one: it takes neither, and waits for the writer on SQLite alone.
func TestSweep_PendingBesideWrites(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := d.migratedAll(t, options{}, options{}, options{conns: 2})
		admin, holding, sweeping := pools[0], pools[1], pools[2]
		sweeper := sweeping.handle(t)
		s, err := sqlstore.NewTOTPStore(admin.handle(t))
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		record := func(subject string, state totp.State, expires time.Time) totp.Record {
			return totp.Record{Subject: subject, ID: rand.Text(), Secret: keyring.Sealed("sealed"), State: state, CreatedAt: t0, ExpiresAt: expires}
		}
		for _, what := range []string{"replaced", "enabled"} {
			subject := "s-" + what
			old := record(subject, totp.Pending, t0)
			if err = s.Insert(ctx, record(subject, totp.Enabled, t0.Add(-time.Hour)), t0); err != nil {
				t.Fatal(err)
			}
			if err = s.PutPending(ctx, old, t0.Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			tx, bound, h := openTx(t, holding)
			fresh := record(subject, totp.Pending, t0.Add(time.Hour))
			if what == "replaced" {
				if err = bound.totps.PutPending(ctx, fresh, t0); err != nil {
					t.Fatal(err)
				}
			} else {
				// An instance whose clock is behind confirms what is due by now.
				ok, enableErr := bound.totps.Enable(ctx, subject, old.ID, keyring.Sealed("next"), 5, t0.Add(-time.Second))
				if !ok || enableErr != nil {
					t.Fatal(ok, enableErr)
				}
			}
			var swept sqlstore.Swept
			sweep := started(func() (err error) { swept, err = sqlstore.Sweep(ctx, sweeper, t0, 1000); return err })
			if !settled(t, admin, sweeping, sweep, h) && d.dialect == sqlstore.Postgres {
				t.Errorf("%s: the sweep waits on PostgreSQL", what)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = sweep.wait(t); err != nil {
				t.Error(err)
			}
			if swept.PendingTOTP != 0 {
				t.Errorf("%s: the sweep counts %d", what, swept.PendingTOTP)
			}
			current, err := s.Current(ctx, subject)
			if err != nil {
				t.Errorf("%s: the confirmed record is gone: %v", what, err)
			}
			switch what {
			case "replaced":
				if p, err := s.Pending(ctx, subject, t0); err != nil || p.ID != fresh.ID {
					t.Errorf("the new pending record: %v", err)
				}
			case "enabled":
				if current.ID != old.ID {
					t.Errorf("the enabled record is not the confirmed one")
				}
			}
		}
		// A confirmation after the sweep finds nothing and changes nothing.
		old := record("s-late", totp.Pending, t0)
		current := record("s-late", totp.Enabled, t0.Add(-time.Hour))
		if err := errors.Join(s.Insert(ctx, current, t0), s.PutPending(ctx, old, t0.Add(-time.Minute))); err != nil {
			t.Fatal(err)
		}
		if swept, err := sqlstore.Sweep(ctx, sweeper, t0, 1000); err != nil || swept.PendingTOTP != 1 {
			t.Errorf("swept %d, want 1: %v", swept.PendingTOTP, err)
		}
		if ok, err := s.Enable(ctx, "s-late", old.ID, keyring.Sealed("next"), 5, t0.Add(-time.Second)); ok || err != nil {
			t.Errorf("a swept enrolment is enabled: %t %v", ok, err)
		}
		if got, err := s.Current(ctx, "s-late"); err != nil || got.ID != current.ID {
			t.Errorf("the current record: %v", err)
		}
		if _, err := s.Pending(ctx, "s-late", t0.Add(-time.Second)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("pending: %v", err)
		}
	})
}

// The same writes with no order forced, many times: the sweep takes the expired record
// or leaves the one that replaced it, and a confirmation is all or nothing.
func TestSweep_BesideEnrolmentStress(t *testing.T) {
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		h := d.migrated(t, options{conns: 8}).handle(t)
		s, err := sqlstore.NewTOTPStore(h)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		for round := range 300 {
			subject := rand.Text()
			record := func(state totp.State, expires time.Time) totp.Record {
				return totp.Record{Subject: subject, ID: rand.Text(), Secret: keyring.Sealed("sealed"), State: state, CreatedAt: t0, ExpiresAt: expires}
			}
			current, old := record(totp.Enabled, t0.Add(-time.Hour)), record(totp.Pending, t0)
			if err := errors.Join(s.Insert(ctx, current, t0), s.PutPending(ctx, old, t0.Add(-time.Minute))); err != nil {
				t.Fatal(err)
			}
			fresh, enabled := record(totp.Pending, t0.Add(time.Hour)), false
			if err := together(3, func(i int) (err error) {
				switch i {
				case 0:
					_, err = sqlstore.Sweep(ctx, h, t0, 10)
				case 1:
					if round%2 == 0 {
						err = s.PutPending(ctx, fresh, t0)
					} else {
						enabled, err = s.Enable(ctx, subject, old.ID, keyring.Sealed("next"), 5, t0.Add(-time.Second))
					}
				case 2:
					err = s.Delete(ctx, rand.Text(), t0)
				}
				return err
			}); err != nil {
				t.Fatal(round, err)
			}
			got, err := s.Current(ctx, subject)
			if err != nil {
				t.Fatalf("round %d: the current record is gone: %v", round, err)
			}
			if round%2 == 0 {
				if p, err := s.Pending(ctx, subject, t0); err != nil || p.ID != fresh.ID {
					t.Fatalf("round %d: the new pending record is gone: %v", round, err)
				}
			} else if want := map[bool]string{true: old.ID, false: current.ID}[enabled]; got.ID != want {
				t.Fatalf("round %d: enabled %t and the current record does not say so", round, enabled)
			}
		}
	})
}
