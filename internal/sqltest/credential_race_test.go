package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// credentialHoldAfter stops the next unit of the pool once its nth statement has run,
// with the limit of hold.
func credentialHoldAfter(tb testing.TB, w *wrapper, n int) *held {
	tb.Helper()
	h := &held{reached: make(chan struct{}), resume: make(chan struct{})}
	var first sync.Once
	w.on(func(_ context.Context, e event) error {
		if e.phase != after || e.kind != statement || e.nth != n {
			return nil
		}
		first.Do(func() {
			h.pid = e.pid
			close(h.reached)
			select {
			case <-h.resume:
				h.released.Store(eventSeq.Add(1))
			case <-time.After(overlapLimit):
				tb.Errorf("%s: a unit was held after statement %d for %v and nobody released it", noOverlap, n, overlapLimit)
			}
		})
		return nil
	})
	tb.Cleanup(h.release)
	return h
}

func credentialHoldBeforeCommit(tb testing.TB, w *wrapper) *held {
	tb.Helper()
	return w.hold(tb)
}

// credentialSettled returns when a call has ended, or waits for what the held unit holds,
// whichever comes first, and says whether it has ended. For PostgreSQL alone.
func credentialSettled(tb testing.TB, admin, waiter *pool, call *running, h *held) bool {
	tb.Helper()
	for deadline := time.Now().Add(overlapLimit); ; pause(tb, deadline, "the call neither ended nor waited") {
		select {
		case err := <-call.done:
			call.done <- err // for who waits for the call
			return true
		default:
		}
		if lockHeldBy(tb, admin, waiter.w, h) != "" {
			return false
		}
	}
}

// credentialCall is one method, with the arguments it needs, on whichever stores.
type credentialCall func(ctx context.Context, s stores) error

// credentialRace is two calls for one subject. The first is held where hold says, and the
// second must be seen waiting for it before it goes on. left looks at what there is once
// both have answered without an error.
type credentialRace struct {
	prepare       credentialCall // may be nil
	first, second credentialCall
	hold          func(tb testing.TB, w *wrapper) *held
	left          func(t *testing.T, admin *pool)

	firstRules, secondRules []*rule
	// missed is set for a variant without a lock: the second call then ends beside the
	// first, and what it missed shows once that one has committed.
	missed bool
}

func (r credentialRace) run(t *testing.T, d db) {
	t.Helper()
	pools := d.migratedAll(t, options{}, options{rules: r.firstRules}, options{rules: r.secondRules})
	admin, holding, waiting := pools[0], pools[1], pools[2]
	ctx := t.Context()
	if r.prepare != nil {
		if err := r.prepare(ctx, newStores(t, admin.handle(t))); err != nil {
			t.Fatal(err)
		}
	}
	one, two := newStores(t, holding.handle(t)), newStores(t, waiting.handle(t))
	h := r.hold(t, holding.w)
	first := started(func() error { return r.first(ctx, one) })
	h.wait(t)
	second := started(func() error { return r.second(ctx, two) })
	var err error
	if r.missed {
		err = second.wait(t)
		h.release()
	} else {
		blockedBy(t, admin, waiting, second, h)
		h.release()
		err = second.wait(t)
	}
	if err = errors.Join(first.wait(t), err); err != nil {
		t.Fatal(err)
	}
	r.left(t, admin)
}

// The enrolments and the removals of the subject "s".

func putPending(ctx context.Context, s stores) error {
	return s.totps.PutPending(ctx, holder(1).pending(), t0)
}

func importTOTP(ctx context.Context, s stores) error {
	return s.totps.Insert(ctx, holder(1).current(totp.Enabled), t0)
}

// enableTOTP fails when the pending record is there or gone against what the test wants.
func enableTOTP(want bool) credentialCall {
	return func(ctx context.Context, s stores) error {
		a := holder(1)
		ok, err := s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 7, t0)
		if err == nil && ok != want {
			err = fmt.Errorf("Enable = %v, want %v", ok, want)
		}
		return err
	}
}

func deleteTOTPs(ctx context.Context, s stores) error { return s.totps.Delete(ctx, "s", t0) }

// firstSheet has as many codes as the smallest sheet of the recovery package.
func firstSheet() recovery.Sheet {
	sheet := holder(1).sheet()
	for n := byte(len(sheet.Digests)); n < 8; n++ {
		sheet.Digests = append(sheet.Digests, keyring.Digest{0xd4, n})
	}
	return sheet
}

func replaceSheet(ctx context.Context, s stores) error {
	return s.sheets.Replace(ctx, firstSheet(), t0)
}

func deleteSheets(ctx context.Context, s stores) error { return s.sheets.Delete(ctx, "s", t0) }

// nothingLeft fails when a record outlived the removal that came last (CWE-362, CWE-613).
func nothingLeft(t *testing.T, admin *pool) {
	t.Helper()
	for _, table := range []string{"goauth_totp", "goauth_recovery_sheets", "goauth_recovery_codes"} {
		if n := admin.count(t, table); n != 0 {
			t.Errorf("%s holds %d rows, want none: they outlived their removal", table, n)
		}
	}
}

func wholeSheet(t *testing.T, admin *pool) {
	t.Helper()
	want := firstSheet()
	got, err := newStores(t, admin.handle(t)).sheets.Status(t.Context(), "s")
	requireSame(t, "the sheet that was made last", got, recovery.Status{SheetID: want.ID, Remaining: len(want.Digests), CreatedAt: want.CreatedAt}, err)
}

func wholeRecord(want totp.Record, read func(ctx context.Context, s stores) (totp.Record, error)) func(t *testing.T, admin *pool) {
	return func(t *testing.T, admin *pool) {
		t.Helper()
		got, err := read(t.Context(), newStores(t, admin.handle(t)))
		requireSame(t, "the record that was made last", got, want, err)
		if n := admin.count(t, "goauth_totp"); n != 1 {
			t.Errorf("%d records are stored, want 1", n)
		}
	}
}

// totpRemovalRaces are the enrolments of an authenticator and its removal, each of the
// two held before its commit.
func totpRemovalRaces() map[string]credentialRace {
	hold := credentialHoldBeforeCommit
	pending := wholeRecord(holder(1).pending(), func(ctx context.Context, s stores) (totp.Record, error) { return s.totps.Pending(ctx, "s", t0) })
	current := wholeRecord(holder(1).current(totp.Enabled), func(ctx context.Context, s stores) (totp.Record, error) { return s.totps.Current(ctx, "s") })
	return map[string]credentialRace{
		"PutPending_Delete": {first: putPending, second: deleteTOTPs, hold: hold, left: nothingLeft},
		"Delete_PutPending": {first: deleteTOTPs, second: putPending, hold: hold, left: pending},
		"Insert_Delete":     {first: importTOTP, second: deleteTOTPs, hold: hold, left: nothingLeft},
		"Delete_Insert":     {first: deleteTOTPs, second: importTOTP, hold: hold, left: current},
		"Enable_Delete":     {prepare: putPending, first: enableTOTP(true), second: deleteTOTPs, hold: hold, left: nothingLeft},
		"Delete_Enable":     {prepare: putPending, first: deleteTOTPs, second: enableTOTP(false), hold: hold, left: nothingLeft},
	}
}

// A second factor or a recovery sheet that is being enrolled never outlives its removal,
// and a removal never takes a part of one: the attack is a factor that an owner believes
// is gone, or a sheet without its codes that locks the owner out.
func TestCredentialRemoval_RacesEnrolment(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, race := range totpRemovalRaces() {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				race.run(t, d)
			})
		}
		for name, tc := range map[string]struct {
			race       credentialRace
			statements int
		}{
			"Replace": {credentialRace{first: replaceSheet, second: deleteSheets, left: nothingLeft}, 11},
			"Delete":  {credentialRace{first: deleteSheets, second: replaceSheet, left: wholeSheet}, 4},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				t.Run("Statements", func(t *testing.T) {
					t.Parallel()
					p := d.migrated(t, options{})
					if err := tc.race.first(t.Context(), newStores(t, p.handle(t))); err != nil {
						t.Fatal(err)
					}
					ran := 0
					for _, e := range p.w.events() {
						if e.phase == before && e.kind == statement {
							ran++
						}
					}
					if ran != tc.statements {
						t.Errorf("%s runs %d statements, want %d: each needs its point in this test", name, ran, tc.statements)
					}
				})
				for n := 1; n <= tc.statements+1; n++ {
					point, race := fmt.Sprintf("AfterStatement%d", n), tc.race
					race.hold = func(tb testing.TB, w *wrapper) *held { return credentialHoldAfter(tb, w, n) }
					if n > tc.statements {
						point, race.hold = "BeforeCommit", credentialHoldBeforeCommit
					}
					t.Run(point, func(t *testing.T) {
						t.Parallel()
						race.run(t, d)
					})
				}
			})
		}
	})
}

// A write of one statement holds a row of the subject and not the subject's. A transaction
// that then makes a call of several statements takes the two in the other order than a
// removal does. The database ends one of them, which is no answer and leaves nothing, and
// it works once it is repeated.
func TestCredentialRowBeforeSubject_FailsClosed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		row, unit, removal func(ctx context.Context, s stores, a arg) error
	}{
		"Reseal then PutPending, beside Delete": {
			row: func(ctx context.Context, s stores, a arg) error {
				a.prev = theCurrent
				ok, err := s.totps.Reseal(ctx, a.subject, a.totpID(), a.sealed(), keyring.Sealed{0x5f}, t0)
				if err == nil && !ok {
					err = errors.New("Reseal was refused")
				}
				return err
			},
			unit:    func(ctx context.Context, s stores, a arg) error { return s.totps.PutPending(ctx, a.pending(), t0) },
			removal: func(ctx context.Context, s stores, a arg) error { return s.totps.Delete(ctx, a.subject, t0) },
		},
		"a mark on a passkey then Insert, beside Delete": {
			row: func(ctx context.Context, s stores, a arg) error {
				return s.creds.MarkCloneSuspected(ctx, a.subject, a.id, t0)
			},
			unit: func(ctx context.Context, s stores, a arg) error {
				a.id = []byte{9}
				return s.creds.Insert(ctx, a.credential())
			},
			removal: func(ctx context.Context, s stores, a arg) error { return s.creds.Delete(ctx, a.subject, a.id) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pools := onPostgres.migratedAll(t, options{}, options{}, options{})
			admin, writing, removing := pools[0], pools[1], pools[2]
			s, remover, ctx := newStores(t, admin.handle(t)), newStores(t, removing.handle(t)), t.Context()
			a := seed(t, s, 1).held
			tx := credentialBegin(t, writing, sql.LevelDefault)
			if err := tc.row(ctx, tx.stores, a); err != nil {
				t.Fatal(err)
			}
			removed := started(func() error { return tc.removal(ctx, remover, a) })
			blockedBy(t, admin, removing, removed, tx.held)
			unitErr, end := tc.unit(ctx, tx.stores, a), tx.Commit
			if unitErr != nil {
				end = tx.Rollback
			}
			if err := tx.end(end); err != nil {
				t.Fatal(err)
			}
			again, ended, removeErr := tc.unit, unitErr, removed.wait(t)
			if unitErr == nil {
				again, ended = tc.removal, removeErr
			}
			if (unitErr == nil) == (removeErr == nil) {
				t.Fatalf("the transaction ended with %v and the removal with %v, want one of them to be ended", unitErr, removeErr)
			}
			requireCode(t, "the call that was ended", ended, deadlockCode)
			if err := again(ctx, s, a); err != nil {
				t.Errorf("the call that was ended, repeated: %v", err)
			}
		})
	}
}

// As TestConflicts_OnlyTheNamedKeyIsDuplicate, for the tables of the credential stores.
func TestCredentialConflicts_OnlyTheNamedKeyIsDuplicate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		mustExec(t, p, `DELETE FROM goauth_tokens WHERE subject <> '`+w.held.subject+`'`)
		mustExec(t, p, `CREATE UNIQUE INDEX app_bindings ON goauth_tokens (binding)`)
		mustExec(t, p, `DELETE FROM goauth_totp WHERE slot = 1`)
		mustExec(t, p, `CREATE UNIQUE INDEX app_sealed ON goauth_totp (secret)`)
		copied := w.fresh.current(totp.Enabled)
		copied.Secret = w.held.sealed()
		pending := w.fresh.pending()
		pending.Secret = w.held.sealed()
		was := p.snapshot(t)
		for name, err := range map[string]error{
			"Token Insert":  s.tokens.Insert(ctx, w.fresh.token(), t0),
			"Token Replace": s.tokens.Replace(ctx, w.fresh.token(), t0),
			"Token Import":  s.tokens.Import(ctx, w.fresh.token(), w.fresh.digests(), t0),
			"TOTP Insert":   s.totps.Insert(ctx, copied, t0),
			"PutPending":    s.totps.PutPending(ctx, pending, t0),
		} {
			requireFault(t, name+" against the application's own index", nil, err)
		}
		// These break the application's index too, and the key decides.
		for name, err := range map[string]error{
			"Token Insert": s.tokens.Insert(ctx, w.held.token(), t0),
			"Token Import": s.tokens.Import(ctx, w.held.token(), w.held.digests(), t0),
			"TOTP Insert":  s.totps.Insert(ctx, w.held.current(totp.Enabled), t0),
		} {
			if !errors.Is(err, store.ErrDuplicate) {
				t.Errorf("%s of a held key = %v, want store.ErrDuplicate", name, err)
			}
		}
		p.requireUnchanged(t, "a refused write", was)
	})
}

// credentialUnits are the methods of the four stores that take several statements.
func credentialUnits() []method {
	return slices.DeleteFunc(slices.Clone(methods), func(m method) bool {
		return !m.unit || !slices.ContainsFunc([]string{"TokenStore.", "TOTPStore.", "RecoveryStore."}, func(prefix string) bool {
			return len(m.name) > len(prefix) && m.name[:len(prefix)] == prefix
		})
	})
}

// As TestUnit_ServerDefaultSerializable: a unit names its level, so 32 of one subject wait
// for each other and none is told to begin again.
func TestCredentialUnits_ServerDefaultSerializable(t *testing.T) {
	t.Parallel()
	p := onPostgres.migrated(t, options{conns: suitePool, params: map[string]string{"default_transaction_isolation": "serializable"}})
	s, ctx, units := newStores(t, p.handle(t)), t.Context(), credentialUnits()
	if len(units) != 12 {
		t.Errorf("%d units, want the 12 of the four stores", len(units))
	}
	args := make([]arg, 32)
	for i := range args {
		args[i] = arg{subject: "s", id: []byte{7, byte(i)}, at: t0}
		if err := s.tokens.Insert(ctx, args[i].token(), t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(s.totps.PutPending(ctx, args[0].pending(), t0), s.sheets.Replace(ctx, args[0].sheet(), t0)); err != nil {
		t.Fatal(err)
	}
	for _, m := range units {
		if err := together(len(args), func(i int) error {
			_, err := m.call(ctx, s, args[i])
			if matchesSentinel(err) {
				return nil // the others were first
			}
			return err
		}); err != nil {
			t.Errorf("32 calls of %s at once: %v", m.name, err)
		}
	}
}

// As TestStatement_ServerDefaultRepeatableRead: a count that waited for another write
// fails where the server's default is stricter. It is no count, nothing is written, and
// the same call works afterwards.
func TestCounts_ServerDefaultRepeatableRead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ method, touch string }{
		{"Counter.Hit", `UPDATE goauth_attempts SET n = n`},
		{"TOTPStore.CountAttempt", `UPDATE goauth_totp SET id = id`},
		{"TOTPStore.AdvanceStep", `UPDATE goauth_totp SET id = id`},
		{"TOTPStore.Reseal", `UPDATE goauth_totp SET id = id`},
	} {
		for _, level := range []string{"repeatable read", "serializable"} {
			t.Run(tc.method+" "+level, func(t *testing.T) {
				t.Parallel()
				pools := onPostgres.migratedAll(t, options{}, options{}, options{params: map[string]string{"default_transaction_isolation": level}})
				admin, holding, calling := pools[0], pools[1], pools[2]
				m, w := methodNamed(t, tc.method), seed(t, newStores(t, admin.handle(t)), 1)
				a, holder, s := m.outcomes[0].arg(w), holding.handle(t), newStores(t, calling.handle(t))
				was := admin.snapshot(t)
				h := holding.w.hold(t)
				unit := started(func() error {
					return holder.Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
						_, err := q.ExecContext(ctx, tc.touch)
						return err
					})
				})
				h.wait(t)
				call := started(func() error {
					got, err := m.call(t.Context(), s, a)
					requireFault(t, tc.method+" of a row that changed meanwhile", got, err)
					return err
				})
				blockedBy(t, admin, calling, call, h)
				h.release()
				if err := unit.wait(t); err != nil {
					t.Fatal(err)
				}
				requireCode(t, tc.method, call.wait(t), serializationCode)
				admin.requireUnchanged(t, "the call that failed", was)
				if got, err := m.call(t.Context(), s, a); err != nil || isZero(got) {
					t.Errorf("%s once more = (%+v, %v), want it to work", tc.method, got, err)
				}
			})
		}
	}
}
