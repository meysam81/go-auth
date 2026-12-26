package sqltest

import (
	"bytes"
	"database/sql"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

var atomicTOTP = []string{"CountAttempt", "AdvanceStep", "Reseal"}

func totpSuite(d db, atomic []string, rules ...*rule) func(t *testing.T) {
	plain, seamed := opener(d, rules...)
	return totptest.Suite(totptest.Harness{
		New:          func(t *testing.T) totp.Store { return plain(t).totps },
		NewSubject:   func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
		Capabilities: totptest.Capabilities{Import: true},
		Seam:         func(t *testing.T, between func()) totp.Store { return seamed(t, between).totps },
		Atomic:       atomic,
	})
}

func TestTOTPStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { totpSuite(d, atomicTOTP)(t) })
}

// removeDuringEnable starts a removal while an Enable stands before its commit. The
// attack: the authenticator that is being enabled outlives its own removal, and its owner
// believes it is gone (CWE-362). Both pools get rules of their own from rules, and the
// removing one alone gets removal: an Enable runs no statement of a removal.
func removeDuringEnable(t *testing.T, d db, withCurrent bool, rules func() []*rule, removal ...*rule) {
	t.Helper()
	enable, remove := options{}, options{}
	if rules != nil {
		enable.rules, remove.rules = rules(), rules()
	}
	remove.rules = append(remove.rules, removal...)
	pools := d.migratedAll(t, options{}, enable, remove)
	admin, enabling, removing := pools[0], pools[1], pools[2]
	s, ctx, a := newStores(t, admin.handle(t)), t.Context(), holder(1)
	if withCurrent {
		if err := s.totps.Insert(ctx, a.current(totp.Enabled), t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.totps.PutPending(ctx, a.pending(), t0); err != nil {
		t.Fatal(err)
	}
	enabler, remover := newStores(t, enabling.handle(t)), newStores(t, removing.handle(t))
	h := enabling.w.hold(t)
	enabled := started(func() error {
		ok, err := enabler.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 7, t0)
		if err == nil && !ok {
			err = errors.New("Enable was refused")
		}
		return err
	})
	h.wait(t)
	removed := started(func() error { return remover.totps.Delete(ctx, a.subject, t0) })
	blockedBy(t, admin, removing, removed, h)
	h.release()
	if err := errors.Join(enabled.wait(t), removed.wait(t)); err != nil {
		t.Fatal(err)
	}
	if n := admin.count(t, "goauth_totp"); n != 0 {
		t.Errorf("%d records outlived their removal", n)
	}
}

// beforeAndAfter names the two states that an Enable can start from.
var beforeAndAfter = map[string]bool{"first": false, "replacing": true}

func TestRemoveDuringEnable(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, withCurrent := range beforeAndAfter {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				removeDuringEnable(t, d, withCurrent, nil)
			})
		}
	})
}

// The two statements of Delete, the pending row first, hold on their own. This keeps them
// from being merged into one for the lock's sake.
func TestRemoveDuringEnable_StatementsHoldWithoutTheLock(t *testing.T) {
	t.Parallel()
	for name, withCurrent := range beforeAndAfter {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			removeDuringEnable(t, onPostgres, withCurrent, func() []*rule { return []*rule{newRule(t, onLock, noLock)} })
		})
	}
}

// The attack: failed guesses at an enabled secret are counted inside a transaction that
// the failed sign-in rolls back, and the guessing never ends (CWE-307).
func TestCountAttempt_BoundRefusesAnEnabledRecord(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		held, taken := w.held, w.taken
		held.prev, taken.prev = theCurrent, theCurrent
		inTx := func(t *testing.T, commits bool, call func(s stores)) (changed bool) {
			t.Helper()
			was := p.snapshot(t)
			tx, h := newBound(t, p, t.Context())
			call(newStores(t, h))
			end := tx.Rollback
			if commits {
				end = tx.Commit
			}
			if err := end(); err != nil {
				t.Fatal(err)
			}
			return p.snapshot(t) != was
		}
		for name, limit := range map[string]int{"below its cap": 9, "one below its cap": 3, "at its cap": 2} {
			if inTx(t, true, func(s stores) {
				n, ok, err := s.totps.CountAttempt(ctx, held.subject, held.totpID(), limit, t0)
				requireFault(t, "CountAttempt on an enabled record "+name, counted{n, ok}, err)
			}) {
				t.Errorf("the refused count %s changed the tables", name)
			}
		}
		pending := w.held
		for _, commits := range []bool{false, true} {
			if changed := inTx(t, commits, func(s stores) {
				if n, ok, err := s.totps.CountAttempt(ctx, pending.subject, pending.totpID(), 9, t0); n != 1 || !ok || err != nil {
					t.Errorf("CountAttempt on a pending record = (%d, %v, %v), want 1", n, ok, err)
				}
			}); changed != commits {
				t.Errorf("the caller commits: %v; the count is kept: %v", commits, changed)
			}
		}
		for name, tc := range map[string]struct {
			subject, id string
			limit       int
			at          time.Time
		}{
			"disabled":              {taken.subject, taken.totpID(), 9, t0},
			"unknown":               {pending.subject, "unknown", 9, t0},
			"expired":               {pending.subject, pending.totpID(), 9, t0.Add(time.Minute)},
			"full":                  {pending.subject, pending.totpID(), 1, t0},
			"another subject's":     {taken.subject, pending.totpID(), 9, t0},
			"of an unknown subject": {"nobody", held.totpID(), 9, t0},
		} {
			if inTx(t, true, func(s stores) {
				if n, ok, err := s.totps.CountAttempt(ctx, tc.subject, tc.id, tc.limit, tc.at); n != 0 || ok || err != nil {
					t.Errorf("CountAttempt on a record that is %s = (%d, %v, %v), want nothing counted", name, n, ok, err)
				}
			}) {
				t.Errorf("the count on a record that is %s changed the tables", name)
			}
		}
	})
}

const maxFailures = 5

func totpManager(t *testing.T) *totp.Manager {
	t.Helper()
	m, err := totp.New(totp.Config{
		Ring: ring(t, ringKey(t, "one")), Audit: audit.Discard(), Issuer: "Example", PendingTTL: 10 * time.Minute, MaxFailures: maxFailures,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// codes enrolls a subject and returns the right code for t0 and a wrong one.
func codes(t *testing.T, m *totp.Manager, s stores, subject string) (right, wrong string) {
	t.Helper()
	enrolment, err := m.Enrol(t.Context(), s.totps, subject, "account", t0)
	if err != nil {
		t.Fatal(err)
	}
	near := map[string]bool{}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, codeErr := totptest.Code(enrolment.Secret.Reveal(), t0.Add(offset))
		if codeErr != nil {
			t.Fatal(codeErr)
		}
		near[code] = true
		if offset == 0 {
			right = code
		}
	}
	for _, wrong = range []string{"000000", "000001", "000002", "000003"} {
		if !near[wrong] {
			break
		}
	}
	return right, wrong
}

// A Confirm may ride the caller's transaction: its enrolment then commits with what else
// the change of a credential writes. The caller commits a refusal too, or the guesses at
// the pending secret are free.
func TestConfirm_InACallersTransaction(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		mustExec(t, p, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
		s, m, ctx := newStores(t, p.handle(t)), totpManager(t), t.Context()
		right, wrong := codes(t, m, s, "s")
		confirm := func(code string, note int, commits bool) error {
			t.Helper()
			tx, h := newBound(t, p, t.Context())
			mustExec(t, tx, d.marks(`INSERT INTO notes (id) VALUES (?)`), note)
			verified, err := m.Confirm(t.Context(), newStores(t, h).totps, "s", code, t0)
			if (err == nil) != (verified.Subject == "s") {
				t.Errorf("Confirm = (%+v, %v)", verified, err)
			}
			end := tx.Rollback
			if commits {
				end = tx.Commit
			}
			return errors.Join(err, end())
		}
		failures := func(want int) {
			t.Helper()
			pending, err := s.totps.Pending(ctx, "s", t0)
			if err != nil || pending.Failures != want {
				t.Errorf("the pending record has %d failures, %v, want %d", pending.Failures, err, want)
			}
		}
		if err := confirm(wrong, 1, true); !errors.Is(err, totp.ErrInvalidCode) {
			t.Errorf("a wrong code = %v, want totp.ErrInvalidCode", err)
		}
		failures(1)
		if err := confirm(right, 2, false); err != nil {
			t.Errorf("a right code: %v", err)
		}
		failures(1) // the rollback left the record as it was
		if _, err := s.totps.Current(ctx, "s"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("the current record after a rollback = %v, want none", err)
		}
		for n := 2; n <= maxFailures; n++ {
			want := totp.ErrInvalidCode
			if n == maxFailures {
				want = totp.ErrLocked
			}
			if err := confirm(wrong, n+1, true); !errors.Is(err, want) {
				t.Errorf("wrong code %d = %v, want %v", n, err, want)
			}
			failures(n)
		}
		if err := confirm(right, 100, true); !errors.Is(err, totp.ErrLocked) {
			t.Errorf("a right code at the cap = %v, want totp.ErrLocked", err)
		}
		right, _ = codes(t, m, s, "s")
		if err := confirm(right, 200, true); err != nil {
			t.Errorf("a right code: %v", err)
		}
		current, err := s.totps.Current(ctx, "s")
		if err != nil || current.State != totp.Enabled || current.Failures != 0 {
			t.Errorf("the current record = (%+v, %v), want it enabled without failures", current, err)
		}
		if n := p.count(t, "notes WHERE id = 200"); n != 1 {
			t.Error("the caller's row did not commit with the enrolment")
		}
		if n := p.count(t, "goauth_totp"); n != 1 {
			t.Errorf("%d records are left, want the current one", n)
		}
	})
}

// A Confirm in a transaction holds the pending row before it takes the subject's, and a
// removal takes them the other way. The database ends one of the two, which has written
// nothing; repeated, it runs against what the other one left.
func TestConfirm_BesideARemovalFailsClosed(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{})
	admin, confirming, removing := pools[0], pools[1], pools[2]
	s, remover, ctx, a := newStores(t, admin.handle(t)), newStores(t, removing.handle(t)), t.Context(), holder(1)
	if err := errors.Join(s.totps.Insert(ctx, a.current(totp.Enabled), t0), s.totps.PutPending(ctx, a.pending(), t0)); err != nil {
		t.Fatal(err)
	}
	enable := func(s stores) (bool, error) { return s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 7, t0) }
	tx := credentialBegin(t, confirming, sql.LevelDefault)
	if _, ok, err := tx.totps.CountAttempt(ctx, a.subject, a.totpID(), maxFailures, t0); !ok || err != nil {
		t.Fatalf("CountAttempt = (%v, %v)", ok, err)
	}
	removed := started(func() error { return remover.totps.Delete(ctx, a.subject, t0) })
	blockedBy(t, admin, removing, removed, tx.held)
	enabled, enableErr := enable(tx.stores)
	end := tx.Commit
	if enableErr != nil {
		end = tx.Rollback
	}
	if err := tx.end(end); err != nil {
		t.Fatal(err)
	}
	removeErr := removed.wait(t)
	switch {
	case enableErr != nil && removeErr == nil:
		requireCode(t, "Enable", enableErr, deadlockCode)
		if ok, err := enable(s); ok || err != nil {
			t.Errorf("Enable, repeated after the removal = (%v, %v), want false", ok, err)
		}
	case enableErr == nil && removeErr != nil:
		requireCode(t, "Delete", removeErr, deadlockCode)
		if current, err := s.totps.Current(ctx, a.subject); !enabled || err != nil || current.ID != a.totpID() {
			t.Errorf("the current record = (%+v, %v), want the one that was enabled", current, err)
		}
		if err := s.totps.Delete(ctx, a.subject, t0); err != nil {
			t.Errorf("Delete, repeated: %v", err)
		}
	default:
		t.Fatalf("Enable = %v and Delete = %v, want one of them to be ended", enableErr, removeErr)
	}
	if n := admin.count(t, "goauth_totp"); n != 0 {
		t.Errorf("%d records are left once both have run, want none", n)
	}
}

func TestEnable_FalseWritesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		mustExec(t, p, `CREATE TABLE notes (id INTEGER PRIMARY KEY)`)
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		was, note := p.snapshot(t), 0
		for name, tc := range map[string]struct {
			subject, id string
			at          time.Time
		}{
			"a wrong id":               {w.held.subject, "c-" + w.held.subject, t0},
			"an expired record":        {w.held.subject, w.held.totpID(), t0.Add(time.Minute)},
			"no pending record":        {w.taken.subject, w.taken.totpID(), t0},
			"another subject's record": {w.taken.subject, w.held.totpID(), t0},
			"an unknown subject":       {w.fresh.subject, w.held.totpID(), t0},
		} {
			refused := func(s stores) {
				t.Helper()
				if ok, err := s.totps.Enable(ctx, tc.subject, tc.id, w.held.sealed(), 7, tc.at); ok || err != nil {
					t.Errorf("Enable of %s = (%v, %v), want false", name, ok, err)
				}
			}
			refused(s)
			p.requireUnchanged(t, "Enable of "+name, was)
			tx, h := newBound(t, p, ctx)
			refused(newStores(t, h))
			note++
			mustExec(t, tx, d.marks(`INSERT INTO notes (id) VALUES (?)`), note)
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			p.requireUnchanged(t, "Enable of "+name+" in a transaction", was)
		}
		if n := p.count(t, "notes"); n != note {
			t.Errorf("%d rows of the caller are kept, want %d", n, note)
		}
	})
}

func TestTOTPStore_EncodedColumns(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, a := newStores(t, p.handle(t)), t.Context(), holder(1)
		current := a.current(totp.Disabled)
		current.LastStep = math.MaxInt64
		if err := errors.Join(s.totps.PutPending(ctx, a.pending(), t0), s.totps.Insert(ctx, current, t0)); err != nil {
			t.Fatal(err)
		}
		optional := func(v time.Time) sql.NullInt64 {
			if v.IsZero() {
				return sql.NullInt64{}
			}
			return sql.NullInt64{Int64: v.UnixMicro(), Valid: true}
		}
		for slot, want := range map[int]totp.Record{1: a.pending(), 2: current} {
			var subject, id string
			var sealed []byte
			var state, lastStep, failures, createdAt int64
			var confirmedAt, expiresAt sql.NullInt64
			if err := p.QueryRowContext(ctx, d.marks(`SELECT subject, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at FROM goauth_totp WHERE slot = ?`), slot).
				Scan(&subject, &id, &sealed, &state, &lastStep, &failures, &createdAt, &confirmedAt, &expiresAt); err != nil {
				t.Fatal(err)
			}
			if subject != want.Subject || id != want.ID || !bytes.Equal(sealed, want.Secret) || state != int64(want.State) || uint64(lastStep) != want.LastStep ||
				failures != int64(want.Failures) || createdAt != want.CreatedAt.UnixMicro() || confirmedAt != optional(want.ConfirmedAt) || expiresAt != optional(want.ExpiresAt) {
				t.Errorf("slot %d holds %q, %q, %x, %d, %d, %d, %d, %+v, %+v; the record is %+v", slot, subject, id, sealed, state, lastStep, failures, createdAt, confirmedAt, expiresAt, want)
			}
		}
		was := p.snapshot(t)
		tooHigh := a.pending()
		tooHigh.LastStep = math.MaxInt64 + 1
		requireFault(t, "PutPending with a step that does not fit", nil, s.totps.PutPending(ctx, tooHigh, t0))
		ok, err := s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), math.MaxInt64+1, t0)
		requireFault(t, "Enable with a step that does not fit", ok, err)
		ok, err = s.totps.AdvanceStep(ctx, a.subject, current.ID, math.MaxUint64, t0)
		requireFault(t, "AdvanceStep to a step that does not fit", ok, err)
		p.requireUnchanged(t, "a step that does not fit", was)
	})
}

// looseTables opens a SQLite database whose tables are not STRICT.
func looseTables(t *testing.T) *pool {
	t.Helper()
	p := onSQLite.open(t, options{})[0]
	loose := released(t, onSQLite, 1)
	if !strings.Contains(loose, "STRICT") {
		t.Fatal("the tables are not STRICT to begin with")
	}
	for statement := range strings.SplitSeq(strings.ReplaceAll(loose, " STRICT", ""), ";\n") {
		if statement != "" {
			mustExec(t, p, statement)
		}
	}
	return p
}

// A SQLite table that is not STRICT holds bytes in a column of whole numbers, and
// database/sql would read the byte 0x37 as the step 7. A guard against replay that is
// read as something else is none.
func TestInteger_StoredInALooseTable(t *testing.T) {
	t.Parallel()
	p := looseTables(t)
	s, ctx, a := newStores(t, p.handle(t)), t.Context(), holder(1)
	if err := s.totps.Insert(ctx, a.current(totp.Enabled), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.totps.Current(ctx, a.subject); err != nil {
		t.Fatalf("the record before it is spoilt: %v", err)
	}
	mustExec(t, p, `UPDATE goauth_totp SET last_step = x'37'`)
	var plain uint64
	if err := p.QueryRowContext(ctx, `SELECT last_step FROM goauth_totp`).Scan(&plain); err != nil || plain != 7 {
		t.Errorf("a plain Scan reads (%d, %v): the gap that this test is about is gone", plain, err)
	}
	got, err := s.totps.Current(ctx, a.subject)
	requireFault(t, "Current of a record whose step is bytes", got, err)
}

// The same for the numbers of a flow and of a passkey: an expiry, a counter or a mark of a
// clone that reads as another one lets in what it should stop (CWE-704). The CHECK of a
// column keeps bytes out by itself; the tests beside webauthnstore answer them for those.
func TestInteger_FlowAndPasskeyInALooseTable(t *testing.T) {
	t.Parallel()
	for column, checked := range map[string]bool{
		"goauth_flows.expires_at": false, "goauth_subjects.purged_at": false,
		"goauth_webauthn_credentials.version": false, "goauth_webauthn_credentials.algorithm": false,
		"goauth_webauthn_credentials.created_at": false, "goauth_webauthn_credentials.last_used_at": false,
		"goauth_webauthn_credentials.clone_suspected_at": false,
		"goauth_webauthn_credentials.sign_count":         true, "goauth_webauthn_credentials.backup_eligible": true,
		"goauth_webauthn_credentials.backup_state": true, "goauth_webauthn_credentials.uv_initialized": true,
		"goauth_webauthn_credentials.confirmation": true, "goauth_webauthn_credentials.discoverable": true,
	} {
		t.Run(column, func(t *testing.T) {
			t.Parallel()
			p := looseTables(t)
			s, ctx := newStores(t, p.handle(t)), t.Context()
			w := seed(t, s, 1)
			table, name, _ := strings.Cut(column, ".")
			spoil := `UPDATE ` + table + ` SET ` + name + ` = x'31'`
			if _, err := p.ExecContext(ctx, spoil); checked {
				if err == nil || !strings.Contains(err.Error(), "CHECK") {
					t.Errorf("bytes in %s = %v, want its CHECK to refuse them", column, err)
				}
				return
			} else if err != nil {
				t.Fatal(err)
			}
			switch table {
			case "goauth_flows":
				// Bytes compare above every number, so the flow is not even expired.
				got, err := s.flows.Take(ctx, w.held.flow, "k", t0)
				requireFault(t, "Take of a flow whose expiry is bytes", roundtrip.Diff(got, store.Flow{}), err)
			case "goauth_subjects":
				requireFault(t, "Delete beside a subject whose purge is bytes", nil, s.creds.Delete(ctx, w.held.subject, w.held.id))
			default:
				got, err := s.creds.List(ctx, w.held.subject, rpID)
				requireFault(t, "List of a passkey whose "+name+" is bytes", got, err)
			}
		})
	}
}
