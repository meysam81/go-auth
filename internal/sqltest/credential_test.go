package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
)

// addCredentialStores makes the token, attempt, TOTP and recovery stores on h.
func addCredentialStores(tb testing.TB, h sqlstore.Handle, s *stores) {
	tb.Helper()
	var errs [4]error
	s.tokens, errs[0] = sqlstore.NewTokenStore(h)
	s.attempts, errs[1] = sqlstore.NewCounter(h)
	s.totps, errs[2] = sqlstore.NewTOTPStore(h)
	s.sheets, errs[3] = sqlstore.NewRecoveryStore(h)
	if err := errors.Join(errs[:]...); err != nil {
		tb.Fatal(err)
	}
}

// credentialIdle is the connector of a database that is never opened. A suite asks for a
// store to look at its methods, or for one that its subtests do not use; a pool behind
// that one would keep the connections that they need.
type credentialIdle struct{}

func (credentialIdle) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("this store is only to be looked at")
}
func (credentialIdle) Driver() driver.Driver { return nil }

func credentialIdleStores(t *testing.T, d db) stores {
	t.Helper()
	p := &pool{DB: sql.OpenDB(credentialIdle{}), w: &wrapper{}, d: d}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return newStores(t, p.handle(t))
}

// The statements of the token, attempt, TOTP and recovery stores, as the contract of the
// package states them. A list has the two values that the methods below pass.
const (
	linkColumns = `digest, purpose, subject, binding, issued_at, expires_at, used_at`
	putLinkRow  = `INSERT INTO goauth_tokens (` + linkColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (digest) DO NOTHING`
	endUnused   = `UPDATE goauth_tokens SET used_at = ? WHERE purpose = ? AND subject = ? AND used_at IS NULL`
	lockOwners  = `INSERT INTO goauth_subjects (subject, rev) SELECT DISTINCT subject, 1 FROM goauth_tokens WHERE digest IN (?, ?) AND purpose = ? ` +
		`ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1`
	liveRow      = ` WHERE digest IN (?, ?) AND purpose = ? AND used_at IS NULL AND expires_at > ?`
	consumeLinks = `UPDATE goauth_tokens SET used_at = ?` + liveRow + ` RETURNING ` + linkColumns
	findLinks    = `SELECT ` + linkColumns + ` FROM goauth_tokens` + liveRow
	heldLinks    = `SELECT 1 FROM goauth_tokens WHERE digest IN (?, ?)`

	hitAttempt = `INSERT INTO goauth_attempts (k, n, reset_at) VALUES (?, 1, ?) ON CONFLICT (k) DO UPDATE SET ` +
		`n = CASE WHEN goauth_attempts.reset_at <= ? THEN 1 ELSE goauth_attempts.n + 1 END, ` +
		`reset_at = CASE WHEN goauth_attempts.reset_at <= ? THEN excluded.reset_at ELSE goauth_attempts.reset_at END RETURNING n, reset_at`
	resetAttempt  = `DELETE FROM goauth_attempts WHERE k = ?`
	peekAttempt   = `SELECT n, reset_at FROM goauth_attempts WHERE k = ? AND reset_at > ?`
	sweepAttempts = `DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at <= ? LIMIT ?) AND reset_at <= ?`
	sweepUnheld   = `WITH due AS MATERIALIZED (SELECT k FROM goauth_attempts WHERE reset_at <= ? LIMIT ? FOR UPDATE SKIP LOCKED) ` +
		`DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM due) AND reset_at <= ?`
	putMark     = `INSERT INTO goauth_attempt_marks (k, marked_at) VALUES (?, ?) ON CONFLICT (k) DO NOTHING`
	anyMark     = `SELECT 1 FROM goauth_attempt_marks WHERE k IN (?, ?) LIMIT 1`
	removeMarks = `DELETE FROM goauth_attempt_marks WHERE k IN (?, ?)`

	totpColumns = `subject, slot, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at`
	insertTOTP  = `INSERT INTO goauth_totp (` + totpColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (subject, slot) DO `
	fillSlot    = insertTOTP + `UPDATE SET id = excluded.id, secret = excluded.secret, state = excluded.state, last_step = excluded.last_step, ` +
		`failures = excluded.failures, created_at = excluded.created_at, confirmed_at = excluded.confirmed_at, expires_at = excluded.expires_at`
	fillEmptySlot = insertTOTP + `NOTHING`
	selectTOTP    = `SELECT id, secret, state, last_step, failures, created_at, confirmed_at, expires_at FROM goauth_totp WHERE subject = ? AND slot = `
	pendingTOTP   = selectTOTP + `1 AND expires_at > ?`
	currentTOTP   = selectTOTP + `2`
	countTOTP     = `UPDATE goauth_totp SET failures = failures + 1, state = CASE WHEN state = 2 AND failures + 1 >= ? THEN 3 ELSE state END ` +
		`WHERE subject = ? AND id = ? AND state IN (1, 2) AND failures < ? AND (state <> 1 OR expires_at > ?)`
	advanceTOTP = `UPDATE goauth_totp SET last_step = ?, failures = 0, state = 2 ` +
		`WHERE subject = ? AND slot = 2 AND id = ? AND state IN (2, 3) AND last_step < ?`
	takePending   = `DELETE FROM goauth_totp WHERE subject = ? AND slot = 1 AND id = ? AND expires_at > ? RETURNING created_at`
	resealTOTP    = `UPDATE goauth_totp SET secret = ? WHERE subject = ? AND id = ? AND secret = ?`
	deletePending = `DELETE FROM goauth_totp WHERE subject = ? AND state = 1`
	deleteTOTP    = `DELETE FROM goauth_totp WHERE subject = ?`

	putSheet = `INSERT INTO goauth_recovery_sheets (subject, id, created_at) VALUES (?, ?, ?) ` +
		`ON CONFLICT (subject) DO UPDATE SET id = excluded.id, created_at = excluded.created_at`
	putCode     = `INSERT INTO goauth_recovery_codes (subject, digest, used_at) VALUES (?, ?, NULL)`
	deleteCodes = `DELETE FROM goauth_recovery_codes WHERE subject = ?`
	deleteSheet = `DELETE FROM goauth_recovery_sheets WHERE subject = ?`
	lockSheet   = `UPDATE goauth_recovery_sheets SET id = id WHERE subject = ? RETURNING id, created_at`
	useCode     = `UPDATE goauth_recovery_codes SET used_at = ? WHERE subject = ? AND digest IN (?, ?) AND used_at IS NULL`
	unusedCodes = `SELECT count(*) FROM goauth_recovery_codes WHERE subject = ? AND used_at IS NULL`
	sheetStatus = `SELECT s.id, s.created_at, (SELECT count(*) FROM goauth_recovery_codes c WHERE c.subject = s.subject AND c.used_at IS NULL) ` +
		`FROM goauth_recovery_sheets s WHERE s.subject = ?`
	sheetByCode = sheetStatus + ` AND EXISTS (SELECT 1 FROM goauth_recovery_codes m WHERE m.subject = s.subject AND m.used_at IS NULL AND m.digest IN (?, ?))`
)

// statedOn returns what a statement of the contract is on d. One differs: PostgreSQL has
// rows to lock and SQLite has one writer.
func statedOn(d db, statement string) string {
	if statement == sweepAttempts && d.dialect == sqlstore.Postgres {
		return sweepUnheld
	}
	return statement
}

// What the four stores are given, all of it made from the subject and the id of an arg.

const resetPurpose token.Purpose = "reset"

// oneByte is a value of a column that takes any bytes.
var oneByte = []byte{1}

func (a arg) digest() keyring.Digest { return append(keyring.Digest{0xd1}, a.id...) }

// digests has another one in front, as a ring of two keys gives them.
func (a arg) digests() []keyring.Digest {
	return []keyring.Digest{append(keyring.Digest{0xd2}, a.id...), a.digest()}
}

func (a arg) token() token.Record {
	return token.Record{
		Digest: a.digest(), Purpose: resetPurpose, Subject: a.subject, Binding: []byte("bound"),
		IssuedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour),
	}
}

func (a arg) key() string { return fmt.Sprintf("key-%x", a.id) }

func (a arg) keys() []string { return []string{"another-" + a.key(), a.key()} }

// theCurrent makes an arg name the current record of its subject, by its prev; one
// without it names the pending record.
const theCurrent = 1

func (a arg) totpID() string {
	if a.prev == theCurrent {
		return "c-" + a.subject
	}
	return "p-" + a.subject
}

func (a arg) sealed() keyring.Sealed { return append(keyring.Sealed{0x5e}, a.id...) }

func (a arg) pending() totp.Record {
	a.prev = 0
	return totp.Record{
		Subject: a.subject, ID: a.totpID(), Secret: a.sealed(), State: totp.Pending,
		CreatedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(time.Minute),
	}
}

func (a arg) current(state totp.State) totp.Record {
	a.prev = theCurrent
	return totp.Record{
		Subject: a.subject, ID: a.totpID(), Secret: a.sealed(), State: state, LastStep: 5, Failures: 2,
		CreatedAt: t0.Add(-time.Hour), ConfirmedAt: t0.Add(-time.Minute),
	}
}

func (a arg) sheet() recovery.Sheet {
	return recovery.Sheet{
		Subject: a.subject, ID: "s-" + a.subject, CreatedAt: t0.Add(-time.Hour),
		Digests: []keyring.Digest{a.digest(), append(keyring.Digest{0xd3}, a.id...)},
	}
}

// counted is what [sqlstore.TOTPStore.CountAttempt] answers.
type counted struct {
	n  int
	ok bool
}

// numeral makes the answer 0 of a call that did not fail something else than the zero
// value beside an error.
func numeral(n int, err error) (any, error) {
	if err != nil {
		return n, err //nolint:nilnil // what stands beside an error is checked
	}
	return strconv.Itoa(n), nil
}

// ownSubject gives one call of many a subject that no other has.
func ownSubject(a arg) arg {
	a.subject = fmt.Sprintf("own-%x", a.id)
	return a
}

func ofCurrent(pick func(w world) arg) func(w world) arg {
	return func(w world) arg {
		a := pick(w)
		a.prev = theCurrent
		return a
	}
}

func later(pick func(w world) arg) func(w world) arg {
	return func(w world) arg {
		a := pick(w)
		a.at = a.at.Add(24 * time.Hour)
		return a
	}
}

// seedCredentials gives held a live token, an open window, a mark, both TOTP records and
// a sheet, and taken a used token, a closed window, a disabled record and a sheet with
// one code spent.
func seedCredentials(t *testing.T, s stores, w world) {
	t.Helper()
	ctx, held, taken := t.Context(), w.held, w.taken
	_, consumed := func() (token.Record, error) {
		if err := s.tokens.Insert(ctx, taken.token(), t0); err != nil {
			return token.Record{}, err
		}
		return s.tokens.Consume(ctx, resetPurpose, taken.digests(), t0)
	}()
	_, open := s.attempts.Hit(ctx, held.key(), time.Hour, t0)
	_, closed := s.attempts.Hit(ctx, taken.key(), time.Hour, t0.Add(-2*time.Hour))
	_, spent := func() (recovery.Status, error) {
		if err := s.sheets.Replace(ctx, taken.sheet(), t0); err != nil {
			return recovery.Status{}, err
		}
		return s.sheets.Spend(ctx, taken.subject, taken.digests(), t0)
	}()
	if err := errors.Join(
		s.tokens.Insert(ctx, held.token(), t0), consumed, open, closed, s.attempts.Mark(ctx, held.key(), t0),
		s.totps.PutPending(ctx, held.pending(), t0), s.totps.Insert(ctx, held.current(totp.Enabled), t0), s.totps.Insert(ctx, taken.current(totp.Disabled), t0),
		s.sheets.Replace(ctx, held.sheet(), t0), spent,
	); err != nil {
		t.Fatal(err)
	}
}

// fillReleasedCredentials writes the rows of the token, attempt, TOTP and recovery
// stores as a release at schema version one left them. Its statements never change.
func fillReleasedCredentials(tb testing.TB, p *pool) {
	tb.Helper()
	at := releasedAt.UnixMicro()
	for _, s := range []struct {
		text string
		args []any
	}{
		{`INSERT INTO goauth_tokens (digest, purpose, subject, binding, issued_at, expires_at, used_at) VALUES (?, 'reset', 'owner', ?, ?, ?, NULL)`, []any{[]byte{1, 1}, []byte{2}, at - 1, at + 1}},
		{`INSERT INTO goauth_tokens (digest, purpose, subject, binding, issued_at, expires_at, used_at) VALUES (?, 'reset', 'owner', NULL, ?, ?, ?)`, []any{[]byte{1, 2}, at - 1, at + 1, at}},
		{`INSERT INTO goauth_attempts (k, n, reset_at) VALUES ('open', 3, ?)`, []any{at + 1}},
		{`INSERT INTO goauth_attempts (k, n, reset_at) VALUES ('closed', 4, ?)`, []any{at}},
		{`INSERT INTO goauth_attempt_marks (k, marked_at) VALUES ('marked', ?)`, []any{at}},
		{`INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at)
  VALUES ('owner', 1, 'pending', ?, 1, 0, 1, ?, NULL, ?)`, []any{[]byte{3}, at, at + 1}},
		{`INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at)
  VALUES ('owner', 2, 'current', ?, 3, 9223372036854775807, 5, ?, ?, NULL)`, []any{[]byte{4}, at, at + 1}},
		{`INSERT INTO goauth_recovery_sheets (subject, id, created_at) VALUES ('owner', 'sheet', ?)`, []any{at}},
		{`INSERT INTO goauth_recovery_codes (subject, digest, used_at) VALUES ('owner', ?, NULL)`, []any{[]byte{5, 1}}},
		{`INSERT INTO goauth_recovery_codes (subject, digest, used_at) VALUES ('owner', ?, ?)`, []any{[]byte{5, 2}, at}},
	} {
		mustExec(tb, p, p.d.marks(s.text), s.args...)
	}
}

// readReleasedCredentials reads what fillReleasedCredentials wrote through the stores.
func readReleasedCredentials(t *testing.T, p *pool) {
	t.Helper()
	ctx, s, tick := t.Context(), newStores(t, p.handle(t)), time.Microsecond
	pendingBytes, currentBytes := []byte{3}, []byte{4}
	found, err := s.tokens.Consume(ctx, "reset", []keyring.Digest{{1, 1}, {1, 2}}, releasedAt)
	requireSame(t, "the token", found, token.Record{
		Digest: keyring.Digest{1, 1}, Purpose: "reset", Subject: "owner", Binding: []byte{2},
		IssuedAt: releasedAt.Add(-tick), ExpiresAt: releasedAt.Add(tick), UsedAt: releasedAt,
	}, err)
	open, err := s.attempts.Hit(ctx, "open", time.Hour, releasedAt)
	requireSame(t, "the open window", open, attempt.Count{N: 4, ResetAt: releasedAt.Add(tick)}, err)
	none, err := s.attempts.Peek(ctx, "closed", releasedAt)
	requireSame(t, "the closed window", none, attempt.Count{}, err)
	marked, err := s.attempts.Marked(ctx, []string{"marked"})
	requireSame(t, "the mark", counted{ok: marked}, counted{ok: true}, err)
	pending, err := s.totps.Pending(ctx, "owner", releasedAt)
	requireSame(t, "the pending record", pending, totp.Record{
		Subject: "owner", ID: "pending", Secret: pendingBytes, State: totp.Pending, Failures: 1, CreatedAt: releasedAt, ExpiresAt: releasedAt.Add(tick),
	}, err)
	current, err := s.totps.Current(ctx, "owner")
	requireSame(t, "the current record", current, totp.Record{
		Subject: "owner", ID: "current", Secret: currentBytes, State: totp.Disabled, LastStep: math.MaxInt64, Failures: 5,
		CreatedAt: releasedAt, ConfirmedAt: releasedAt.Add(tick),
	}, err)
	sheet, err := s.sheets.Spend(ctx, "owner", []keyring.Digest{{5, 1}}, releasedAt)
	requireSame(t, "the sheet", sheet, recovery.Status{SheetID: "sheet", CreatedAt: releasedAt}, err)
}

// credentialTimes checks every instant that the four stores keep, with the clock and the
// check of the test that calls it.
func credentialTimes(t *testing.T, s stores, at func(hour int) time.Time, check func(t *testing.T, field string, got, in time.Time)) {
	t.Helper()
	ctx, a := t.Context(), arg{subject: "times", id: []byte{1}}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := a.token()
	r.IssuedAt, r.ExpiresAt = at(1), at(5)
	ok(s.tokens.Insert(ctx, r, at(1)))
	found, err := s.tokens.Consume(ctx, resetPurpose, a.digests(), at(2))
	ok(err)
	check(t, "IssuedAt", found.IssuedAt, at(1))
	check(t, "ExpiresAt of a token", found.ExpiresAt, at(5))
	check(t, "UsedAt", found.UsedAt, at(2))

	count, err := s.attempts.Hit(ctx, a.key(), time.Hour, at(1))
	ok(err)
	check(t, "ResetAt", count.ResetAt, at(2))
	count, err = s.attempts.Peek(ctx, a.key(), at(1))
	ok(err)
	check(t, "ResetAt that Peek reads", count.ResetAt, at(2))

	pending := a.pending()
	pending.CreatedAt, pending.ExpiresAt = at(1), at(3)
	ok(s.totps.PutPending(ctx, pending, at(1)))
	record, err := s.totps.Pending(ctx, a.subject, at(1))
	ok(err)
	check(t, "CreatedAt of a pending record", record.CreatedAt, at(1))
	check(t, "ExpiresAt of a pending record", record.ExpiresAt, at(3))
	enabled, err := s.totps.Enable(ctx, a.subject, pending.ID, a.sealed(), 1, at(2))
	ok(err)
	record, err = s.totps.Current(ctx, a.subject)
	ok(err)
	if !enabled || !record.ExpiresAt.IsZero() {
		t.Errorf("enabled %v, and the current record expires at %v, want true and never", enabled, record.ExpiresAt)
	}
	check(t, "CreatedAt of the current record", record.CreatedAt, at(1))
	check(t, "ConfirmedAt", record.ConfirmedAt, at(2))

	sheet := a.sheet()
	sheet.CreatedAt = at(1)
	ok(s.sheets.Replace(ctx, sheet, at(1)))
	status, err := s.sheets.Status(ctx, a.subject)
	ok(err)
	check(t, "CreatedAt of a sheet", status.CreatedAt, at(1))
	status, err = s.sheets.Spend(ctx, a.subject, a.digests(), at(2))
	ok(err)
	check(t, "CreatedAt of a sheet that is spent from", status.CreatedAt, at(1))
}

// credentialExpiry stores a token, a pending record and a window that all end at
// expires, and asks for each at now.
func credentialExpiry(t *testing.T, s stores, name string, expires, now time.Time, usable bool) {
	t.Helper()
	ctx, a := t.Context(), arg{subject: name, id: []byte(name)}
	r, pending := a.token(), a.pending()
	r.ExpiresAt, pending.ExpiresAt = expires, expires
	_, opened := s.attempts.Hit(ctx, a.key(), expires.Sub(t0), t0)
	if err := errors.Join(s.tokens.Insert(ctx, r, t0), s.totps.PutPending(ctx, pending, t0), opened); err != nil {
		t.Fatal(err)
	}
	answers := func(what string, got bool, err error) {
		t.Helper()
		if got != usable || err != nil {
			t.Errorf("%s: %s is usable: %v, %v, want %v", name, what, got, err, usable)
		}
	}
	lookedUp := func(what string, err error) {
		t.Helper()
		if errors.Is(err, store.ErrNotFound) {
			answers(what, false, nil)
			return
		}
		answers(what, err == nil, err)
	}
	_, err := s.tokens.Find(ctx, resetPurpose, a.digests(), now)
	lookedUp("the token, by Find,", err)
	_, err = s.totps.Pending(ctx, a.subject, now)
	lookedUp("the pending record", err)
	_, ok, err := s.totps.CountAttempt(ctx, a.subject, a.totpID(), 9, now)
	answers("the pending record, by CountAttempt,", ok, err)
	ok, err = s.totps.Enable(ctx, a.subject, a.totpID(), a.sealed(), 1, now)
	answers("the pending record, by Enable,", ok, err)
	count, err := s.attempts.Peek(ctx, a.key(), now)
	answers("the window, by Peek,", count.N == 1, err)
	count, err = s.attempts.Hit(ctx, a.key(), time.Hour, now)
	answers("the window, by Hit,", count.N == 2, err)
	live, err := s.tokens.Invalidate(ctx, resetPurpose, a.subject, now)
	answers("the token, by Invalidate,", live == 1, err)

	r.Digest = append(r.Digest, 1)
	if err = s.tokens.Insert(ctx, r, t0); err != nil {
		t.Fatal(err)
	}
	_, err = s.tokens.Consume(ctx, resetPurpose, []keyring.Digest{r.Digest}, now)
	lookedUp("the token, by Consume,", err)
}

// credentialTx is a transaction of the caller's that a test holds open while others wait
// for what it has locked. held says so to blockedBy.
type credentialTx struct {
	*sql.Tx
	stores
	held *held
}

func credentialBegin(t *testing.T, p *pool, level sql.IsolationLevel) *credentialTx {
	t.Helper()
	tx, err := p.BeginTx(t.Context(), &sql.TxOptions{Isolation: level})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() }) //nolint:errcheck,gosec // it is over by then, unless the test failed
	h, err := sqlstore.NewTx(tx, p.d.dialect)
	if err != nil {
		t.Fatal(err)
	}
	c := &credentialTx{Tx: tx, stores: newStores(t, h), held: &held{}}
	for _, e := range p.w.events() {
		if e.kind == begin {
			c.held.pid = e.pid
		}
	}
	return c
}

// end lets the waiters go on: call is Commit or Rollback.
func (c *credentialTx) end(call func() error) error {
	c.held.released.Store(eventSeq.Add(1))
	return call()
}

// The codes of PostgreSQL for a deadlock that it ended, and for a write that was based on
// a snapshot that is gone.
const (
	deadlockCode      = "40P01"
	serializationCode = "40001"
)

// requireCode fails unless err is the named failure of PostgreSQL, and no answer of a
// store.
func requireCode(t *testing.T, what string, err error, code string) {
	t.Helper()
	if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != code || matchesSentinel(err) {
		t.Errorf("%s = %v, want the failure %s and no sentinel", what, err, code)
	}
}

// ring returns a ring of new keys: the first is active and the others verify.
func ring(t *testing.T, keys ...keyring.Key) *keyring.Ring {
	t.Helper()
	keys = slices.Clone(keys)
	for i := range keys {
		keys[i].State = keyring.VerifyOnly
	}
	keys[0].State = keyring.Active
	r, err := keyring.New(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ringKey(t *testing.T, id string) keyring.Key {
	t.Helper()
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 32)))}
}

// A row that somebody else wrote, or a migration spoilt, is a fault of the store. Read as
// something that it does not say, a negative count is a budget without an end, and a text
// that is not one is a transport or a proof that nobody stored (CWE-20, CWE-754).
func TestColumns_MalformedIsAFault(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		type column struct{ method, spoil string }
		columns := []column{
			{"Counter.Peek", `UPDATE goauth_attempts SET n = -1`},
			{"Counter.Hit", `UPDATE goauth_attempts SET n = -9`},
			{"TOTPStore.Pending", `UPDATE goauth_totp SET last_step = -1`},
			{"TOTPStore.Current", `UPDATE goauth_totp SET failures = -1`},
			{"TOTPStore.Current", `UPDATE goauth_totp SET state = 1`},
			{"TOTPStore.Pending", `UPDATE goauth_totp SET state = 2`},
			{"CredentialStore.List", `UPDATE goauth_webauthn_credentials SET transports = '["\ud83d"]'`},
			{"CredentialStore.List", `UPDATE goauth_webauthn_credentials SET transports = '["\ude00\ud83d"]'`},
		}
		if d == onSQLite { // PostgreSQL holds no text that is not UTF-8
			columns = append(columns, column{"CredentialStore.List", `UPDATE goauth_webauthn_credentials SET transports = CAST(x'5b22ff225d' AS TEXT)`})
		}
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		for i, c := range columns {
			w, m := seed(t, s, byte(i)), methodNamed(t, c.method)
			mustExec(t, p, c.spoil)
			got, err := m.call(t.Context(), s, w.held)
			requireFault(t, c.method+" after "+c.spoil, got, err)
		}
		whole := seed(t, s, 200)
		mustExec(t, p, `UPDATE goauth_webauthn_credentials SET transports = '["\ud83d\ude00"]'`)
		list, err := s.creds.List(t.Context(), whole.held.subject, rpID)
		if err != nil || len(list) != 1 || len(list[0].Transports) != 1 || list[0].Transports[0] != "\U0001f600" {
			t.Errorf("a whole pair reads %+v, %v", list, err)
		}
	})
}
