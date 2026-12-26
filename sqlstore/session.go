package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
)

// SessionStore is a [session.Store] with every capability: [session.Rotator],
// [session.Toucher], [session.Lister], [session.Purger] and [session.AttrsWriter]. It
// reads no clock. An ended or expired family stays until [Sweep] or Purge removes it,
// and its rotated tokens with it: they are what a reuse is recognized by.
//
// Create, Activate, Rekey, Rotate and EraseSuccessors are refused on a handle bound to a
// transaction. In a transaction of the caller's, call RevokeSubject or Purge before a
// Revoke for the same subject, or alone: they take the subject's row first and then its
// families, and the other order can end in a deadlock.
//
// A family id that no family can have is not found, as an unknown one is.
type SessionStore struct{ h Handle }

var (
	_ session.RotatingStore = (*SessionStore)(nil)
	_ session.Toucher       = (*SessionStore)(nil)
	_ session.Lister        = (*SessionStore)(nil)
	_ session.Purger        = (*SessionStore)(nil)
	_ session.AttrsWriter   = (*SessionStore)(nil)
)

// NewSessionStore returns a SessionStore on h.
func NewSessionStore(h Handle) (*SessionStore, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewSessionStore", err)
	}
	return &SessionStore{h: h}, nil
}

func (s *SessionStore) handle() Handle {
	if s == nil {
		return Handle{}
	}
	return s.h
}

// readyAt makes the checks that come first in a method: the receiver, and the instant
// called name. It returns where a single statement runs, and the instant encoded.
func (h Handle) readyAt(method, name string, t time.Time) (DBTX, int64, error) {
	q, err := h.ready()
	if err != nil {
		return nil, 0, failed(method, err)
	}
	at, err := instantOf(name, t)
	if err != nil {
		return nil, 0, failed(method, err)
	}
	return q, at, nil
}

// durableAt is readyAt for a method that must commit on its own.
func (h Handle) durableAt(method, name string, t time.Time) (DBTX, int64, error) {
	if h.check() == nil {
		if err := h.refuseBound(method); err != nil {
			return nil, 0, err
		}
	}
	return h.readyAt(method, name, t)
}

// errUnchanged ends a unit whose answer is that nothing changed, and takes back what it
// wrote on the way to that answer.
var errUnchanged = errors.New("nothing changed")

// applied is the answer of a method that reports whether it applied, by how its unit or
// its statement ended.
func applied(method string, err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, errUnchanged):
		return false, nil
	}
	return false, failed(method, err)
}

// changedRows runs a statement that names any number of rows and returns how many it
// affected.
func (h Handle) changedRows(ctx context.Context, q DBTX, statement sqlkit.Query, args ...any) (int, error) {
	res, err := q.ExecContext(ctx, h.text(statement), args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return int(n), nil
}

// blob is b as the argument of a column that holds bytes and never NULL, which is what a
// driver takes a nil slice for.
func blob(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// blobOrNull is b as the argument of a column in which nothing is NULL.
func blobOrNull(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// present is what blob and blobOrNull stored, nothing as nil.
func present(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// digestArgs returns the digests as the arguments of a list.
func digestArgs(digests []keyring.Digest) []any {
	args := make([]any, len(digests))
	for i, d := range digests {
		args[i] = blob(d)
	}
	return args
}

const (
	// The attributes come last, so that a list reads the columns before them.
	familyHead = `family, subject, state, generation, methods, proofs, fingerprint, stand_in, ` +
		`auth_time, created_at, activate_by, last_seen_at, expires_at, revoked_at, attrs_version, attrs_rev`
	familyColumns = familyHead + `, attrs`
	rowColumns    = `digest, state, generation, created_at, rotated_at, successor`
)

var (
	takeSubjectUnlessPurged = sqlkit.Q(`INSERT INTO goauth_subjects (subject, rev) VALUES (?, 1)
ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1
WHERE goauth_subjects.purged_at IS NULL
RETURNING rev`)
	putFamily = sqlkit.Q(`INSERT INTO goauth_families (` + familyColumns + `)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (family) DO NOTHING`)
	putTokenRow = sqlkit.Q(`INSERT INTO goauth_session_tokens (family, ` + rowColumns + `)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (digest) DO NOTHING`)
	lockFamily = sqlkit.Q(`UPDATE goauth_families SET generation = generation WHERE family = ?
RETURNING subject, state, generation, expires_at`)
	activateMint = sqlkit.Q(`UPDATE goauth_families SET state = 2
WHERE family = ? AND state = 1 AND activate_by > ?`)
	promotePending = sqlkit.Q(`UPDATE goauth_session_tokens SET state = 1
WHERE digest = ? AND family = ? AND state = 2`)
	retireCurrent = sqlkit.Q(`UPDATE goauth_session_tokens SET state = 3, rotated_at = ?
WHERE family = ? AND state = 1`)
	clearOlderSuccessors = sqlkit.Q(`UPDATE goauth_session_tokens SET successor = NULL
WHERE family = ? AND state = 3 AND generation < ? AND successor IS NOT NULL`)
	raiseGeneration = sqlkit.Q(`UPDATE goauth_families SET generation = generation + 1, last_seen_at = ?, fingerprint = ?
WHERE family = ?`)
	familyByID     = sqlkit.Q(`SELECT ` + familyColumns + ` FROM goauth_families WHERE family = ?`)
	familyByDigest = `SELECT f.` + strings.ReplaceAll(familyColumns, `, `, `, f.`) + `, t.` + strings.ReplaceAll(rowColumns, `, `, `, t.`) + `
FROM goauth_session_tokens t JOIN goauth_families f ON f.family = t.family
WHERE t.digest IN (...)`
	rekeyFamily = sqlkit.Q(`UPDATE goauth_families
SET generation = generation + 1, methods = ?, proofs = ?, fingerprint = ?, auth_time = ?, last_seen_at = ?
WHERE family = ? AND subject = ? AND state = 2 AND generation = ? AND expires_at > ?`)
	dropForRekey = sqlkit.Q(`DELETE FROM goauth_session_tokens
WHERE family = ? AND (state IN (1, 2) OR rotated_at >= ?)`)
	revokeFamily = sqlkit.Q(`UPDATE goauth_families SET state = 3, revoked_at = ?, attrs = NULL
WHERE family = ? AND subject = ? AND state IN (1, 2)`)
	clearSuccessors = sqlkit.Q(`UPDATE goauth_session_tokens SET successor = NULL
WHERE family = ? AND successor IS NOT NULL`)
	revokeFamilies = sqlkit.Q(`UPDATE goauth_families SET state = 3, revoked_at = ?, attrs = NULL
WHERE subject = ? AND family <> ? AND state IN (1, 2)`)
	clearSuccessorsOfRevoked = sqlkit.Q(`UPDATE goauth_session_tokens SET successor = NULL
WHERE successor IS NOT NULL
AND family IN (SELECT family FROM goauth_families WHERE subject = ? AND family <> ? AND state = 3)`)
	familiesToErase = sqlkit.Q(`SELECT DISTINCT family FROM goauth_session_tokens
WHERE successor IS NOT NULL AND state = 3 AND rotated_at < ?`)
	eraseSuccessors = sqlkit.Q(`UPDATE goauth_session_tokens SET successor = NULL
WHERE family = ? AND state = 3 AND rotated_at < ? AND successor IS NOT NULL`)
	touchFamily = sqlkit.Q(`UPDATE goauth_families SET last_seen_at = ?
WHERE family = ? AND state = 2 AND last_seen_at < ?`)
	liveFamilies = sqlkit.Q(`SELECT ` + familyHead + ` FROM goauth_families
WHERE subject = ? AND state = 2 AND expires_at > ? ORDER BY created_at, family`)
	purgeSubject = sqlkit.Q(`INSERT INTO goauth_subjects (subject, rev, purged_at) VALUES (?, 1, ?)
ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1, purged_at = excluded.purged_at`)
	lockFamilies = sqlkit.Q(`UPDATE goauth_families SET state = 3 WHERE subject = ?`)
	purgeTokens  = sqlkit.Q(`DELETE FROM goauth_session_tokens
WHERE family IN (SELECT family FROM goauth_families WHERE subject = ?)`)
	purgeFamilies = sqlkit.Q(`DELETE FROM goauth_families WHERE subject = ?`)
	writeAttrs    = sqlkit.Q(`UPDATE goauth_families SET attrs = ?, attrs_version = ?, attrs_rev = attrs_rev + 1
WHERE family = ? AND state = 2 AND attrs_rev = ? AND expires_at > ?`)
)

// Create stores a family and its first token. It answers [session.ErrPurged] for a
// purged subject and [store.ErrDuplicate] while a row holds the family id or the digest,
// and changes nothing then.
func (s *SessionStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	const method = "SessionStore.Create"
	h := s.handle()
	if _, _, err := h.durableAt(method, "now", now); err != nil {
		return err
	}
	if err := sqlkit.CheckSubject(r.Subject); err != nil {
		return failed(method, err)
	}
	family, err := familyArgs(&r)
	if err != nil {
		return failed(method, err)
	}
	row, err := tokenArgs(&t, r.Family)
	if err != nil {
		return failed(method, err)
	}
	if err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		var rev sqlkit.Integer
		found, lockErr := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(takeSubjectUnlessPurged), r.Subject), &rev)
		if lockErr != nil {
			return fmt.Errorf("lock subject: %w", lockErr)
		}
		if !found {
			return session.ErrPurged
		}
		if putErr := sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putFamily), family...); putErr != nil {
			return putErr
		}
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putTokenRow), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Activate commits a pending mint or a pending rotation. It has one winner; false leaves
// every row as it was.
func (s *SessionStore) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	const method = "SessionStore.Activate"
	h := s.handle()
	_, at, err := h.durableAt(method, "now", now)
	if err != nil {
		return false, err
	}
	if err = sqlkit.CheckText("fingerprint", string(a.Fingerprint)); err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("family", a.Family) != nil {
		return false, nil
	}
	return applied(method, h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		f, lockErr := h.lockedFamily(ctx, q, a.Family)
		switch {
		case lockErr != nil:
			return lockErr
		case f == nil:
			return errUnchanged
		}
		promote := func() error {
			return sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(promotePending), blob(a.Digest), a.Family)
		}
		switch {
		case f.state == session.StatePending:
			if mintErr := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(activateMint), a.Family, at); mintErr != nil {
				return mintErr
			}
			return promote()
		case f.state == session.StateActive && f.expiresAt > at:
			if _, retireErr := h.changedRows(ctx, q, retireCurrent, at, a.Family); retireErr != nil {
				return retireErr
			}
			if promoteErr := promote(); promoteErr != nil {
				return promoteErr
			}
			// The row that was just rotated has the generation of the lock, and its
			// successor is what a client that lost the answer still needs.
			if _, clearErr := h.changedRows(ctx, q, clearOlderSuccessors, a.Family, int64(f.generation)); clearErr != nil {
				return clearErr
			}
			return sqlkit.ChangeOne(ctx, q, errGone, h.text(raiseGeneration), at, string(a.Fingerprint), a.Family)
		}
		return errUnchanged
	}))
}

// errGone is a row that a unit has locked and that is not there.
var errGone = errors.New("a row that this unit holds is gone")

// familyLock is what the lock of a family returns.
type familyLock struct {
	subject    string
	state      session.State
	generation uint64
	expiresAt  int64
}

// lockedFamily takes the family's row, which every method that changes a family does
// before it looks at a token, and returns what the row says, or nil for no row.
func (h Handle) lockedFamily(ctx context.Context, q DBTX, id string) (*familyLock, error) {
	var f familyLock
	var state, generation, expiresAt sqlkit.Integer
	err := q.QueryRowContext(ctx, h.text(lockFamily), id).Scan(&f.subject, &state, &generation, &expiresAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil //nolint:nilnil // no row is an answer, and every caller asks for it
	case err != nil:
		return nil, fmt.Errorf("lock family: %w", err)
	}
	if f.state, err = readState(state); err != nil {
		return nil, err
	}
	if f.generation, err = sqlkit.ReadNumber(generation); err != nil {
		return nil, err
	}
	f.expiresAt = int64(expiresAt)
	return &f, nil
}

func readState(n sqlkit.Integer) (session.State, error) {
	if n < sqlkit.Integer(session.StatePending) || n > sqlkit.Integer(session.StateRevoked) {
		return 0, errors.New("a stored family state that this release does not know")
	}
	return session.State(n), nil
}

// Get returns the family, or [store.ErrNotFound].
func (s *SessionStore) Get(ctx context.Context, family string) (session.Record, error) {
	const method = "SessionStore.Get"
	h := s.handle()
	q, err := h.ready()
	if err != nil {
		return session.Record{}, failed(method, err)
	}
	if sqlkit.CheckKey("family", family) != nil {
		return session.Record{}, failed(method, store.ErrNotFound)
	}
	var f familyRow
	r, err := f.read(q.QueryRowContext(ctx, h.text(familyByID), family).Scan(append(f.head(), &f.attrs)...))
	if err != nil {
		return session.Record{}, failed(method, err)
	}
	return r, nil
}

// Lookup returns the token that has one of digests and its family, both as one statement
// found them, or [store.ErrNotFound].
func (s *SessionStore) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	const method = "SessionStore.Lookup"
	h := s.handle()
	q, err := h.ready()
	if err != nil {
		return session.Record{}, session.TokenRow{}, failed(method, err)
	}
	if len(digests) == 0 {
		return session.Record{}, session.TokenRow{}, failed(method, store.ErrNotFound)
	}
	var f familyRow
	var t tokenRow
	statement := sqlkit.In(familyByDigest, len(digests))
	r, err := f.read(q.QueryRowContext(ctx, h.text(statement), digestArgs(digests)...).Scan(append(append(f.head(), &f.attrs), t.columns()...)...))
	if err != nil {
		return session.Record{}, session.TokenRow{}, failed(method, err)
	}
	row, err := t.read(r.Family)
	if err != nil {
		return session.Record{}, session.TokenRow{}, failed(method, err)
	}
	return r, row, nil
}

// Rekey replaces the head token of a live family that is still at the generation. It
// answers [store.ErrDuplicate] while a row holds the digest of the next token. Neither
// that nor false changes a row.
func (s *SessionStore) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	const method = "SessionStore.Rekey"
	h := s.handle()
	_, at, err := h.durableAt(method, "now", now)
	if err != nil {
		return false, err
	}
	if err = sqlkit.CheckSubject(k.Subject); err != nil {
		return false, failed(method, err)
	}
	methods, proofs, err := factArgs(k.Methods, k.Proofs)
	if err != nil {
		return false, failed(method, err)
	}
	if err = sqlkit.CheckText("fingerprint", string(k.Fingerprint)); err != nil {
		return false, failed(method, err)
	}
	generation, err := numberOf("generation", k.Generation)
	if err != nil {
		return false, failed(method, err)
	}
	authTime, err := instantOf("auth time", k.AuthTime)
	if err != nil {
		return false, failed(method, err)
	}
	since, err := instantOf("drop rotated since", k.DropRotatedSince)
	if err != nil {
		return false, failed(method, err)
	}
	row, err := tokenArgs(&k.Next, k.Family)
	if err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("family", k.Family) != nil {
		return false, nil
	}
	return applied(method, h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		if keyErr := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(rekeyFamily), methods, proofs, string(k.Fingerprint),
			authTime, at, k.Family, k.Subject, generation, at); keyErr != nil {
			return keyErr
		}
		if _, dropErr := h.changedRows(ctx, q, dropForRekey, k.Family, since); dropErr != nil {
			return dropErr
		}
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(putTokenRow), row...)
	}))
}

// Revoke ends one pending or active family of the subject. What it writes does not grow
// with the number of rotations.
func (s *SessionStore) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	const method = "SessionStore.Revoke"
	h := s.handle()
	_, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return false, err
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("family", family) != nil {
		return false, nil
	}
	return applied(method, h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		return h.revoke(ctx, q, subject, family, at)
	}))
}

// revoke is the statements of Revoke, which a detected reuse runs too.
func (h Handle) revoke(ctx context.Context, q DBTX, subject, family string, at int64) error {
	if err := sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(revokeFamily), at, family, subject); err != nil {
		return err
	}
	_, err := h.changedRows(ctx, q, clearSuccessors, family)
	return err
}

// RevokeSubject ends every pending or active family of the subject but except, "" for
// none, and returns how many it ended.
func (s *SessionStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	const method = "SessionStore.RevokeSubject"
	h := s.handle()
	_, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return 0, err
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return 0, failed(method, err)
	}
	if except != "" {
		if err = sqlkit.CheckKey("except", except); err != nil {
			return 0, failed(method, err)
		}
	}
	ended := 0
	if err = h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		if ended, err = h.changedRows(ctx, q, revokeFamilies, at, subject, except); err != nil {
			return err
		}
		_, err = h.changedRows(ctx, q, clearSuccessorsOfRevoked, subject, except)
		return err
	}); err != nil {
		return 0, failed(method, err)
	}
	return ended, nil
}

// EraseSuccessors drops the sealed successors of tokens rotated before the instant, one
// family in one transaction, and returns how many it dropped. Beside an error it returns
// 0, although the families it had finished stay as they are.
func (s *SessionStore) EraseSuccessors(ctx context.Context, rotatedBefore time.Time) (int, error) {
	const method = "SessionStore.EraseSuccessors"
	h := s.handle()
	q, before, err := h.durableAt(method, "rotated before", rotatedBefore)
	if err != nil {
		return 0, err
	}
	families, err := h.idsOf(ctx, q, familiesToErase, before)
	if err != nil {
		return 0, failed(method, err)
	}
	erased := 0
	for _, id := range families {
		if err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
			// A family that is gone by now has no token either.
			if _, lockErr := h.lockedFamily(ctx, q, id); lockErr != nil {
				return lockErr
			}
			n, eraseErr := h.changedRows(ctx, q, eraseSuccessors, id, before)
			erased += n
			return eraseErr
		}); err != nil {
			return 0, failed(method, err)
		}
	}
	return erased, nil
}

// idsOf returns the one column of text that a statement selects, once its rows are
// closed: a unit that runs while they are open needs a second connection.
func (h Handle) idsOf(ctx context.Context, q DBTX, statement sqlkit.Query, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, h.text(statement), args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	err = eachRow(rows, func() error {
		var id string
		scanErr := rows.Scan(&id)
		ids = append(ids, id)
		return scanErr
	})
	return ids, err
}

// Touch moves the last visit of an active family forward, never back. No such family is
// no error.
func (s *SessionStore) Touch(ctx context.Context, family string, seen time.Time) error {
	const method = "SessionStore.Touch"
	h := s.handle()
	q, at, err := h.readyAt(method, "seen", seen)
	if err != nil {
		return err
	}
	if sqlkit.CheckKey("family", family) != nil {
		return nil
	}
	if err = sqlkit.ChangeOne(ctx, q, nil, h.text(touchFamily), at, family, at); err != nil {
		return failed(method, err)
	}
	return nil
}

// List returns the active and unexpired families of the subject, the oldest first,
// without their attributes.
func (s *SessionStore) List(ctx context.Context, subject string, now time.Time) ([]session.Record, error) {
	const method = "SessionStore.List"
	h := s.handle()
	q, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return nil, err
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return nil, failed(method, err)
	}
	rows, err := q.QueryContext(ctx, h.text(liveFamilies), subject, at)
	if err != nil {
		return nil, failed(method, err)
	}
	var list []session.Record
	if err = eachRow(rows, func() error {
		var f familyRow
		r, readErr := f.read(rows.Scan(f.head()...))
		list = append(list, r)
		return readErr
	}); err != nil {
		return nil, failed(method, err)
	}
	return list, nil
}

// Purge deletes every family and token of the subject and leaves the subject's row as a
// tombstone, for which Create answers [session.ErrPurged]. [DeleteSubject] removes the
// credentials.
func (s *SessionStore) Purge(ctx context.Context, subject string, now time.Time) error {
	const method = "SessionStore.Purge"
	h := s.handle()
	_, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return err
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return failed(method, err)
	}
	if err = h.Atomic(ctx, func(ctx context.Context, q DBTX) error {
		if _, markErr := h.changedRows(ctx, q, purgeSubject, subject, at); markErr != nil {
			return markErr
		}
		// Every family is locked before a token goes, or the row that a rotation is
		// inserting would be missed.
		for _, statement := range []sqlkit.Query{lockFamilies, purgeTokens, purgeFamilies} {
			if _, purgeErr := h.changedRows(ctx, q, statement, subject); purgeErr != nil {
				return purgeErr
			}
		}
		return nil
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// SetAttrs replaces the attributes of a live family that is still at the revision.
func (s *SessionStore) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	const method = "SessionStore.SetAttrs"
	h := s.handle()
	q, at, err := h.readyAt(method, "now", now)
	if err != nil {
		return false, err
	}
	revision, err := numberOf("revision", rev)
	if err != nil {
		return false, failed(method, err)
	}
	if sqlkit.CheckKey("family", family) != nil {
		return false, nil
	}
	return applied(method, sqlkit.ChangeOne(ctx, q, errUnchanged, h.text(writeAttrs), blobOrNull(sealed), int64(version), family, revision, at))
}

// numberOf encodes a number that an argument or a field holds.
func numberOf(name string, v uint64) (int64, error) {
	n, err := sqlkit.Number(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}

// factArgs encodes what was proved, for the columns methods and proofs.
func factArgs(list []amr.Method, proved []amr.Proof) (methods, proofs string, err error) {
	if methods, err = sqlkit.Strings("method", list); err != nil {
		return "", "", err
	}
	proofs, err = proofsText(proved)
	return methods, proofs, err
}

// familyArgs returns the columns of r in the order of familyColumns.
func familyArgs(r *session.Record) ([]any, error) {
	if err := sqlkit.CheckKey("family", r.Family); err != nil {
		return nil, err
	}
	methods, proofs, err := factArgs(r.Methods, r.Proofs)
	if err != nil {
		return nil, err
	}
	if textErr := sqlkit.CheckText("fingerprint", string(r.Fingerprint)); textErr != nil {
		return nil, textErr
	}
	generation, err := numberOf("generation", r.Generation)
	if err != nil {
		return nil, err
	}
	revision, err := numberOf("attributes revision", r.AttrsRev)
	if err != nil {
		return nil, err
	}
	authTime, err := instantOf("auth time", r.AuthTime)
	if err != nil {
		return nil, err
	}
	createdAt, err := instantOf("created at", r.CreatedAt)
	if err != nil {
		return nil, err
	}
	activateBy, err := optionalInstantOf("activate by", r.ActivateBy)
	if err != nil {
		return nil, err
	}
	lastSeenAt, err := instantOf("last seen at", r.LastSeenAt)
	if err != nil {
		return nil, err
	}
	expiresAt, err := instantOf("expires at", r.ExpiresAt)
	if err != nil {
		return nil, err
	}
	revokedAt, err := optionalInstantOf("revoked at", r.RevokedAt)
	if err != nil {
		return nil, err
	}
	return []any{
		r.Family, r.Subject, int64(r.State), generation, methods, proofs, string(r.Fingerprint), sqlkit.Bool(r.FederatedStandIn),
		authTime, createdAt, activateBy, lastSeenAt, expiresAt, revokedAt, int64(r.AttrsVersion), revision, blobOrNull(r.Attrs),
	}, nil
}

// tokenArgs returns the family and the columns of t in the order of rowColumns. It
// refuses a token of another family: nothing would ever remove that row.
func tokenArgs(t *session.TokenRow, family string) ([]any, error) {
	if t.Family != family {
		return nil, errors.New("a token of another family")
	}
	generation, err := numberOf("token generation", t.Generation)
	if err != nil {
		return nil, err
	}
	createdAt, err := instantOf("token created at", t.CreatedAt)
	if err != nil {
		return nil, err
	}
	rotatedAt, err := optionalInstantOf("token rotated at", t.RotatedAt)
	if err != nil {
		return nil, err
	}
	return []any{family, blob(t.Digest), int64(t.State), generation, createdAt, rotatedAt, blobOrNull(t.Successor)}, nil
}

// familyRow is familyColumns as a statement returns them.
type familyRow struct {
	id, subject, methods, proofs, fingerprint                              string
	state, generation, standIn                                             sqlkit.Integer
	authTime, createdAt, lastSeenAt, expiresAt, attrsVersion, attrsRevised sqlkit.Integer
	activateBy, revokedAt                                                  sql.Null[sqlkit.Integer]
	attrs                                                                  []byte
}

// head is where the columns of familyHead are read into.
func (f *familyRow) head() []any {
	return []any{
		&f.id, &f.subject, &f.state, &f.generation, &f.methods, &f.proofs, &f.fingerprint, &f.standIn,
		&f.authTime, &f.createdAt, &f.activateBy, &f.lastSeenAt, &f.expiresAt, &f.revokedAt, &f.attrsVersion, &f.attrsRevised,
	}
}

// read decodes the row that a scan ending in err filled.
func (f *familyRow) read(err error) (session.Record, error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return session.Record{}, store.ErrNotFound
	case err != nil:
		return session.Record{}, err
	}
	r := session.Record{
		Family: f.id, Subject: f.subject, Fingerprint: amr.Fingerprint(f.fingerprint), Attrs: present(f.attrs),
		AuthTime: sqlkit.Time(int64(f.authTime)), CreatedAt: sqlkit.Time(int64(f.createdAt)), ActivateBy: sqlkit.OptionalTime(f.activateBy),
		LastSeenAt: sqlkit.Time(int64(f.lastSeenAt)), ExpiresAt: sqlkit.Time(int64(f.expiresAt)), RevokedAt: sqlkit.OptionalTime(f.revokedAt),
	}
	if r.State, err = readState(f.state); err != nil {
		return session.Record{}, err
	}
	if r.Generation, err = sqlkit.ReadNumber(f.generation); err != nil {
		return session.Record{}, err
	}
	if r.Methods, err = sqlkit.ReadStrings[amr.Method](f.methods); err != nil {
		return session.Record{}, err
	}
	if r.Proofs, err = readProofs(f.proofs); err != nil {
		return session.Record{}, err
	}
	if r.FederatedStandIn, err = sqlkit.ReadBool(f.standIn); err != nil {
		return session.Record{}, err
	}
	if f.attrsVersion < 0 || f.attrsVersion > math.MaxUint16 {
		return session.Record{}, errors.New("a stored attribute version that does not fit")
	}
	r.AttrsVersion = uint16(f.attrsVersion)
	if r.AttrsRev, err = sqlkit.ReadNumber(f.attrsRevised); err != nil {
		return session.Record{}, err
	}
	return r, nil
}

// tokenRow is rowColumns as a statement returns them.
type tokenRow struct {
	digest, successor            []byte
	state, generation, createdAt sqlkit.Integer
	rotatedAt                    sql.Null[sqlkit.Integer]
}

func (t *tokenRow) columns() []any {
	return []any{&t.digest, &t.state, &t.generation, &t.createdAt, &t.rotatedAt, &t.successor}
}

func (t *tokenRow) read(family string) (session.TokenRow, error) {
	if t.state < sqlkit.Integer(session.TokenCurrent) || t.state > sqlkit.Integer(session.TokenRotated) {
		return session.TokenRow{}, errors.New("a stored token state that this release does not know")
	}
	generation, err := sqlkit.ReadNumber(t.generation)
	if err != nil {
		return session.TokenRow{}, err
	}
	return session.TokenRow{
		Digest: present(t.digest), Family: family, Generation: generation, State: session.TokenState(t.state),
		CreatedAt: sqlkit.Time(int64(t.createdAt)), RotatedAt: sqlkit.OptionalTime(t.rotatedAt), Successor: present(t.successor),
	}, nil
}
