package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// TOTPStore is a [totp.Store] and a [totp.Importer]. It reads no clock.
type TOTPStore struct{ h Handle }

var (
	_ totp.Store    = (*TOTPStore)(nil)
	_ totp.Importer = (*TOTPStore)(nil)
)

// NewTOTPStore returns a TOTPStore on h. [TOTPStore.AdvanceStep], and
// [TOTPStore.CountAttempt] on an enabled record, need a handle that is not bound to a
// transaction.
func NewTOTPStore(h Handle) (*TOTPStore, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewTOTPStore", err)
	}
	return &TOTPStore{h: h}, nil
}

func (s *TOTPStore) handle() Handle {
	if s == nil {
		return Handle{}
	}
	return s.h
}

// slot is the place of a record; the numbers are stored.
type slot int64

const (
	slotPending slot = 1
	slotCurrent slot = 2
)

// check refuses a state that has no place in p: a removal ends the pending record by its
// state, and a count goes by it.
func (p slot) check(s totp.State) error {
	pending, current := s == totp.Pending, s == totp.Enabled || s == totp.Disabled
	if p == slotPending && !pending || p == slotCurrent && !current {
		return errors.New("a state that has no place in its slot")
	}
	return nil
}

const (
	totpColumns = `subject, slot, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at`
	insertTOTP  = `INSERT INTO goauth_totp (` + totpColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (subject, slot) DO `
	selectTOTP = `SELECT id, secret, state, last_step, failures, created_at, confirmed_at, expires_at
FROM goauth_totp WHERE subject = ? AND slot = `
	countTOTP = `UPDATE goauth_totp SET failures = failures + 1,
  state = CASE WHEN state = 2 AND failures + 1 >= ? THEN 3 ELSE state END
WHERE subject = ? AND id = ? AND state IN (1, 2) AND failures < ? AND (state <> 1 OR expires_at > ?)`
)

var (
	fillSlot = sqlkit.Q(insertTOTP + `UPDATE SET
  id = excluded.id, secret = excluded.secret, state = excluded.state, last_step = excluded.last_step,
  failures = excluded.failures, created_at = excluded.created_at, confirmed_at = excluded.confirmed_at,
  expires_at = excluded.expires_at`)
	fillEmptySlot = sqlkit.Q(insertTOTP + `NOTHING`)
	pendingTOTP   = sqlkit.Q(selectTOTP + `1 AND expires_at > ?`)
	currentTOTP   = sqlkit.Q(selectTOTP + `2`)
	countAny      = sqlkit.Q(countTOTP + ` RETURNING failures`)
	countPending  = sqlkit.Q(countTOTP + ` AND state = 1 RETURNING failures`)
	stateOfTOTP   = sqlkit.Q(`SELECT state FROM goauth_totp WHERE subject = ? AND id = ?`)
	advanceTOTP   = sqlkit.Q(`UPDATE goauth_totp SET last_step = ?, failures = 0, state = 2
WHERE subject = ? AND slot = 2 AND id = ? AND state IN (2, 3) AND last_step < ?`)
	takePending = sqlkit.Q(`DELETE FROM goauth_totp WHERE subject = ? AND slot = 1 AND id = ? AND expires_at > ?
RETURNING created_at`)
	resealTOTP    = sqlkit.Q(`UPDATE goauth_totp SET secret = ? WHERE subject = ? AND id = ? AND secret = ?`)
	deletePending = sqlkit.Q(`DELETE FROM goauth_totp WHERE subject = ? AND state = 1`)
	deleteTOTP    = sqlkit.Q(`DELETE FROM goauth_totp WHERE subject = ?`)
)

// PutPending stores r as the pending record of its subject, in place of an earlier one,
// and never touches the current one. It refuses a record that is not pending.
func (s *TOTPStore) PutPending(ctx context.Context, r totp.Record, now time.Time) error {
	const method = "TOTPStore.PutPending"
	h := s.handle()
	row, err := h.totpRow(slotPending, &r, now)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) (err error) {
		_, err = q.ExecContext(ctx, h.text(fillSlot), row...)
		return err
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Insert stores r as the current record of a subject that has none, else it answers
// [store.ErrDuplicate]. It leaves a pending one alone, and refuses a record that is
// neither enabled nor disabled.
func (s *TOTPStore) Insert(ctx context.Context, r totp.Record, now time.Time) error {
	const method = "TOTPStore.Insert"
	h := s.handle()
	row, err := h.totpRow(slotCurrent, &r, now)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, r.Subject, func(ctx context.Context, q DBTX) error {
		return sqlkit.ChangeOne(ctx, q, store.ErrDuplicate, h.text(fillEmptySlot), row...)
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Pending returns the pending record until it expires, else [store.ErrNotFound].
func (s *TOTPStore) Pending(ctx context.Context, subject string, now time.Time) (totp.Record, error) {
	const method = "TOTPStore.Pending"
	h := s.handle()
	q, err := h.ready()
	if err != nil {
		return totp.Record{}, failed(method, err)
	}
	at, err := instantOf("now", now)
	if err != nil {
		return totp.Record{}, failed(method, err)
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return totp.Record{}, failed(method, err)
	}
	r, err := readTOTP(q.QueryRowContext(ctx, h.text(pendingTOTP), subject, at), subject, slotPending)
	if err != nil {
		return totp.Record{}, failed(method, err)
	}
	return r, nil
}

// Current returns the enabled or the disabled record, else [store.ErrNotFound].
func (s *TOTPStore) Current(ctx context.Context, subject string) (totp.Record, error) {
	const method = "TOTPStore.Current"
	h := s.handle()
	q, err := h.ready()
	if err != nil {
		return totp.Record{}, failed(method, err)
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return totp.Record{}, failed(method, err)
	}
	r, err := readTOTP(q.QueryRowContext(ctx, h.text(currentTOTP), subject), subject, slotCurrent)
	if err != nil {
		return totp.Record{}, failed(method, err)
	}
	return r, nil
}

// CountAttempt adds one failure to the record id while it has fewer than limit, in one
// statement, and disables an enabled one that reaches limit. It counts on no record that
// is disabled, or pending and expired.
//
// On a handle bound to a transaction it counts on a pending record only, so that a
// confirmation can ride the transaction. It is refused for an enabled one, whose
// failures a rollback would forget.
func (s *TOTPStore) CountAttempt(ctx context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	const method = "TOTPStore.CountAttempt"
	h := s.handle()
	q, at, err := h.totpCall(subject, id, now)
	if err != nil {
		return 0, false, failed(method, err)
	}
	count := countAny
	if h.Bound() {
		count = countPending
	}
	var n sqlkit.Integer
	counted, err = sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(count), int64(limit), subject, id, int64(limit), at), &n)
	if err != nil {
		return 0, false, failed(method, err)
	}
	if counted {
		if failures, err = readCount(n); err != nil {
			return 0, false, failed(method, err)
		}
		return failures, true, nil
	}
	if !h.Bound() {
		return 0, false, nil
	}
	var state sqlkit.Integer
	found, err := sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(stateOfTOTP), subject, id), &state)
	if err != nil {
		return 0, false, failed(method, err)
	}
	if found && state == sqlkit.Integer(totp.Enabled) {
		return 0, false, h.refuseBound(method)
	}
	return 0, false, nil
}

// AdvanceStep accepts step on the current record id when it is above the last one, in
// one statement: it stores step, enables the record and clears its failures. Anything
// else is false. It is refused on a handle bound to a transaction, whose rollback would
// make the code usable again.
func (s *TOTPStore) AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	const method = "TOTPStore.AdvanceStep"
	h := s.handle()
	if _, err := h.ready(); err != nil {
		return false, failed(method, err)
	}
	if err := h.refuseBound(method); err != nil {
		return false, err
	}
	q, _, err := h.totpCall(subject, id, now)
	if err != nil {
		return false, failed(method, err)
	}
	last, err := sqlkit.Number(step)
	if err != nil {
		return false, failed(method, fmt.Errorf("step: %w", err))
	}
	return changed(ctx, method, q, h.text(advanceTOTP), last, subject, id, last)
}

// errNotPending takes back a unit that found nothing to enable.
var errNotPending = errors.New("no pending record")

// Enable makes the pending record id the current one, with secret and step, in place of
// an earlier one. An unknown or expired id is false, and nothing is written then.
func (s *TOTPStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	const method = "TOTPStore.Enable"
	h := s.handle()
	_, at, err := h.totpCall(subject, id, now)
	if err != nil {
		return false, failed(method, err)
	}
	if len(secret) == 0 {
		return false, failed(method, errEmptySealed)
	}
	last, err := sqlkit.Number(step)
	if err != nil {
		return false, failed(method, fmt.Errorf("step: %w", err))
	}
	err = h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		var createdAt sqlkit.Integer
		var found bool
		found, err = sqlkit.ScanOne(q.QueryRowContext(ctx, h.text(takePending), subject, id, at), &createdAt)
		switch {
		case err != nil:
			return err
		case !found:
			return errNotPending
		}
		_, err = q.ExecContext(ctx, h.text(fillSlot),
			subject, int64(slotCurrent), id, []byte(secret), int64(totp.Enabled), last, int64(0), int64(createdAt), at, nil)
		return err
	})
	switch {
	case errors.Is(err, errNotPending):
		return false, nil
	case err != nil:
		return false, failed(method, err)
	}
	return true, nil
}

// Reseal replaces the sealed bytes of the record id while they equal old, in one
// statement. Anything else is false.
func (s *TOTPStore) Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	const method = "TOTPStore.Reseal"
	h := s.handle()
	q, _, err := h.totpCall(subject, id, now)
	if err != nil {
		return false, failed(method, err)
	}
	if len(sealed) == 0 {
		return false, failed(method, errEmptySealed)
	}
	return changed(ctx, method, q, h.text(resealTOTP), []byte(sealed), subject, id, []byte(old))
}

// Delete removes both records of the subject. One without a record is no error.
func (s *TOTPStore) Delete(ctx context.Context, subject string, now time.Time) error {
	const method = "TOTPStore.Delete"
	h := s.handle()
	if _, _, err := h.totpCall(subject, "", now); err != nil {
		return failed(method, err)
	}
	if err := h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		// Two statements, and the pending row first: whoever is enabling holds it, and the
		// second one then sees the current row that was written meanwhile.
		for _, statement := range []sqlkit.Query{deletePending, deleteTOTP} {
			if _, err = q.ExecContext(ctx, h.text(statement), subject); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

var errEmptySealed = errors.New("empty sealed secret")

// totpCall checks what the methods on one record are given. It returns where a single
// statement runs, and now.
func (h Handle) totpCall(subject, id string, now time.Time) (DBTX, int64, error) {
	q, err := h.ready()
	if err != nil {
		return nil, 0, err
	}
	at, err := instantOf("now", now)
	if err != nil {
		return nil, 0, err
	}
	if subjectErr := sqlkit.CheckSubject(subject); subjectErr != nil {
		return nil, 0, subjectErr
	}
	return q, at, sqlkit.CheckText("id", id)
}

// totpRow checks what a method that stores r in p is given, and returns its columns in
// the order of totpColumns.
func (h Handle) totpRow(p slot, r *totp.Record, now time.Time) ([]any, error) {
	if _, _, err := h.totpCall(r.Subject, r.ID, now); err != nil {
		return nil, err
	}
	if len(r.Secret) == 0 {
		return nil, errEmptySealed
	}
	if err := p.check(r.State); err != nil {
		return nil, err
	}
	last, err := sqlkit.Number(r.LastStep)
	if err != nil {
		return nil, fmt.Errorf("last step: %w", err)
	}
	if r.Failures < 0 {
		return nil, errors.New("negative failures")
	}
	createdAt, err := instantOf("created at", r.CreatedAt)
	if err != nil {
		return nil, err
	}
	confirmedAt, err := optionalInstantOf("confirmed at", r.ConfirmedAt)
	if err != nil {
		return nil, err
	}
	expiresAt, err := optionalInstantOf("expiry", r.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return []any{
		r.Subject, int64(p), r.ID, []byte(r.Secret), int64(r.State), last, int64(r.Failures), createdAt, confirmedAt, expiresAt,
	}, nil
}

// readTOTP decodes the record of a subject in p.
func readTOTP(row *sql.Row, subject string, p slot) (totp.Record, error) {
	r := totp.Record{Subject: subject}
	var sealed []byte
	var state, lastStep, failures, createdAt sqlkit.Integer
	var confirmedAt, expiresAt sql.Null[sqlkit.Integer]
	err := row.Scan(&r.ID, &sealed, &state, &lastStep, &failures, &createdAt, &confirmedAt, &expiresAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return totp.Record{}, store.ErrNotFound
	case err != nil:
		return totp.Record{}, err
	case state != sqlkit.Integer(totp.State(state)): // cut to its eight bits it is another state
		return totp.Record{}, errors.New("unknown state")
	}
	r.Secret, r.State = sealed, totp.State(state)
	if stateErr := p.check(r.State); stateErr != nil {
		return totp.Record{}, stateErr
	}
	if r.LastStep, err = sqlkit.ReadNumber(lastStep); err != nil {
		return totp.Record{}, err
	}
	if r.Failures, err = readCount(failures); err != nil {
		return totp.Record{}, err
	}
	r.CreatedAt, r.ConfirmedAt, r.ExpiresAt = sqlkit.Time(int64(createdAt)), sqlkit.OptionalTime(confirmedAt), sqlkit.OptionalTime(expiresAt)
	return r, nil
}

// changed runs a statement that names one row and reports whether it matched it.
func changed(ctx context.Context, method string, q DBTX, query string, args ...any) (bool, error) {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return false, failed(method, err)
	}
	matched, err := sqlkit.OneRow(res)
	if err != nil {
		return false, failed(method, err)
	}
	return matched, nil
}
