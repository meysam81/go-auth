package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
)

// RecoveryStore is a [recovery.Store]. It reads no clock.
type RecoveryStore struct{ h Handle }

var _ recovery.Store = (*RecoveryStore)(nil)

// NewRecoveryStore returns a RecoveryStore on h.
func NewRecoveryStore(h Handle) (*RecoveryStore, error) {
	if err := h.check(); err != nil {
		return nil, failed("NewRecoveryStore", err)
	}
	return &RecoveryStore{h: h}, nil
}

func (s *RecoveryStore) handle() Handle {
	if s == nil {
		return Handle{}
	}
	return s.h
}

const (
	sheetStatus = `SELECT s.id, s.created_at,
  (SELECT count(*) FROM goauth_recovery_codes c WHERE c.subject = s.subject AND c.used_at IS NULL)
FROM goauth_recovery_sheets s WHERE s.subject = ?`

	// Statements over a list of digests.
	sheetByCode = sheetStatus + ` AND EXISTS
  (SELECT 1 FROM goauth_recovery_codes m WHERE m.subject = s.subject AND m.used_at IS NULL AND m.digest IN (...))`
	useCode = `UPDATE goauth_recovery_codes SET used_at = ? WHERE subject = ? AND digest IN (...) AND used_at IS NULL`
)

var (
	sheetOf  = sqlkit.Q(sheetStatus)
	putSheet = sqlkit.Q(`INSERT INTO goauth_recovery_sheets (subject, id, created_at) VALUES (?, ?, ?)
ON CONFLICT (subject) DO UPDATE SET id = excluded.id, created_at = excluded.created_at`)
	putCode     = sqlkit.Q(`INSERT INTO goauth_recovery_codes (subject, digest, used_at) VALUES (?, ?, NULL)`)
	lockSheet   = sqlkit.Q(`UPDATE goauth_recovery_sheets SET id = id WHERE subject = ? RETURNING id, created_at`)
	unusedCodes = sqlkit.Q(`SELECT count(*) FROM goauth_recovery_codes WHERE subject = ? AND used_at IS NULL`)
	deleteCodes = sqlkit.Q(`DELETE FROM goauth_recovery_codes WHERE subject = ?`)
	deleteSheet = sqlkit.Q(`DELETE FROM goauth_recovery_sheets WHERE subject = ?`)
)

// Replace stores sheet as the only one of its subject, with every code unused. It
// refuses an empty digest, and one that is in the sheet twice.
func (s *RecoveryStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	const method = "RecoveryStore.Replace"
	h := s.handle()
	if _, _, err := h.recoveryCall(sheet.Subject, now); err != nil {
		return failed(method, err)
	}
	if err := sqlkit.CheckText("sheet id", sheet.ID); err != nil {
		return failed(method, err)
	}
	for _, d := range sheet.Digests {
		if len(d) == 0 {
			return failed(method, errors.New("empty digest"))
		}
	}
	createdAt, err := instantOf("created at", sheet.CreatedAt)
	if err != nil {
		return failed(method, err)
	}
	if err = h.locked(ctx, sheet.Subject, func(ctx context.Context, q DBTX) (err error) {
		// The row of the sheet comes before the codes: a Spend waits for it.
		if _, err = q.ExecContext(ctx, h.text(putSheet), sheet.Subject, sheet.ID, createdAt); err != nil {
			return err
		}
		if _, err = q.ExecContext(ctx, h.text(deleteCodes), sheet.Subject); err != nil {
			return err
		}
		for _, d := range sheet.Digests {
			if _, err = q.ExecContext(ctx, h.text(putCode), sheet.Subject, []byte(d)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return failed(method, err)
	}
	return nil
}

// Status returns the sheet of the subject, also when no code of it is left, else
// [store.ErrNotFound].
func (s *RecoveryStore) Status(ctx context.Context, subject string) (recovery.Status, error) {
	const method = "RecoveryStore.Status"
	h := s.handle()
	q, err := h.ready()
	if err != nil {
		return recovery.Status{}, failed(method, err)
	}
	if err = sqlkit.CheckSubject(subject); err != nil {
		return recovery.Status{}, failed(method, err)
	}
	st, err := readStatus(q.QueryRowContext(ctx, h.text(sheetOf), subject))
	if err != nil {
		return recovery.Status{}, failed(method, err)
	}
	return st, nil
}

// Find returns the sheet when an unused code of it is among digests, else
// [store.ErrNotFound]. It writes nothing.
func (s *RecoveryStore) Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	const method = "RecoveryStore.Find"
	h := s.handle()
	q, _, err := h.recoveryCall(subject, now)
	switch {
	case err != nil:
		return recovery.Status{}, failed(method, err)
	case len(digests) == 0:
		return recovery.Status{}, failed(method, store.ErrNotFound)
	}
	st, err := readStatus(q.QueryRowContext(ctx, h.text(sqlkit.In(sheetByCode, len(digests))), listed([]any{subject}, digests)...))
	if err != nil {
		return recovery.Status{}, failed(method, err)
	}
	return st, nil
}

// Spend marks the unused code of the sheet that is among digests used at now, and
// returns the sheet with what is left of it, else [store.ErrNotFound].
func (s *RecoveryStore) Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	const method = "RecoveryStore.Spend"
	h := s.handle()
	_, at, err := h.recoveryCall(subject, now)
	switch {
	case err != nil:
		return recovery.Status{}, failed(method, err)
	case len(digests) == 0:
		return recovery.Status{}, failed(method, store.ErrNotFound)
	}
	var st recovery.Status
	if err = h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		var createdAt, left sqlkit.Integer
		err = q.QueryRowContext(ctx, h.text(lockSheet), subject).Scan(&st.SheetID, &createdAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return store.ErrNotFound
		case err != nil:
			return err
		}
		st.CreatedAt = sqlkit.Time(int64(createdAt))
		err = sqlkit.ChangeOne(ctx, q, store.ErrNotFound, h.text(sqlkit.In(useCode, len(digests))), listed([]any{at, subject}, digests)...)
		if err != nil {
			return err
		}
		err = q.QueryRowContext(ctx, h.text(unusedCodes), subject).Scan(&left)
		if err != nil {
			return err
		}
		st.Remaining, err = readCount(left)
		return err
	}); err != nil {
		return recovery.Status{}, failed(method, err)
	}
	return st, nil
}

// Delete removes the sheet and its codes. A subject without a sheet is no error.
func (s *RecoveryStore) Delete(ctx context.Context, subject string, now time.Time) error {
	const method = "RecoveryStore.Delete"
	h := s.handle()
	if _, _, err := h.recoveryCall(subject, now); err != nil {
		return failed(method, err)
	}
	if err := h.locked(ctx, subject, func(ctx context.Context, q DBTX) (err error) {
		for _, statement := range []sqlkit.Query{lockSheet, deleteCodes, deleteSheet} {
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

// recoveryCall checks what every method but Status is given. It returns where a single
// statement runs, and now.
func (h Handle) recoveryCall(subject string, now time.Time) (DBTX, int64, error) {
	q, err := h.ready()
	if err != nil {
		return nil, 0, err
	}
	at, err := instantOf("now", now)
	if err != nil {
		return nil, 0, err
	}
	return q, at, sqlkit.CheckSubject(subject)
}

func readStatus(row *sql.Row) (recovery.Status, error) {
	var st recovery.Status
	var createdAt, left sqlkit.Integer
	err := row.Scan(&st.SheetID, &createdAt, &left)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return recovery.Status{}, store.ErrNotFound
	case err != nil:
		return recovery.Status{}, err
	}
	st.CreatedAt = sqlkit.Time(int64(createdAt))
	if st.Remaining, err = readCount(left); err != nil {
		return recovery.Status{}, err
	}
	return st, nil
}
