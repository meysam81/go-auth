package webauthnstore

import (
	"context"
	"errors"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// maxHandle is the longest user handle WebAuthn allows, in bytes.
const maxHandle = 64

// HandleStore is a [webauthn.HandleStore].
type HandleStore struct{ base }

var _ webauthn.HandleStore = (*HandleStore)(nil)

// NewHandleStore returns a HandleStore on h.
func NewHandleStore(h sqlstore.Handle) (*HandleStore, error) {
	b, err := newBase("NewHandleStore", h)
	if err != nil {
		return nil, err
	}
	return &HandleStore{base: b}, nil
}

func (s *HandleStore) querier() (sqlstore.DBTX, error) {
	if s == nil {
		return (*base)(nil).querier()
	}
	return s.base.querier()
}

var (
	insertHandle    = sqlkit.Q(`INSERT INTO goauth_webauthn_handles (subject, handle) VALUES (?, ?) ON CONFLICT DO NOTHING`)
	handleBySubject = sqlkit.Q(`SELECT handle FROM goauth_webauthn_handles WHERE subject = ?`)
	handleHeld      = sqlkit.Q(`SELECT 1 FROM goauth_webauthn_handles WHERE handle = ?`)
	subjectByHandle = sqlkit.Q(`SELECT subject FROM goauth_webauthn_handles WHERE handle = ?`)
)

// Ensure returns the subject's handle and stores h first when it has none. When h is
// another subject's, it answers [store.ErrDuplicate] and stores nothing. It refuses
// an h that is empty or longer than 64 bytes.
func (s *HandleStore) Ensure(ctx context.Context, subject string, h []byte) ([]byte, error) {
	const method = "HandleStore.Ensure"
	if _, err := s.querier(); err != nil {
		return nil, wrap(method, err)
	}
	if err := sqlkit.CheckSubject(subject); err != nil {
		return nil, wrap(method, err)
	}
	if len(h) == 0 || len(h) > maxHandle {
		return nil, wrap(method, errors.New("a user handle is 1 to 64 bytes"))
	}
	var stored []byte
	err := s.locked(ctx, subject, func(ctx context.Context, q sqlstore.DBTX) error {
		if _, err := q.ExecContext(ctx, s.text(insertHandle), subject, h); err != nil {
			return err
		}
		found, err := sqlkit.ScanOne(q.QueryRowContext(ctx, s.text(handleBySubject), subject), &stored)
		if err != nil || found {
			return err
		}
		// The insert was refused and the subject has no handle, so h conflicted
		// with another subject's, or with a rule of the application's own.
		var one int
		held, err := sqlkit.ScanOne(q.QueryRowContext(ctx, s.text(handleHeld), h), &one)
		switch {
		case err != nil:
			return err
		case held:
			return store.ErrDuplicate
		}
		return errors.New("the handle was not stored, and no subject holds it")
	})
	if err != nil {
		return nil, wrap(method, err)
	}
	return stored, nil
}

// Subject returns the subject that holds the handle, compared byte for byte, else
// [store.ErrNotFound].
func (s *HandleStore) Subject(ctx context.Context, handle []byte) (string, error) {
	const method = "HandleStore.Subject"
	q, err := s.querier()
	if err != nil {
		return "", wrap(method, err)
	}
	var subject string
	found, err := sqlkit.ScanOne(q.QueryRowContext(ctx, s.text(subjectByHandle), handle), &subject)
	switch {
	case err != nil:
		return "", wrap(method, err)
	case !found:
		return "", wrap(method, store.ErrNotFound)
	}
	return subject, nil
}
