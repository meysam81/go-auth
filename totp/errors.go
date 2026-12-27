package totp

import (
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

var (
	// ErrInvalidCode answers a wrong, replayed, malformed or unenrolled code
	// alike.
	ErrInvalidCode = verdicts.Register(errors.New("totp: invalid code"))
	// ErrLocked answers a secret with no attempt left. A caller reaches it only
	// after a first factor.
	ErrLocked = verdicts.Register(errors.New("totp: locked"))
)

// failure matches exactly one sentinel of this package and, when its event
// could not be recorded, the error that says so.
type failure struct{ sentinel, unrecorded error }

func fail(sentinel, unrecorded error) error { return &failure{sentinel, unrecorded} }

func (f *failure) Error() string {
	if f.unrecorded != nil {
		return f.sentinel.Error() + ": " + f.unrecorded.Error()
	}
	return f.sentinel.Error()
}

// Is reports whether target is the sentinel.
func (f *failure) Is(target error) bool { return target == f.sentinel }

func (f *failure) Unwrap() error { return f.unrecorded }

// broken reports a dependency that failed inside op. It is no answer about a
// code, and what it was asked to do may not have happened, so an error that
// carries a sentinel a caller acts on is kept as text only: a removal that
// failed must not read as one that stands.
func broken(op, what string, err error) error {
	for _, sentinel := range []error{ErrInvalidCode, ErrLocked, audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen} {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("totp: %s: %s: %s", op, what, fmt.Sprint(err))
		}
	}
	return fmt.Errorf("totp: %s: %s: %w", op, what, err)
}

// unlogged reports that op did its work and its event was lost. It matches
// audit.ErrNotRecorded.
func unlogged(op string, err error) error {
	return fmt.Errorf("totp: %s: log the event: %w", op, err)
}
