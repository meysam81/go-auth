package totp

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidCode answers a wrong, replayed, malformed or unenrolled code
	// alike.
	ErrInvalidCode = errors.New("totp: invalid code")
	// ErrLocked answers a secret with no attempt left. A caller reaches it only
	// after a first factor.
	ErrLocked = errors.New("totp: locked")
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
// code, so an error that carries a sentinel of this package is kept as text
// only.
func broken(op, what string, err error) error {
	if errors.Is(err, ErrInvalidCode) || errors.Is(err, ErrLocked) {
		return fmt.Errorf("totp: %s: %s: %s", op, what, fmt.Sprint(err))
	}
	return fmt.Errorf("totp: %s: %s: %w", op, what, err)
}
