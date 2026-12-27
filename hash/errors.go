//nolint:misspell // Equalise is the published name of a method
package hash

import (
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

var (
	// ErrMismatch is every refusal of Verify and Equalise.
	ErrMismatch = verdicts.Register(errors.New("hash: mismatch"))
	// ErrRejected answers a password Check refuses.
	ErrRejected = verdicts.Register(errors.New("hash: password rejected"))
	// ErrUnsupported answers an import string of an unknown format or out-of-bounds parameters.
	ErrUnsupported = verdicts.Register(errors.New("hash: unsupported encoding"))
)

// failure matches one sentinel and carries the failed check for logs. The
// reason is constant text: it holds nothing of the password or the stored
// string.
type failure struct {
	sentinel error
	reason   string
}

// fail is the only way this package answers with [ErrMismatch] or
// [ErrUnsupported].
func fail(sentinel error, reason string) error {
	return &failure{sentinel: sentinel, reason: reason}
}

func (f *failure) Error() string { return f.sentinel.Error() + ": " + f.reason }

// Is reports whether target is the sentinel of the failure.
func (f *failure) Is(target error) bool { return target == f.sentinel }

// Rejection says why Check refused a password; the zero value names no reason.
type Rejection uint8

// The reasons of a [RejectedError].
const (
	RejectionUnset Rejection = iota
	TooShort
	TooLong
	ContainsNUL
	Blocklisted
)

// RejectedError carries the reason a person must be told; it matches ErrRejected.
type RejectedError struct {
	Reason   Rejection
	MinRunes int // the floor that was asked
	MaxBytes int
}

func (e *RejectedError) Error() string {
	reason := "no reason given"
	switch e.Reason {
	case TooShort:
		reason = fmt.Sprintf("shorter than %d characters", e.MinRunes)
	case TooLong:
		reason = fmt.Sprintf("longer than %d bytes", e.MaxBytes)
	case ContainsNUL:
		reason = "it holds a NUL byte"
	case Blocklisted:
		reason = "it is on the blocklist"
	case RejectionUnset:
	}
	return ErrRejected.Error() + ": " + reason
}

// Is reports whether target is [ErrRejected].
func (e *RejectedError) Is(target error) bool { return target == ErrRejected }
