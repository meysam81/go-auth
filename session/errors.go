package session

import (
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

var (
	// ErrInvalidSession answers every refused Verify, VerifyFamily and Refresh.
	ErrInvalidSession = verdicts.Register(errors.New("session: invalid session"))
	// ErrRefused answers a mint, re-authentication or restamp that was not allowed.
	ErrRefused = verdicts.Register(errors.New("session: refused"))
	// ErrRetry means another request holds the step: retry shortly and keep the credential.
	ErrRetry = verdicts.Register(errors.New("session: retry"))
	// ErrConflict means SetAttrs lost a compare-and-set: read and try again.
	ErrConflict = verdicts.Register(errors.New("session: conflict"))
	// ErrPurged is what Store.Create returns for a purged subject.
	ErrPurged = verdicts.Register(errors.New("session: subject purged"))
)

// RefusedError matches ErrRefused and carries why, for the application to
// answer someone who has already proved a credential.
type RefusedError struct {
	Code   string       // Admission.Code
	Reason audit.Reason // not_active, not_admitted, factor_required, credential_changed, mint_raced or unknown
}

// Error returns the refusal with its reason, for logs only.
func (e *RefusedError) Error() string {
	text := "session: refused: " + string(e.Reason)
	if e.Code != "" {
		text += fmt.Sprintf(" (code %q)", e.Code)
	}
	return text
}

// Is reports whether target is ErrRefused.
func (e *RefusedError) Is(target error) bool { return target == ErrRefused } //nolint:errorlint // the identity of the sentinel

// invalid is every ErrInvalidSession failure.
type invalid struct{ reason audit.Reason }

// fail builds a failure that matches ErrInvalidSession and no other sentinel.
func fail(reason audit.Reason) error { return &invalid{reason: reason} }

func (e *invalid) Error() string { return "session: invalid session: " + string(e.reason) }

func (e *invalid) Is(target error) bool { return target == ErrInvalidSession } //nolint:errorlint // the identity of the sentinel

// errNoMatch is a stored record that is absent, or present and not the one
// presented. It never leaves the package.
var errNoMatch = errors.New("session: no match")

// infra builds an infrastructure failure, which matches no sentinel a caller acts
// on. A cause that carries one is kept as text only: a store or a callback that
// returns ErrInvalidSession signs nobody out. Any other cause stays reachable.
func infra(op string, cause error) error {
	for _, sentinel := range []error{
		ErrInvalidSession, ErrRefused, ErrRetry, ErrConflict, ErrPurged,
		audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen,
	} {
		if errors.Is(cause, sentinel) {
			return fmt.Errorf("session: %s: %s", op, fmt.Sprint(cause))
		}
	}
	return fmt.Errorf("session: %s: %w", op, cause)
}
