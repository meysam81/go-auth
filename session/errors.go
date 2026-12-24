package session

import (
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/audit"
)

var (
	// ErrInvalidSession answers every refused Verify, VerifyFamily and Refresh.
	ErrInvalidSession = errors.New("session: invalid session")
	// ErrRefused answers a mint, re-authentication or restamp that was not allowed.
	ErrRefused = errors.New("session: refused")
	// ErrRetry means another request holds the step: retry shortly and keep the credential.
	ErrRetry = errors.New("session: retry")
	// ErrConflict means SetAttrs lost a compare-and-set: read and try again.
	ErrConflict = errors.New("session: conflict")
	// ErrPurged is what Store.Create returns for a purged subject.
	ErrPurged = errors.New("session: subject purged")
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
