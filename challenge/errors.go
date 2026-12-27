package challenge

import (
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

var (
	// ErrInvalidChallenge answers a bad, stale, expired, consumed, unexpected or
	// exhausted challenge alike.
	ErrInvalidChallenge = verdicts.Register(errors.New("challenge: invalid challenge"))
	// ErrLocked is a full budget; reachable only after a first proof.
	ErrLocked = verdicts.Register(errors.New("challenge: locked"))
	// ErrProofRequired means the rule is not met: ask for the missing factor.
	ErrProofRequired = verdicts.Register(errors.New("challenge: proof required"))
)

// LockedError matches ErrLocked and says whose budget is full and until when.
type LockedError struct {
	Subject string
	Class   Class
	RetryAt time.Time
}

// Error names the class and the end of the window, not the subject.
func (e *LockedError) Error() string {
	return fmt.Sprintf("challenge: locked: the %s budget is full until %s", e.Class, e.RetryAt.UTC().Format(time.RFC3339Nano))
}

// Is reports whether target is ErrLocked.
func (e *LockedError) Is(target error) bool { return target == ErrLocked } //nolint:errorlint // the identity of the sentinel

// failure is every verification failure: one sentinel of this package, or the
// *LockedError that stands for one, and what kept its event from being recorded.
type failure struct{ sentinel, unrecorded error }

func fail(sentinel, unrecorded error) error {
	return &failure{sentinel: sentinel, unrecorded: unrecorded}
}

func (f *failure) Error() string {
	if f.unrecorded != nil {
		return f.sentinel.Error() + ": " + f.unrecorded.Error()
	}
	return f.sentinel.Error()
}

// Unwrap returns the sentinel, and beside it the lost event when there is one.
func (f *failure) Unwrap() []error {
	if f.unrecorded != nil {
		return []error{f.sentinel, f.unrecorded}
	}
	return []error{f.sentinel}
}

// infra builds an infrastructure failure, which matches no sentinel a caller acts
// on. A cause that carries one is kept as text only: a store that returns
// ErrInvalidChallenge has refused nobody. Any other cause stays reachable.
func infra(op string, cause error) error {
	for _, sentinel := range []error{
		ErrInvalidChallenge, ErrLocked, ErrProofRequired,
		audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen,
	} {
		if errors.Is(cause, sentinel) {
			return fmt.Errorf("challenge: %s: %s", op, fmt.Sprint(cause))
		}
	}
	return fmt.Errorf("challenge: %s: %w", op, cause)
}
