package token

import (
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// ErrInvalidToken answers every refused token alike.
var ErrInvalidToken = verdicts.Register(errors.New("token: invalid token"))

// failure matches ErrInvalidToken and carries a reason for logs only.
type failure struct{ reason string }

func fail(reason string) error { return &failure{reason: reason} }

func (f *failure) Error() string { return ErrInvalidToken.Error() + ": " + f.reason }

// Is reports whether target is ErrInvalidToken.
func (f *failure) Is(target error) bool { return target == ErrInvalidToken }

// broken reports a dependency that failed inside op. It is no answer about a
// token, and what it was asked to do may not have happened, so an error that
// carries a sentinel a caller acts on is kept as text only: a revocation that
// failed must not read as one that stands.
func broken(op string, err error) error {
	for _, sentinel := range []error{ErrInvalidToken, audit.ErrNotRecorded, store.ErrDuplicate, keyring.ErrOpen} {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("token: %s: %s", op, fmt.Sprint(err))
		}
	}
	return fmt.Errorf("token: %s: %w", op, err)
}

// unlogged reports that op did its work and its event was lost. It matches
// audit.ErrNotRecorded.
func unlogged(op string, err error) error {
	return fmt.Errorf("token: %s: log the event: %w", op, err)
}
