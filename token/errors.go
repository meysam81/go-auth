package token

import (
	"errors"
	"fmt"
)

// ErrInvalidToken answers every refused token alike.
var ErrInvalidToken = errors.New("token: invalid token")

// failure matches ErrInvalidToken and carries a reason for logs only.
type failure struct{ reason string }

func fail(reason string) error { return &failure{reason: reason} }

func (f *failure) Error() string { return ErrInvalidToken.Error() + ": " + f.reason }

// Is reports whether target is ErrInvalidToken.
func (f *failure) Is(target error) bool { return target == ErrInvalidToken }

// broken reports a dependency that failed inside op. It is no answer about a
// token, so an error that carries ErrInvalidToken is kept as text only.
func broken(op string, err error) error {
	if errors.Is(err, ErrInvalidToken) {
		return fmt.Errorf("token: %s: %s", op, fmt.Sprint(err))
	}
	return fmt.Errorf("token: %s: %w", op, err)
}
