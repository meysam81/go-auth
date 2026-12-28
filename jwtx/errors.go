package jwtx

import (
	"errors"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// ErrInvalidToken answers every refused token alike.
var ErrInvalidToken = verdicts.Register(errors.New("jwtx: invalid token"))

// failure matches ErrInvalidToken and carries the check that refused, for logs
// only. A reason is a fixed word: it never holds a part of the token.
type failure struct{ reason string }

func fail(reason string) error { return &failure{reason: reason} }

func (f *failure) Error() string { return ErrInvalidToken.Error() + ": " + f.reason }

// Is reports whether target is ErrInvalidToken.
func (f *failure) Is(target error) bool { return target == ErrInvalidToken }
