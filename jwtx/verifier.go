package jwtx

import (
	"reflect"
	"time"
)

// Verifier checks the tokens of one family. It is safe for concurrent use.
//
// A nil or zero Verifier returns an error.
type Verifier[T any] struct{ settings settings }

// NewVerifier validates cfg.
//
// It returns an error for what [NewIssuer] refuses, except that a key set with
// no signing key is enough to verify.
func NewVerifier[T any](cfg Config) (*Verifier[T], error) {
	s, err := newSettings(cfg, reflect.TypeFor[T]())
	if err != nil {
		return nil, err
	}
	return &Verifier[T]{settings: s}, nil
}

// MaxLifetime is the longest a token this verifier accepts can live: the
// configured Lifetime. The leeway comes on top of it. It is 0 for a nil or zero
// verifier, which accepts no token.
func (v *Verifier[T]) MaxLifetime() time.Duration {
	if v == nil {
		return 0
	}
	return v.settings.lifetime
}
