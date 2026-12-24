package jwtx

import (
	"errors"
	"reflect"
)

// Issuer signs the tokens of one family. It is safe for concurrent use.
//
// A nil or zero Issuer returns an error.
type Issuer[T any] struct{ settings settings }

// NewIssuer validates cfg and refuses a key set with no signing key.
//
// It returns an error for a missing or out-of-bounds field, for ring keys made
// for another family, and for a T that is not a struct or has a field named like
// a reserved claim in any letter case.
func NewIssuer[T any](cfg Config) (*Issuer[T], error) {
	s, err := newSettings(cfg, reflect.TypeFor[T]())
	if err != nil {
		return nil, err
	}
	if s.keys.load().active == "" {
		return nil, errors.New("jwtx: the key set has no active key, and an issuer needs one")
	}
	return &Issuer[T]{settings: s}, nil
}
