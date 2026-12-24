package jwtx

import (
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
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

// Verify returns the claims of a token that passes every check, and
// [ErrInvalidToken] with zero claims for any other.
//
// The error text names the check that refused. It is for logs, never for a
// client. A zero now and a nil or zero verifier return an error that is not
// ErrInvalidToken.
func (v *Verifier[T]) Verify(token keyring.Secret, now time.Time) (Claims[T], error) {
	var none, c Claims[T]
	if v == nil || v.settings.keys.load() == nil {
		return none, errors.New("jwtx: a nil or zero verifier verifies nothing")
	}
	if now.IsZero() {
		return none, errZeroNow
	}
	body, err := v.settings.authenticate(token.Reveal())
	if err != nil {
		return none, err
	}
	names, err := members(body)
	if err != nil {
		return none, fail("payload")
	}
	p, err := v.settings.readPayload(names, now)
	if err != nil {
		return none, err
	}
	if err := json.Unmarshal(body, &c.Custom); err != nil {
		return none, fail("custom")
	}
	return claimsOf(&p, c.Custom), nil
}

// authenticate returns the payload of a token whose signature verifies under the
// key its kid names. The header chooses a key and nothing else: its algorithm
// and its type must be the ones configured.
func (s *settings) authenticate(token string) ([]byte, error) {
	parts, err := split(token)
	if err != nil {
		return nil, err
	}
	header, err := members(parts.header)
	alg, algOK := text(header["alg"])
	kid, kidOK := text(header["kid"])
	typ, typOK := text(header["typ"])
	if err != nil || len(header) != 3 || !algOK || !kidOK || !typOK {
		return nil, fail("header")
	}
	k, known := s.keys.load().byID[kid]
	switch {
	case !known:
		return nil, fail("kid")
	case alg != k.algorithm():
		return nil, fail("alg")
	case typ != s.typ:
		return nil, fail("typ")
	case !k.check(parts.input, parts.signature):
		return nil, fail("signature")
	}
	return parts.payload, nil
}
