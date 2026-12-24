package jwtx

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

const idSize = 16

var errZeroNow = errors.New("jwtx: now is zero, and a zero instant is before every expiry")

// Issuer signs the tokens of one family. It is safe for concurrent use.
//
// A nil or zero Issuer returns an error.
type Issuer[T any] struct{ settings settings }

// NewIssuer validates cfg and refuses a key set with no signing key.
//
// It returns an error for a missing or out-of-bounds field, for ring keys made
// for another family, and for a T that is not a struct, has a field named like a
// reserved claim in any letter case, or has one with the json option "embed" and
// no name, which versions of Go write differently.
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

// Issue signs c. It returns the claims as written, which are those Verify reads:
// what encoding/json leaves out of Custom, or changes in it, is left out or
// changed here too.
//
// It refuses, with an error that is not [ErrInvalidToken]: an empty subject; an
// ExpiresAt that is not after now, later than now + Lifetime, or in the same
// whole second as now; a claim that is not valid UTF-8; a Custom that does not
// encode to one JSON object, encodes to one with a reserved name, or does not
// decode again; a token longer than the 8192 bytes a verifier accepts; a signer
// that fails, or answers with what has not the form of a signature; and a zero
// now, because a zero instant is before every expiry.
//
// It does not compare NotBefore with the expiry: when it is twice the leeway or
// more after it, the token is signed and no verifier ever accepts it.
func (i *Issuer[T]) Issue(c Claims[T], now time.Time) (keyring.Secret, Claims[T], error) {
	token, written, err := i.issue(c, now)
	if err != nil {
		return keyring.Secret{}, Claims[T]{}, err
	}
	return keyring.NewSecret(token), written, nil
}

func (i *Issuer[T]) issue(c Claims[T], now time.Time) (string, Claims[T], error) {
	var none Claims[T]
	if i == nil || i.settings.keys.load() == nil {
		return "", none, errors.New("jwtx: a nil or zero issuer issues nothing")
	}
	if now.IsZero() {
		return "", none, errZeroNow
	}
	p, err := i.settings.newPayload(&payload{
		Subject: c.Subject, ID: c.ID, SessionID: c.SessionID,
		NotBefore: numericDate(c.NotBefore), AuthTime: numericDate(c.AuthTime),
		// An empty list is not written, so it is not returned either.
		Methods: append([]amr.Method(nil), c.Methods...),
	}, c.ExpiresAt, now)
	if err != nil {
		return "", none, err
	}
	body, err := encode(p, c.Custom)
	if err != nil {
		return "", none, err
	}
	// A copy, because an UnmarshalJSON method of T may write into its argument,
	// and body is what gets signed.
	custom, err := decode[T](bytes.Clone(body))
	if err != nil {
		return "", none, fmt.Errorf("jwtx: the custom claims do not decode again: %w", err)
	}
	token, err := i.settings.sign(body)
	if err != nil {
		return "", none, err
	}
	return token, claimsOf(p, custom), nil
}

func claimsOf[T any](p *payload, custom T) Claims[T] {
	return Claims[T]{
		Subject: p.Subject, ID: p.ID, SessionID: p.SessionID,
		IssuedAt: instant(&p.IssuedAt), ExpiresAt: instant(&p.ExpiresAt),
		NotBefore: instant(p.NotBefore), AuthTime: instant(p.AuthTime),
		Methods: p.Methods, Custom: custom,
	}
}

// newPayload completes p and refuses the reserved claims no verifier accepts,
// except a NotBefore too far after the expiry; see [Issuer.Issue].
func (s *settings) newPayload(p *payload, expires, now time.Time) (*payload, error) {
	if p.Subject == "" {
		return nil, errors.New("jwtx: a subject is required")
	}
	texts := []string{p.Subject, p.ID, p.SessionID}
	for _, m := range p.Methods {
		texts = append(texts, string(m))
	}
	for _, t := range texts {
		// encoding/json would write U+FFFD, and so sign another identity.
		if !utf8.ValidString(t) {
			return nil, errors.New("jwtx: the subject, id, session id and methods are valid UTF-8")
		}
	}
	last := now.Add(s.lifetime)
	if expires.IsZero() {
		expires = last
	}
	if !expires.After(now) || expires.After(last) {
		return nil, fmt.Errorf("jwtx: an expiry is after now and at most %v later", s.lifetime)
	}
	p.IssuedAt, p.ExpiresAt = now.Unix(), expires.Unix()
	if p.ExpiresAt <= p.IssuedAt {
		return nil, errors.New("jwtx: the expiry is in the same second as now, and a token holds whole seconds")
	}
	if p.ID == "" {
		p.ID = newID()
	}
	p.Issuer, p.Audience, p.Version = s.issuer, s.audience, formatVersion
	return p, nil
}

// newID never fails: crypto/rand.Read crashes the program rather than return
// bytes that are not random.
func newID() string {
	id := make([]byte, idSize)
	rand.Read(id)
	return base64.RawURLEncoding.EncodeToString(id)
}

// encode writes the reserved claims and then the members of custom.
func encode(p *payload, custom any) ([]byte, error) {
	own, ownErr := json.Marshal(p)
	family, customErr := json.Marshal(custom)
	if err := errors.Join(ownErr, customErr); err != nil {
		return nil, fmt.Errorf("jwtx: encode the claims: %w", err)
	}
	names, err := members(family, math.MaxInt)
	if err != nil {
		return nil, fmt.Errorf("jwtx: the custom claims are %w", err)
	}
	for name := range names {
		if reserved(name) {
			return nil, fmt.Errorf("jwtx: the custom claims write the reserved claim %q", name)
		}
	}
	if len(names) == 0 {
		return own, nil
	}
	own[len(own)-1] = ','
	return append(own, family[1:]...), nil
}

// sign writes the compact form under the active key.
func (s *settings) sign(body []byte) (string, error) {
	set := s.keys.load()
	k := set.byID[set.active]
	// No part of the header needs escaping: each has a grammar without quotes.
	header := `{"alg":"` + k.algorithm() + `","kid":"` + set.active + `","typ":"` + s.typ + `"}`
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := k.sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("jwtx: sign with key %q: %w", set.active, err)
	}
	token := input + "." + base64.RawURLEncoding.EncodeToString(sig)
	if len(token) > maxTokenSize {
		return "", fmt.Errorf("jwtx: the token has %d bytes, and a verifier accepts %d", len(token), maxTokenSize)
	}
	return token, nil
}
