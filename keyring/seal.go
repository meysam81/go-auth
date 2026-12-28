package keyring

import (
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

const (
	nonceSize = chacha20poly1305.NonceSizeX
	overhead  = chacha20poly1305.Overhead
)

// ErrOpen is the one answer to a value that does not open.
//
// It answers an unknown key id, a malformed value, another version, purpose,
// owner or key, and a flipped bit alike. For a value the application read from
// its own store it is a configuration or integrity fault, never a wrong
// credential.
var ErrOpen = verdicts.Register(errors.New("keyring: cannot open"))

// Sealed is version, key id, nonce and XChaCha20-Poly1305 ciphertext in one value.
type Sealed []byte

func (s Sealed) split() (id string, body []byte, ok bool) {
	id, body, ok = parse(s)
	if !ok || len(body) < nonceSize+overhead {
		return "", nil, false
	}
	return id, body, true
}

// KeyID returns the key that sealed s, false when s is not a well-formed sealed value.
func (s Sealed) KeyID() (string, bool) {
	id, _, ok := s.split()
	return id, ok
}

// seal makes no check of its own: Ring.Seal has made them.
func (k *masterKey) seal(random io.Reader, p Purpose, aad, plaintext []byte) (Sealed, error) {
	subkey, err := k.subkey("seal", p)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(subkey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	out := append(header(k.id, nonceSize+len(plaintext)+overhead), nonce...)
	return aead.Seal(out, nonce, plaintext, k.authenticated(p, aad)), nil
}

// open makes no check of its own: Ring.Open has made them.
func (k *masterKey) open(p Purpose, aad, body []byte) ([]byte, error) {
	subkey, err := k.subkey("seal", p)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(subkey)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, body[:nonceSize], body[nonceSize:], k.authenticated(p, aad))
}

// authenticated is the associated data of a sealed value.
func (k *masterKey) authenticated(p Purpose, aad []byte) []byte {
	return Frame([]byte(p), []byte(k.id), aad)
}

// Seal encrypts plaintext under the active key. The purpose, the key id and aad
// are authenticated; aad names the owner of the value.
//
// It refuses an empty aad: a value sealed for no owner can be moved to any row.
// An empty plaintext is allowed.
func (r *Ring) Seal(p Purpose, aad, plaintext []byte) (Sealed, error) {
	state, err := r.ready(p)
	if err != nil {
		return nil, err
	}
	if len(aad) == 0 {
		return nil, errors.New("keyring: the associated data is empty; it must name the owner of the value")
	}
	return state.keys[0].seal(rand.Reader, p, aad, plaintext)
}

// Open reverses Seal. Every failure is ErrOpen.
func (r *Ring) Open(p Purpose, aad []byte, s Sealed) ([]byte, error) {
	state, err := r.ready(p)
	if err != nil || len(aad) == 0 {
		return nil, ErrOpen
	}
	id, body, ok := s.split()
	if !ok {
		return nil, ErrOpen
	}
	k := state.find(id)
	if k == nil {
		return nil, ErrOpen
	}
	plaintext, err := k.open(p, aad, body)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}
