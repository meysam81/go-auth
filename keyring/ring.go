package keyring

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	maxKeys     = 4
	maxIDLen    = 32
	minSecret   = 32
	minDistinct = 8
	maxPurpose  = 64
	subkeySize  = 32
)

// State of a key.
type State uint8

const (
	// StateUnset is the zero value; New refuses it.
	StateUnset State = iota
	// Active makes digests and seals. Exactly one key per ring is active.
	Active
	// VerifyOnly only verifies and opens.
	VerifyOnly
)

// Key is one master secret under a stable id.
type Key struct {
	// ID is required: 1 to 32 of letters, digits, '.', '_', '-'. It is stored in
	// every digest and sealed value and it is not a secret. An error of New quotes
	// it when it is under 32 bytes; see New.
	ID string
	// Secret is required: NewSecret over at least 32 bytes from a cryptographic
	// random source.
	Secret Secret
	// State is required.
	State State
}

// Ring holds one to four keys and is immutable and safe for concurrent use.
//
// A nil or zero Ring refuses everything: Digest, Candidates and Seal return an
// error, Verify and VerifyTag false, Open ErrOpen and ActiveID "".
type Ring struct {
	// The keys are behind a closure: neither fmt nor a dumper that walks by
	// reflection can follow what a function captured.
	state func() *ringState
}

// ringState holds the active key first, then the others in the order given.
type ringState struct{ keys []masterKey }

type masterKey struct {
	id     string
	active bool
	secret []byte
}

// New copies the keys and refuses a ring that could not rotate or protect anything.
//
// It returns an error, and no ring, for no key or more than four; a state other
// than Active or VerifyOnly; not exactly one Active key; an id outside its
// grammar or used twice; a secret under 32 bytes, used by two keys, or holding
// fewer than 8 distinct byte values. The last rule is a tripwire for a
// placeholder, not a measure of entropy. The error names the key id and the
// rule, never the secret. Of an id of 32 bytes or more, the length a secret has
// at least, it states the length only, because that may be a secret in the wrong
// field.
func New(keys ...Key) (*Ring, error) {
	if len(keys) == 0 || len(keys) > maxKeys {
		return nil, fmt.Errorf("keyring: a ring holds 1 to %d keys, not %d", maxKeys, len(keys))
	}
	checked := make([]masterKey, 0, len(keys))
	for _, k := range keys {
		next, err := newMasterKey(k)
		if err != nil {
			return nil, err
		}
		for i := range checked {
			if err := next.conflict(&checked[i]); err != nil {
				return nil, err
			}
		}
		if next.active {
			checked = slices.Insert(checked, 0, next)
		} else {
			checked = append(checked, next)
		}
	}
	if !checked[0].active {
		return nil, errors.New("keyring: no active key; a ring needs exactly one")
	}
	state := &ringState{keys: checked}
	return &Ring{state: func() *ringState { return state }}, nil
}

// inError is how an error names a key. An id as long as the shortest secret may
// be one in the wrong field: it is counted and never printed.
func inError(id string) string {
	if len(id) < minSecret {
		return strconv.Quote(id)
	}
	return fmt.Sprintf("of %d bytes", len(id))
}

// newMasterKey checks what one key can break alone.
func newMasterKey(k Key) (masterKey, error) {
	if len(k.ID) > maxIDLen {
		return masterKey{}, fmt.Errorf("keyring: a key id of %d bytes is over %d", len(k.ID), maxIDLen)
	}
	if !validID(k.ID) {
		return masterKey{}, fmt.Errorf("keyring: key id %s is not 1 to %d of letters, digits, '.', '_', '-'", inError(k.ID), maxIDLen)
	}
	if k.State != Active && k.State != VerifyOnly {
		return masterKey{}, fmt.Errorf("keyring: key id %s has a state that is neither Active nor VerifyOnly", inError(k.ID))
	}
	secret := []byte(k.Secret.Reveal())
	if len(secret) < minSecret {
		return masterKey{}, fmt.Errorf("keyring: the secret of key id %s is under %d bytes", inError(k.ID), minSecret)
	}
	distinct := make(map[byte]struct{}, minDistinct)
	for _, b := range secret {
		distinct[b] = struct{}{}
	}
	if len(distinct) < minDistinct {
		return masterKey{}, fmt.Errorf("keyring: the secret of key id %s has fewer than %d distinct byte values; it is not random", inError(k.ID), minDistinct)
	}
	return masterKey{id: k.ID, active: k.State == Active, secret: secret}, nil
}

// conflict checks what k can break beside an earlier key.
func (k *masterKey) conflict(earlier *masterKey) error {
	switch {
	case k.id == earlier.id:
		return fmt.Errorf("keyring: key id %s is used twice", inError(k.id))
	case k.active && earlier.active:
		return fmt.Errorf("keyring: key ids %s and %s are both active; a ring needs exactly one", inError(earlier.id), inError(k.id))
	case hmac.Equal(k.secret, earlier.secret):
		return fmt.Errorf("keyring: key ids %s and %s hold the same secret; a rotation between them would rotate nothing", inError(earlier.id), inError(k.id))
	default:
		return nil
	}
}

func validID(id string) bool {
	if id == "" || len(id) > maxIDLen {
		return false
	}
	for i := range len(id) {
		if c := id[i]; !lowerAlnum(c) && (c < 'A' || c > 'Z') && !punct(c) {
			return false
		}
	}
	return true
}

func lowerAlnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

func punct(c byte) bool { return c == '.' || c == '_' || c == '-' }

// load returns nil for a nil or zero ring.
func (r *Ring) load() *ringState {
	if r == nil || r.state == nil {
		return nil
	}
	return r.state()
}

// ActiveID returns the id of the active key.
func (r *Ring) ActiveID() string {
	state := r.load()
	if state == nil {
		return ""
	}
	return state.keys[0].id
}

// Format prints the key ids and states, never key material.
func (r Ring) Format(f fmt.State, verb rune) {
	var keys []string
	if state := r.load(); state != nil {
		for i := range state.keys {
			name := ":verify-only"
			if state.keys[i].active {
				name = ":active"
			}
			keys = append(keys, state.keys[i].id+name)
		}
	}
	write(f, "keyring.Ring["+strings.Join(keys, " ")+"]")
}

// Purpose names one use of the ring and selects its subkey: 1 to 64 lowercase
// letters, digits, '.', '-', '_', starting with a letter.
//
// Library purposes begin with a package name. An application begins its own with
// "app.", so the two never meet.
type Purpose string

func (p Purpose) valid() bool {
	if p == "" || len(p) > maxPurpose || p[0] < 'a' || p[0] > 'z' {
		return false
	}
	for i := range len(p) {
		if !lowerAlnum(p[i]) && !punct(p[i]) {
			return false
		}
	}
	return true
}

// ready returns the keys of a ring that may serve p.
func (r *Ring) ready(p Purpose) (*ringState, error) {
	state := r.load()
	if state == nil {
		return nil, errors.New("keyring: a nil or zero ring has no key")
	}
	if !p.valid() {
		return nil, fmt.Errorf("keyring: purpose %q is not 1 to %d of lowercase letters, digits, '.', '-', '_', starting with a letter", p, maxPurpose)
	}
	return state, nil
}

// find returns the key with that id, nil when the ring has none.
func (s *ringState) find(id string) *masterKey {
	for i := range s.keys {
		if s.keys[i].id == id {
			return &s.keys[i]
		}
	}
	return nil
}

// subkey derives the key of one use. A purpose holds no '/', so the info string
// reads one way.
func (k *masterKey) subkey(kind string, p Purpose) ([]byte, error) {
	return hkdf.Key(sha256.New, k.secret, nil, "go-auth/keyring/v1/"+kind+"/"+string(p), subkeySize)
}
