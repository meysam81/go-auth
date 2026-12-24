package jwtx

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"reflect"

	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	maxNameLen = 32 // of a key id and of a family
	minRSABits = 2048
	fieldSize  = 32 // bytes of one half of an ES256 signature
)

// Algorithm paired with a key at construction; "none" does not exist.
type Algorithm uint8

const (
	// AlgorithmUnset is the zero value and is refused.
	AlgorithmUnset Algorithm = iota
	// HS256 is HMAC with SHA-256. Only [RingKeys] makes keys for it.
	HS256
	// ES256 is ECDSA on P-256 with SHA-256.
	ES256
	// EdDSA is Ed25519.
	EdDSA
	// RS256 is RSASSA-PKCS1-v1_5 with SHA-256.
	RS256
)

// Key is one asymmetric key under its kid.
//
// Do not print a Key: it shows whatever its Signer shows.
type Key struct {
	// ID is required: 1 to 32 of letters, digits, '.', '_', '-'. Every token
	// carries it, so it is not a secret.
	ID string
	// Algorithm is required and is not HS256.
	Algorithm Algorithm
	// State is required.
	State keyring.State
	// Signer is required when State is Active. A verify-only key never signs,
	// with or without one.
	Signer crypto.Signer
	// Public is required: an *ecdsa.PublicKey, an ed25519.PublicKey or an
	// *rsa.PublicKey.
	Public crypto.PublicKey
}

// KeySet is an immutable set of verification keys with at most one signing key.
//
// A nil or zero KeySet holds no key, and every constructor refuses it.
type KeySet struct {
	// The keys are behind a closure: neither fmt nor a dumper that walks by
	// reflection can follow what a function captured.
	state func() *keyTable
}

type keyTable struct {
	family string // the only family a ring set serves, "" for any
	active string // "" when nothing may sign
	byID   map[string]key
}

// key signs and checks the signing input of one algorithm.
type key interface {
	algorithm() string // the exact value of the alg header
	sign(input []byte) ([]byte, error)
	check(input, sig []byte) bool
}

// load returns nil for a nil or zero set.
func (s *KeySet) load() *keyTable {
	if s == nil || s.state == nil {
		return nil
	}
	return s.state()
}

func newKeySet(k *keyTable) *KeySet { return &KeySet{state: func() *keyTable { return k }} }

// NewKeySet copies the public keys and refuses a set that could verify under the
// wrong key.
//
// It returns an error, and no set, for no key; an id outside its grammar or used
// twice; two Active keys; an Active key without a Signer; a key whose type does
// not fit its algorithm; an RSA key under 2048 bits; an ECDSA key that is not a
// point on P-256; an Ed25519 public key that is not 32 bytes; and a Signer whose
// public key is not Public. A set without an Active key only verifies.
func NewKeySet(keys ...Key) (*KeySet, error) {
	if len(keys) == 0 {
		return nil, errors.New("jwtx: a key set needs at least one key")
	}
	set := &keyTable{byID: make(map[string]key, len(keys))}
	for i := range keys {
		k := &keys[i]
		// An id this long is likely a secret in the wrong field: count it, never print it.
		if len(k.ID) > maxNameLen {
			return nil, fmt.Errorf("jwtx: a key id of %d bytes is over %d", len(k.ID), maxNameLen)
		}
		checked, err := newAsymmetric(k)
		if err != nil {
			return nil, fmt.Errorf("jwtx: key %q: %w", k.ID, err)
		}
		if _, taken := set.byID[k.ID]; taken {
			return nil, fmt.Errorf("jwtx: key id %q is used twice", k.ID)
		}
		set.byID[k.ID] = checked
		if k.State != keyring.Active {
			continue
		}
		if set.active != "" {
			return nil, fmt.Errorf("jwtx: keys %q and %q are both active; a set signs with one", set.active, k.ID)
		}
		set.active = k.ID
	}
	return newKeySet(set), nil
}

// RingKeys is HS256 under the subkey "jwtx.<family>" of each ring key, kid equal
// to the ring key id. No raw key leaves the ring.
//
// The set serves that one family: the constructors refuse it for another. It
// returns an error, and no set, for a nil or zero ring and for a family outside
// the grammar of [Config].
func RingKeys(ring *keyring.Ring, family string) (*KeySet, error) {
	if !validFamily(family) {
		return nil, errFamily
	}
	purpose := keyring.Purpose("jwtx." + family)
	// The ring names its keys in the digests it makes.
	digests, err := ring.Candidates(purpose, []byte("key ids"))
	if err != nil {
		return nil, fmt.Errorf("jwtx: ring keys: %w", err)
	}
	set := &keyTable{family: family, active: ring.ActiveID(), byID: make(map[string]key, len(digests))}
	for _, d := range digests {
		id, _ := d.KeyID()
		set.byID[id] = ringKey{ring: ring, purpose: purpose, id: id}
	}
	return newKeySet(set), nil
}

var errFamily = fmt.Errorf("jwtx: a family is 1 to %d of a-z, 0-9, '.', '-'", maxNameLen)

func validFamily(family string) bool {
	if family == "" || len(family) > maxNameLen {
		return false
	}
	for i := range len(family) {
		if c := family[i]; !lowerAlnum(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func validID(id string) bool {
	if id == "" {
		return false
	}
	for i := range len(id) {
		if c := id[i]; !lowerAlnum(c) && (c < 'A' || c > 'Z') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func lowerAlnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// ringKey is one key of a ring under the subkey of a family.
type ringKey struct {
	ring    *keyring.Ring
	purpose keyring.Purpose
	id      string
}

func (k ringKey) algorithm() string { return "HS256" }

// sign is only called on the active key, the one a ring makes digests with.
func (k ringKey) sign(input []byte) ([]byte, error) {
	d, err := k.ring.Digest(k.purpose, input)
	return d.Tag(), err
}

func (k ringKey) check(input, sig []byte) bool {
	return k.ring.VerifyTag(k.purpose, k.id, input, sig)
}

// public is a verification key whose type is its algorithm.
type public interface {
	algorithm() string
	check(input, sig []byte) bool
	// message is what a crypto.Signer is given for input, and how it is told.
	message(input []byte) ([]byte, crypto.SignerOpts)
	// encode turns the answer of a crypto.Signer into the signature of a token.
	encode(sig []byte) ([]byte, error)
	Equal(crypto.PublicKey) bool
}

type asymmetric struct {
	public
	signer crypto.Signer // nil on a key that only verifies
}

func (k asymmetric) sign(input []byte) ([]byte, error) {
	message, opts := k.message(input)
	sig, err := k.signer.Sign(rand.Reader, message, opts)
	if err != nil {
		return nil, err
	}
	return k.encode(sig)
}

// newAsymmetric checks what one key can break alone.
func newAsymmetric(k *Key) (key, error) {
	if !validID(k.ID) {
		return nil, fmt.Errorf("the id is not 1 to %d of letters, digits, '.', '_', '-'", maxNameLen)
	}
	if k.State != keyring.Active && k.State != keyring.VerifyOnly {
		return nil, errors.New("the state is neither Active nor VerifyOnly")
	}
	if k.State == keyring.Active && k.Signer == nil {
		return nil, errors.New("an active key needs a signer")
	}
	own, err := newPublic(k.Algorithm, k.Public)
	if err != nil {
		return nil, err
	}
	if k.Signer == nil {
		return asymmetric{public: own}, nil
	}
	if !usable(k.Signer) {
		return nil, errors.New("the signer holds no key")
	}
	signs := k.Signer.Public()
	if _, err := newPublic(k.Algorithm, signs); err != nil || !own.Equal(signs) {
		return nil, errors.New("the signer's public key is not Public")
	}
	if k.State != keyring.Active {
		return asymmetric{public: own}, nil
	}
	return asymmetric{public: own, signer: k.Signer}, nil
}

// usable is false for a signer whose Public method would panic: a nil pointer
// inside the interface and an Ed25519 key of the wrong length.
func usable(s crypto.Signer) bool {
	if k, ok := s.(ed25519.PrivateKey); ok {
		return len(k) == ed25519.PrivateKeySize
	}
	v := reflect.ValueOf(s)
	return v.Kind() != reflect.Pointer || !v.IsNil()
}

// newPublic copies a public key into the type of its algorithm.
func newPublic(alg Algorithm, given crypto.PublicKey) (public, error) {
	switch alg {
	case ES256:
		return newES256(given)
	case EdDSA:
		return newEdDSA(given)
	case RS256:
		return newRS256(given)
	case HS256:
		return nil, errors.New("HS256 keys come from RingKeys only")
	default:
		return nil, fmt.Errorf("algorithm %d is not ES256, EdDSA or RS256", alg)
	}
}

type es256 struct{ *ecdsa.PublicKey }

func newES256(given crypto.PublicKey) (public, error) {
	k, ok := given.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ES256 needs an *ecdsa.PublicKey, not %T", given)
	}
	// Bytes and Equal panic on a nil coordinate, so it is refused first.
	if k == nil || k.X == nil || k.Y == nil { //nolint:staticcheck // SA1019: read, never changed
		return nil, errors.New("ES256 needs a public key on P-256")
	}
	// Bytes refuses a point off its own curve, and the parser one of another curve.
	point, bytesErr := k.Bytes()
	own, parseErr := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if errors.Join(bytesErr, parseErr) != nil {
		return nil, errors.New("the public key is not a point on P-256")
	}
	return es256{own}, nil
}

func (k es256) algorithm() string { return "ES256" }

func (k es256) message(input []byte) ([]byte, crypto.SignerOpts) { return digest(input) }

// encode turns the ASN.1 answer of a signer into the fixed-width R || S of
// RFC 7518 section 3.4.
func (k es256) encode(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) > 0 {
		return nil, errors.New("the signer's answer is not one ASN.1 ECDSA signature")
	}
	out := make([]byte, 2*fieldSize)
	for i, half := range []*big.Int{sig.R, sig.S} {
		if half.Sign() <= 0 || half.BitLen() > 8*fieldSize {
			return nil, errors.New("the signer's answer holds an integer that is no part of a P-256 signature")
		}
		half.FillBytes(out[i*fieldSize : (i+1)*fieldSize])
	}
	return out, nil
}

func (k es256) check(input, sig []byte) bool {
	if len(sig) != 2*fieldSize {
		return false
	}
	sum := sha256.Sum256(input)
	r, s := new(big.Int).SetBytes(sig[:fieldSize]), new(big.Int).SetBytes(sig[fieldSize:])
	return ecdsa.Verify(k.PublicKey, sum[:], r, s)
}

type eddsa struct{ ed25519.PublicKey }

func newEdDSA(given crypto.PublicKey) (public, error) {
	k, ok := given.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("EdDSA needs an ed25519.PublicKey, not %T", given)
	}
	// ed25519.Verify panics on any other length.
	if len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("an Ed25519 public key has %d bytes, not %d", ed25519.PublicKeySize, len(k))
	}
	return eddsa{append(ed25519.PublicKey(nil), k...)}, nil
}

func (k eddsa) algorithm() string { return "EdDSA" }

func (k eddsa) message(input []byte) ([]byte, crypto.SignerOpts) { return input, crypto.Hash(0) }

func (k eddsa) encode(sig []byte) ([]byte, error) { return sig, nil }

func (k eddsa) check(input, sig []byte) bool { return ed25519.Verify(k.PublicKey, input, sig) }

type rs256 struct{ *rsa.PublicKey }

func newRS256(given crypto.PublicKey) (public, error) {
	k, ok := given.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("RS256 needs an *rsa.PublicKey, not %T", given)
	}
	if k == nil || k.N == nil || k.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("RS256 needs a modulus of at least %d bits", minRSABits)
	}
	return rs256{&rsa.PublicKey{N: new(big.Int).Set(k.N), E: k.E}}, nil
}

func (k rs256) algorithm() string { return "RS256" }

func (k rs256) message(input []byte) ([]byte, crypto.SignerOpts) { return digest(input) }

func (k rs256) encode(sig []byte) ([]byte, error) { return sig, nil }

func (k rs256) check(input, sig []byte) bool {
	sum := sha256.Sum256(input)
	return rsa.VerifyPKCS1v15(k.PublicKey, crypto.SHA256, sum[:], sig) == nil
}

func digest(input []byte) ([]byte, crypto.SignerOpts) {
	sum := sha256.Sum256(input)
	return sum[:], crypto.SHA256
}
