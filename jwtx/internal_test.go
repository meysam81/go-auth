package jwtx

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// signingInput is BASE64URL(header) "." BASE64URL(payload) of RFC 7515 section 5.1.
func signingInput(header string, payload []byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload))
}

// onlyKey is the key of a set that holds one.
func onlyKey(t *testing.T, k Key) key {
	t.Helper()
	set, err := NewKeySet(k)
	if err != nil {
		t.Fatal(err)
	}
	return set.load().byID[k.ID]
}

// checksOnly wants the published signature accepted, and refused with any bit of
// it or of the input flipped.
func checksOnly(t *testing.T, k key, input, sig []byte) {
	t.Helper()
	if !k.check(input, sig) {
		t.Fatal("the published signature is refused")
	}
	for _, b := range [][]byte{input, sig} {
		for i := range len(b) * 8 {
			b[i/8] ^= 1 << (i % 8)
			if k.check(input, sig) {
				t.Errorf("accepted with bit %d of %d bytes flipped", i, len(b))
			}
			b[i/8] ^= 1 << (i % 8)
		}
	}
}

func TestVector_RFC7515_A2_RS256(t *testing.T) {
	t.Parallel()

	n := func(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
	private := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n(vectorA2N), E: 65537},
		D:         n(vectorA2D), Primes: []*big.Int{n(vectorA2P), n(vectorA2Q)},
	}
	k := onlyKey(t, Key{ID: "k1", Algorithm: RS256, State: keyring.Active, Signer: private, Public: &private.PublicKey})
	input := signingInput(`{"alg":"RS256"}`, vectorPayload)
	// PKCS #1 v1.5 is deterministic, so the signature is a known answer too.
	if sig, err := k.sign(input); err != nil || !bytes.Equal(sig, vectorA2Signature) {
		t.Errorf("sign = %x, %v; want the published signature", sig, err)
	}
	checksOnly(t, k, input, bytes.Clone(vectorA2Signature))
}

func vectorA3Key(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, vectorA3X, vectorA3Y))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestVector_RFC7515_A3_ES256(t *testing.T) {
	t.Parallel()

	k := onlyKey(t, Key{ID: "k1", Algorithm: ES256, State: keyring.VerifyOnly, Public: vectorA3Key(t)})
	input, sig := signingInput(`{"alg":"ES256"}`, vectorPayload), bytes.Clone(vectorA3Signature)
	checksOnly(t, k, input, sig)
	if k.check(input, append(bytes.Clone(sig[32:]), sig[:32]...)) {
		t.Error("accepted with R and S swapped")
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
	if err != nil {
		t.Fatal(err)
	}
	if k.check(input, der) {
		t.Error("accepted as DER")
	}
}

func TestVector_RFC8037_A4_EdDSA(t *testing.T) {
	t.Parallel()

	private := ed25519.NewKeyFromSeed(vectorEdSeed)
	k := onlyKey(t, Key{ID: "k1", Algorithm: EdDSA, State: keyring.Active, Signer: private, Public: ed25519.PublicKey(vectorEdPublic)})
	input := signingInput(`{"alg":"EdDSA"}`, []byte("Example of Ed25519 signing"))
	if sig, err := k.sign(input); err != nil || !bytes.Equal(sig, vectorEdSignature) {
		t.Errorf("sign = %x, %v; want the published signature", sig, err)
	}
	checksOnly(t, k, input, bytes.Clone(vectorEdSignature))
}

// answers is a signer that gives one fixed answer for a real public key.
type answers struct {
	public crypto.PublicKey
	sig    []byte
}

func (a answers) Public() crypto.PublicKey { return a.public }

func (a answers) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return a.sig, nil }

// A verify-only key keeps no signer: no later change to the choice of the
// signing key can make a retired or a not yet promoted key sign.
func TestNewKeySet_VerifyOnlyKeyKeepsNoSigner(t *testing.T) {
	t.Parallel()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own := onlyKey(t, Key{ID: "k1", Algorithm: ES256, State: keyring.VerifyOnly, Signer: private, Public: &private.PublicKey})
	if k, ok := own.(asymmetric); !ok || k.signer != nil {
		t.Errorf("the verify-only key is a %T; want an asymmetric key without a signer", own)
	}
}

// RFC 7518 section 3.4: R and S are 32 bytes each, zeros on the left included.
func TestECDSASignature_FixedWidth(t *testing.T) {
	t.Parallel()

	public := vectorA3Key(t)
	sign := func(t *testing.T, der []byte) ([]byte, error) {
		t.Helper()
		return onlyKey(t, Key{ID: "k1", Algorithm: ES256, State: keyring.Active, Signer: answers{public, der}, Public: public}).sign([]byte("input"))
	}
	one, two := big.NewInt(1), big.NewInt(2)
	largest := new(big.Int).Sub(new(big.Int).Lsh(one, 256), one)
	der := func(r, s *big.Int) []byte {
		b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, half := range []struct{ r, s *big.Int }{{one, two}, {largest, one}, {one, largest}} {
		want := append(half.r.FillBytes(make([]byte, 32)), half.s.FillBytes(make([]byte, 32))...)
		if sig, err := sign(t, der(half.r, half.s)); err != nil || !bytes.Equal(sig, want) {
			t.Errorf("sign = %x, %v; want %x", sig, err, want)
		}
	}
	good, wide := der(one, two), new(big.Int).Lsh(one, 256)
	for name, answer := range map[string][]byte{
		"bytes after":   append(bytes.Clone(good), 0),
		"zero r":        der(new(big.Int), one),
		"zero s":        der(one, new(big.Int)),
		"negative r":    der(big.NewInt(-1), one),
		"negative s":    der(one, big.NewInt(-1)),
		"r of 33 bytes": der(wide, one),
		"s of 33 bytes": der(one, wide),
		"empty":         nil,
		"truncated":     good[:len(good)-1],
		"fixed width":   make([]byte, 64),
	} {
		if sig, err := sign(t, answer); err == nil || sig != nil {
			t.Errorf("%s: sign = %x, %v; want an error", name, sig, err)
		}
	}
}
