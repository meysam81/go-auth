package jwtx_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

func must[V any](v V, err error) V {
	if err != nil {
		panic(err)
	}
	return v
}

// Keys are made once per run. No test holds a literal one.
var (
	ecKeys = sync.OnceValue(func() [2]*ecdsa.PrivateKey {
		return [2]*ecdsa.PrivateKey{
			must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)),
			must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)),
		}
	})
	edKeys = sync.OnceValue(func() [2]ed25519.PrivateKey {
		return [2]ed25519.PrivateKey{
			ed25519.NewKeyFromSeed(randomBytes(ed25519.SeedSize)),
			ed25519.NewKeyFromSeed(randomBytes(ed25519.SeedSize)),
		}
	})
	rsaKeys = sync.OnceValue(func() [2]*rsa.PrivateKey {
		return [2]*rsa.PrivateKey{
			must(rsa.GenerateKey(rand.Reader, 2048)),
			must(rsa.GenerateKey(rand.Reader, 2048)),
		}
	})
	ringSecrets = sync.OnceValue(func() [2][]byte { return [2][]byte{randomBytes(32), randomBytes(32)} })
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// ringKey is the key number n under id.
func ringKey(id string, n int, state keyring.State) keyring.Key {
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(ringSecrets()[n])), State: state}
}

func mustRing(tb testing.TB, keys ...keyring.Key) *keyring.Ring {
	tb.Helper()
	r, err := keyring.New(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

func mustSet(tb testing.TB, keys ...jwtx.Key) *jwtx.KeySet {
	tb.Helper()
	s, err := jwtx.NewKeySet(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func mustRingKeys(tb testing.TB, ring *keyring.Ring, name string) *jwtx.KeySet {
	tb.Helper()
	s, err := jwtx.RingKeys(ring, name)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// active is a signing key of s under id.
func active(id string, alg jwtx.Algorithm, s crypto.Signer) jwtx.Key {
	return jwtx.Key{ID: id, Algorithm: alg, State: keyring.Active, Signer: s, Public: s.Public()}
}

// verifyOnly is the public half of s under id.
func verifyOnly(id string, alg jwtx.Algorithm, s crypto.Signer) jwtx.Key {
	return jwtx.Key{ID: id, Algorithm: alg, State: keyring.VerifyOnly, Public: s.Public()}
}
