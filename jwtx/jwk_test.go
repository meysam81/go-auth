package jwtx_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The examples of RFC 7517. The package takes Go keys and reads no JSON Web Key, so the
// tests put the keys together. Two examples are left out: the certificate of appendix B,
// since the package reads none, and the encrypted key of appendix C, which is JWE.

func number(b []byte) *big.Int { return new(big.Int).SetBytes(b) }

// The private keys of appendix A.2 sign under their published ids, and a set of the public
// keys of A.1 verifies: each is the pair of the other.
func TestVector_RFC7517_A1_A2(t *testing.T) {
	t.Parallel()
	publicEC := must(ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, jwkA1X, jwkA1Y)))
	publicRSA := &rsa.PublicKey{N: number(jwkA1N), E: 65537}
	// A.1 names the first one for encryption. The package has no such mark: what a key is
	// given to it for is up to the application.
	verifier := mustVerifier[custom](t, config(mustSet(
		t,
		jwtx.Key{ID: "1", Algorithm: jwtx.ES256, State: keyring.VerifyOnly, Public: publicEC},
		jwtx.Key{ID: "2011-04-29", Algorithm: jwtx.RS256, State: keyring.VerifyOnly, Public: publicRSA},
	)))
	private := &rsa.PrivateKey{PublicKey: *publicRSA, D: number(jwkA2D), Primes: []*big.Int{number(jwkA2P), number(jwkA2Q)}}
	if err := private.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []jwtx.Key{
		{ID: "1", Algorithm: jwtx.ES256, State: keyring.Active, Signer: must(ecdsa.ParseRawPrivateKey(elliptic.P256(), jwkA2ECD)), Public: publicEC},
		{ID: "2011-04-29", Algorithm: jwtx.RS256, State: keyring.Active, Signer: private, Public: publicRSA},
	} {
		signed := issuedBy(t, mustSet(t, k))
		if header, _, _ := segments(t, signed); !strings.Contains(string(header), `"kid":"`+k.ID+`"`) {
			t.Errorf("the header %s does not name the key %q", header, k.ID)
		}
		if _, err := verifier.Verify(keyring.NewSecret(signed), t0); err != nil {
			t.Errorf("the key %q: %v", k.ID, err)
		}
	}
}

func TestVector_RFC7517_B(t *testing.T) {
	t.Parallel()
	mustSet(t, jwtx.Key{ID: "1b94c", Algorithm: jwtx.RS256, State: keyring.VerifyOnly, Public: &rsa.PublicKey{N: number(jwkBN), E: 65537}})
}

// What the package refuses by design, and why.
func TestVector_RFC7517_Refused(t *testing.T) {
	t.Parallel()
	public := &rsa.PublicKey{N: number(jwkA1N), E: 65537}
	// An id goes into the header of every token and into errors, so it is short and plain.
	// The key of section 3 is that of RFC 7515 appendix A.3, which TestVector_RFC7515_A3_ES256
	// takes under another id.
	for id, reason := range map[string]string{
		"Public key used in JWS spec Appendix A.3 example": "a key id of 48 bytes is over 32",
		"juliet@capulet.lit": "the id is not 1 to 32 of letters, digits",
	} {
		refusedKeys(t, []jwtx.Key{{ID: id, Algorithm: jwtx.RS256, State: keyring.VerifyOnly, Public: public}}, reason)
	}
	// Whoever verifies with a symmetric key can sign with it. A set of asymmetric keys has no
	// place for one: it comes from a ring, which gives each family a subkey of its own.
	for _, symmetric := range [][]byte{jwkA3Wrap, jwkA3MAC} {
		refusedKeys(t, []jwtx.Key{{ID: "k1", Algorithm: jwtx.HS256, State: keyring.VerifyOnly, Public: symmetric}}, "HS256 keys come from RingKeys only")
	}
}
