package oidcrp

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func benchVerify(b *testing.B, keys int) {
	b.Helper()
	held := make([]signingKey, 0, keys)
	var last *ecdsa.PrivateKey
	for range keys {
		k, err := ecdsa.GenerateKey(curveP256, rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		last = k
		held = append(held, signingKey{public: k.Public()})
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: last}, nil)
	if err != nil {
		b.Fatal(err)
	}
	jws, err := signer.Sign([]byte(`{"iss":"https://a.test","sub":"s","aud":"c"}`))
	if err != nil {
		b.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verified(b.Context(), raw, held, "ES256"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyIDToken(b *testing.B) { benchVerify(b, 1) }

// The most one reading of a key set can cost: a token without a kid, signed by the last
// of the keys that are tried.
func BenchmarkKeys_MostWithoutKeyID(b *testing.B) { benchVerify(b, maxTried) }
