package jwtx_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// accessClaims are the family's own claims, written beside the reserved ones.
type accessClaims struct {
	Role string `json:"role"`
}

func ExampleNewIssuer() {
	secret := make([]byte, 32) // an application reads it from its configuration
	rand.Read(secret)
	ring, err := keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		log.Fatal(err)
	}
	keys, err := jwtx.RingKeys(ring, "access")
	if err != nil {
		log.Fatal(err)
	}
	cfg := jwtx.Config{
		Family: "access", Issuer: "https://app.example", Audience: "api",
		Lifetime: 10 * time.Minute, Keys: keys, Leeway: 5 * time.Second,
	}
	issuer, err := jwtx.NewIssuer[accessClaims](cfg)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := jwtx.NewVerifier[accessClaims](cfg)
	if err != nil {
		log.Fatal(err)
	}

	now := time.Now()
	token, _, err := issuer.Issue(jwtx.Claims[accessClaims]{Subject: "user-1", Custom: accessClaims{Role: "admin"}}, now)
	if err != nil {
		log.Fatal(err)
	}
	claims, err := verifier.Verify(token, now)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(claims.Subject, claims.Custom.Role, claims.ExpiresAt.Sub(claims.IssuedAt))
	fmt.Println(token)
	// Output:
	// user-1 admin 10m0s
	// [redacted]
}

// A service that only verifies holds the public key and nothing to sign with.
func ExampleNewKeySet() {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signing, err := jwtx.NewKeySet(jwtx.Key{
		ID: "2026-01", Algorithm: jwtx.ES256, State: keyring.Active, Signer: private, Public: private.Public(),
	})
	if err != nil {
		log.Fatal(err)
	}
	verifying, err := jwtx.NewKeySet(jwtx.Key{
		ID: "2026-01", Algorithm: jwtx.ES256, State: keyring.VerifyOnly, Public: private.Public(),
	})
	if err != nil {
		log.Fatal(err)
	}

	cfg := jwtx.Config{Family: "download", Issuer: "https://app.example", Audience: "files", Lifetime: time.Minute, Keys: signing}
	issuer, err := jwtx.NewIssuer[struct{}](cfg)
	if err != nil {
		log.Fatal(err)
	}
	cfg.Keys = verifying
	verifier, err := jwtx.NewVerifier[struct{}](cfg)
	if err != nil {
		log.Fatal(err)
	}
	_, err = jwtx.NewIssuer[struct{}](cfg)
	fmt.Println(err)

	now := time.Now()
	token, _, err := issuer.Issue(jwtx.Claims[struct{}]{Subject: "report-7"}, now)
	if err != nil {
		log.Fatal(err)
	}
	claims, err := verifier.Verify(token, now)
	fmt.Println(claims.Subject, err)
	// Output:
	// jwtx: the key set has no active key, and an issuer needs one
	// report-7 <nil>
}

// A token for one audience is refused at another, with the one sentinel. The
// reason in the text is for logs.
func ExampleVerifier_Verify() {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	keys, err := jwtx.NewKeySet(jwtx.Key{ID: "k1", Algorithm: jwtx.EdDSA, State: keyring.Active, Signer: private, Public: private.Public()})
	if err != nil {
		log.Fatal(err)
	}
	cfg := jwtx.Config{Family: "access", Issuer: "https://app.example", Audience: "billing", Lifetime: time.Minute, Keys: keys}
	issuer, err := jwtx.NewIssuer[struct{}](cfg)
	if err != nil {
		log.Fatal(err)
	}
	cfg.Audience = "search"
	search, err := jwtx.NewVerifier[struct{}](cfg)
	if err != nil {
		log.Fatal(err)
	}

	now := time.Now()
	token, _, err := issuer.Issue(jwtx.Claims[struct{}]{Subject: "user-1"}, now)
	if err != nil {
		log.Fatal(err)
	}
	_, err = search.Verify(token, now)
	fmt.Println(errors.Is(err, jwtx.ErrInvalidToken))
	fmt.Println(err)
	// Output:
	// true
	// jwtx: invalid token: aud
}
