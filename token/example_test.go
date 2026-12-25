package token_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/tokentest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// exampleManager stands for the constructor of an application. A real one reads
// the secret from its configuration and passes its own audit logger.
func exampleManager(purpose token.Purpose, prefix string) *token.Manager {
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		panic(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(master)), State: keyring.Active})
	if err != nil {
		panic(err)
	}
	m, err := token.New(token.Config{
		Ring:    ring,
		Audit:   audit.Discard(),
		Purpose: purpose,
		TTL:     30 * time.Minute,
		Older:   token.RevokeOlder,
		Prefix:  prefix,
	})
	if err != nil {
		panic(err)
	}
	return m
}

// A password reset: the link carries the token, and spending it works once.
func Example() {
	ctx, at := context.Background(), time.Now()
	resets := exampleManager("password-reset", "rst_")
	tokens := tokentest.NewMemoryStore() // your database in a real application

	issued, err := resets.Issue(ctx, tokens, token.IssueRequest{Subject: "account-17"}, at)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Mail a link with issued.Token.Reveal() in its fragment.

	grant, err := resets.Consume(ctx, tokens, issued.Token, at.Add(time.Minute))
	fmt.Println(grant.Subject, err)

	_, err = resets.Consume(ctx, tokens, issued.Token, at.Add(time.Minute))
	fmt.Println(errors.Is(err, token.ErrInvalidToken))
	// Output:
	// account-17 <nil>
	// true
}

// Check answers whether to show the form, and leaves the link usable.
func ExampleManager_Check() {
	ctx, at := context.Background(), time.Now()
	invitations := exampleManager("invitation", "inv_")
	tokens := tokentest.NewMemoryStore()

	issued, err := invitations.Issue(ctx, tokens, token.IssueRequest{Subject: "invitation-4", Binding: []byte("editors")}, at)
	if err != nil {
		fmt.Println(err)
		return
	}
	shown, err := invitations.Check(ctx, tokens, issued.Token, at)
	fmt.Println("show the form for", string(shown.Binding), err)

	accepted, err := invitations.Consume(ctx, tokens, issued.Token, at)
	fmt.Println("accepted", accepted.Subject, err)
	// Output:
	// show the form for editors <nil>
	// accepted invitation-4 <nil>
}

// Import moves in a secret that the application issued before it used this
// package, and still holds in plaintext. A second run changes nothing.
func ExampleManager_Import() {
	ctx, at := context.Background(), time.Now()
	resets := exampleManager("password-reset", "") // the older secrets carry no prefix
	tokens := tokentest.NewMemoryStore()

	older := make([]byte, 32)
	if _, err := rand.Read(older); err != nil {
		fmt.Println(err)
		return
	}
	req := token.ImportRequest{
		Token:     keyring.NewSecret(hex.EncodeToString(older)),
		Subject:   "account-17",
		IssuedAt:  at.Add(-time.Hour),
		ExpiresAt: at.Add(time.Hour),
	}
	fmt.Println("moved:", resets.Import(ctx, tokens, req, at) == nil)
	fmt.Println("moved before:", errors.Is(resets.Import(ctx, tokens, req, at), store.ErrDuplicate))

	grant, err := resets.Consume(ctx, tokens, req.Token, at)
	fmt.Println(grant.Subject, err)
	// Output:
	// moved: true
	// moved before: true
	// account-17 <nil>
}
