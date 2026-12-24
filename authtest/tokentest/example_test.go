package tokentest_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/tokentest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// A token.Manager makes the records of a real program; this one is written by
// hand to show what the store does with it.
func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	tokens := tokentest.NewMemoryStore()
	r := token.Record{
		Digest:    keyring.Digest("stands for a keyed digest"),
		Purpose:   "password-reset",
		Subject:   "account-17",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := tokens.Insert(ctx, r, now); err != nil {
		fmt.Println(err)
		return
	}
	digests := []keyring.Digest{r.Digest}
	got, err := tokens.Consume(ctx, "password-reset", digests, now)
	fmt.Println(got.Subject, err)
	_, err = tokens.Consume(ctx, "password-reset", digests, now)
	fmt.Println(errors.Is(err, store.ErrNotFound))
	// Output:
	// account-17 <nil>
	// true
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestTokenStore in your package
		accounts := 0
		tokentest.Suite(tokentest.Harness{
			New: func(*testing.T) token.Store { return tokentest.NewMemoryStore() },
			NewSubject: func(*testing.T) string {
				accounts++
				return fmt.Sprintf("account-%d", accounts)
			},
			Capabilities: tokentest.Capabilities{Find: true, Import: true},
			Atomic:       []string{"Insert", "Replace", "Consume", "Invalidate", "Import"},
		})(t)
	}
}
