package challengetest_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// A test of your own passes the store in memory where the application passes its
// database.
func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	st := challengetest.NewMemoryStore()
	one, other := keyring.Digest("stands for a keyed digest"), keyring.Digest("stands for another")
	first := challenge.Record{
		ID: "first", Token: one, Subject: "account-1", Class: challenge.SignIn,
		CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute), HardExpiresAt: now.Add(time.Hour),
	}
	second := first
	second.ID, second.Token = "second", other
	if err := errors.Join(st.Create(ctx, first, now), st.Create(ctx, second, now)); err != nil {
		fmt.Println(err)
		return
	}
	_, err := st.Find(ctx, []keyring.Digest{first.Token}, now)
	fmt.Println("the first is replaced:", errors.Is(err, store.ErrNotFound))
	got, err := st.Find(ctx, []keyring.Digest{second.Token}, now)
	fmt.Println(got.ID, err)
	// Output:
	// the first is replaced: true
	// second <nil>
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	accounts := 0
	_ = func(t *testing.T) { // TestChallengeStore in your package
		challengetest.Suite(challengetest.Harness{
			New: func(*testing.T) challenge.Store { return challengetest.NewMemoryStore() },
			NewSubject: func(*testing.T) string {
				accounts++
				return fmt.Sprintf("account-%d", accounts)
			},
			Atomic: []string{"Create", "Spend", "Advance", "Consume", "Charge", "Refund", "Discard"},
		})(t)
	}
}
