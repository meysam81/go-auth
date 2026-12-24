package sessiontest_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	sessions := sessiontest.NewMemoryStore()
	r := session.Record{Family: "family", Subject: "user-1", State: session.StatePending, Generation: 1, ActivateBy: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour)}
	t := session.TokenRow{Digest: []byte("digest"), Family: "family", Generation: 1, State: session.TokenPending, CreatedAt: now}
	fmt.Println(sessions.Create(ctx, r, t, now))
	fmt.Println(sessions.Activate(ctx, session.Activation{Family: "family", Digest: t.Digest}, now))
	fmt.Println(sessions.Revoke(ctx, "user-2", "family", now)) // another subject ends nothing
	fmt.Println(sessions.Revoke(ctx, "user-1", "family", now))
	_, err := sessions.Get(ctx, "another")
	fmt.Println(errors.Is(err, store.ErrNotFound))
	// Output:
	// <nil>
	// true <nil>
	// false <nil>
	// true <nil>
	// true
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestSessionStore in your package
		sessiontest.Suite(sessiontest.Harness{
			New:          func(*testing.T) session.Store { return sessiontest.NewMemoryStore() },
			NewSubject:   func(*testing.T) string { return rand.Text() },
			Capabilities: sessiontest.Capabilities{Rotate: true, Touch: true, List: true, Purge: true, Attrs: true},
			Atomic: []string{
				"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Lookup",
				"Rotate", "EraseSuccessors", "Touch", "Purge", "SetAttrs",
			},
		})(t)
	}
}
