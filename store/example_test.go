package store_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/store"
)

// An application keeps a flow of its own in the same store: one offer per
// session, taken once. The id is built from the session the server knows, never
// from what the client sent.
func Example_applicationFlow() {
	ctx := context.Background()
	flows := flowtest.NewMemoryStore() // your database-backed store
	now := time.Now()
	id := store.AppFlowID("passkey-offer/" + "session-42")

	offer := store.Flow{Kind: "app.passkey-offer", Payload: []byte("after sign-in"), ExpiresAt: now.Add(10 * time.Minute)}
	if err := flows.Put(ctx, id, offer, now); err != nil {
		fmt.Println(err)
		return
	}

	f, err := flows.Take(ctx, id, "app.passkey-offer", now)
	fmt.Printf("%s, %v\n", f.Payload, err)
	_, err = flows.Take(ctx, id, "app.passkey-offer", now)
	fmt.Println("taken again:", errors.Is(err, store.ErrNotFound))
	err = flows.Put(ctx, id, offer, now)
	fmt.Println("offered again:", errors.Is(err, store.ErrDuplicate))
	// Output:
	// after sign-in, <nil>
	// taken again: true
	// offered again: true
}
