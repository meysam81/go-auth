package flowtest_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/store"
)

func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	flows := flowtest.NewMemoryStore()
	f := store.Flow{Kind: "login", Payload: []byte("state"), ExpiresAt: now.Add(5 * time.Minute)}
	if err := flows.Put(ctx, "id", f, now); err != nil {
		fmt.Println(err)
		return
	}
	got, err := flows.Take(ctx, "id", "login", now)
	fmt.Println(string(got.Payload), err)
	_, err = flows.Take(ctx, "id", "login", now)
	fmt.Println(errors.Is(err, store.ErrNotFound))
	// Output:
	// state <nil>
	// true
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestFlowStore in your package
		flowtest.Suite(flowtest.Harness{
			New:    func(*testing.T) store.FlowStore { return flowtest.NewMemoryStore() },
			Atomic: []string{"Put", "Take"},
		})(t)
	}
}
