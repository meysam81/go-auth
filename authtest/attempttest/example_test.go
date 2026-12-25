package attempttest_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
)

func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	counters := attempttest.NewMemoryStore()
	for range 2 {
		if _, err := counters.Hit(ctx, "key", time.Hour, now); err != nil {
			fmt.Println(err)
			return
		}
	}
	open, err := counters.Peek(ctx, "key", now)
	fmt.Println(open.N, err)
	closed, err := counters.Peek(ctx, "key", open.ResetAt)
	fmt.Println(closed.N, err)
	// Output:
	// 2 <nil>
	// 0 <nil>
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestAttempts in your package
		attempttest.Suite(attempttest.Harness{
			New:          func(*testing.T) attempt.Counter { return attempttest.NewMemoryStore() },
			Capabilities: attempttest.Capabilities{Peek: true, Sweep: true, Marks: true},
			Atomic:       []string{"Hit", "Sweep"},
		})(t)
	}
}
