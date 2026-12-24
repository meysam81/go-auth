package hashtest_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/hashtest"
)

func ExampleNewMemoryStore() {
	ctx := context.Background()
	passwords := hashtest.NewMemoryStore()
	if err := passwords.Add(ctx, "ada"); err != nil {
		fmt.Println(err)
		return
	}
	set, err := passwords.Write(ctx, "ada", 0, "old string")
	fmt.Println("set:", set, err)
	rehashed, err := passwords.Swap(ctx, "ada", "old string", "new string")
	fmt.Println("rehashed:", rehashed, err)
	encoded, version, err := passwords.Read(ctx, "ada")
	fmt.Println(encoded, "at version", version, err)
	// Output:
	// set: true <nil>
	// rehashed: true <nil>
	// new string at version 1 <nil>
}

// Call Suite from a test of your own, with a constructor of your store in
// place of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestPasswordStore in your package
		hashtest.Suite(hashtest.Harness{
			New:        func(*testing.T) hashtest.Store { return hashtest.NewMemoryStore() },
			NewSubject: func(*testing.T) string { return rand.Text() },
			Atomic:     []string{"Write", "Swap"},
		})(t)
	}
}
