package recoverytest_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/recoverytest"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// Call Suite from a test of your own, with a constructor of your store in place of
// the one in memory.
//
// Atomic is for a method that is one statement or one script. A SQL store runs
// Replace, Spend and Delete as transactions of several statements: leave Atomic
// empty there and give Seam, or the suite takes your word that they are atomic.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestRecoveryStore in your package
		recoverytest.Suite(recoverytest.Harness{
			New:        func(*testing.T) recovery.Store { return recoverytest.NewMemoryStore() },
			NewSubject: func(t *testing.T) string { return "account of " + t.Name() + time.Now().String() },
			Atomic:     []string{"Replace", "Spend"},
		})(t)
	}
	// Output:
}

func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	sheets := recoverytest.NewMemoryStore()
	_, err := sheets.Status(ctx, "account-1")
	fmt.Println("none yet:", errors.Is(err, store.ErrNotFound))

	if err = sheets.Replace(ctx, recovery.Sheet{Subject: "account-1", ID: "sheet-1", CreatedAt: now}, now); err != nil {
		fmt.Println(err)
		return
	}
	held, err := sheets.Status(ctx, "account-1")
	fmt.Println("held:", held.SheetID, err)
	// Output:
	// none yet: true
	// held: sheet-1 <nil>
}
