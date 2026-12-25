package totptest_test

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// Call Suite from a test of your own, with a constructor of your store in place
// of the one in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestTOTPStore in your package
		totptest.Suite(totptest.Harness{
			New:          func(*testing.T) totp.Store { return totptest.NewMemoryStore() },
			NewSubject:   func(t *testing.T) string { return "account of " + t.Name() + time.Now().String() },
			Capabilities: totptest.Capabilities{Import: true},
			Atomic:       []string{"CountAttempt", "AdvanceStep", "Enable", "Reseal", "Insert"},
		})(t)
	}
}

func ExampleNewMemoryStore() {
	ctx, now := context.Background(), time.Now()
	secrets := totptest.NewMemoryStore()
	_, err := secrets.Current(ctx, "account-1")
	fmt.Println("none yet:", errors.Is(err, store.ErrNotFound))

	r := totp.Record{Subject: "account-1", ID: "enrolment-1", State: totp.Pending, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err = secrets.PutPending(ctx, r, now); err != nil {
		fmt.Println(err)
		return
	}
	enabled, err := secrets.Enable(ctx, r.Subject, r.ID, []byte("sealed"), 1, now)
	fmt.Println("enabled:", enabled, err)
	// Output:
	// none yet: true
	// enabled: true <nil>
}

func ExampleCode() {
	input := base32.StdEncoding.EncodeToString(make([]byte, 20)) // in a test: Enrolment.Secret
	code, err := totptest.Code(input, time.Unix(0, 0))
	fmt.Println(code, err)
	// Output:
	// 328482 <nil>
}
