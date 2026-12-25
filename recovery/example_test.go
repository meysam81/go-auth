package recovery_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/recoverytest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

// exampleManager is what an application makes once, at start.
func exampleManager() (*recovery.Manager, error) {
	key := make([]byte, 32) // yours comes from a secret store
	rand.Read(key)
	ring, err := keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(key)), State: keyring.Active})
	if err != nil {
		return nil, err
	}
	return recovery.New(recovery.Config{
		Ring:   ring,
		Audit:  audit.Discard(), // yours records
		Count:  10,
		Method: "recovery-code", // your name for it, which your amr.Policy classifies
	})
}

// A person writes the codes down and uses one when the authenticator app is gone.
// A code is accepted once.
func Example() {
	ctx, at := context.Background(), time.Now()
	st := recoverytest.NewMemoryStore() // your store, over your database
	m, err := exampleManager()
	if err != nil {
		fmt.Println(err)
		return
	}

	// After a fresh proof: a password alone must not obtain new codes.
	sheet, err := m.Generate(ctx, st, "account-1", at)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("codes to show once:", len(sheet.Codes))

	// At a later sign-in, after an attempt of its budget was spent.
	typed := strings.ToLower(sheet.Codes[0].Reveal())
	fact, err := m.Spend(ctx, st, "account-1", typed, at)
	fmt.Println("accepted:", err == nil, "remaining:", fact.Remaining)

	_, err = m.Spend(ctx, st, "account-1", typed, at)
	fmt.Println("the same code again:", err)
	// Output:
	// codes to show once: 10
	// accepted: true remaining: 9
	// the same code again: recovery: invalid code
}

// A message that must reach its owner is queued before the code is burned: when
// the queue fails, the person tries the same code again.
func ExampleManager_Check() {
	ctx, at := context.Background(), time.Now()
	st := recoverytest.NewMemoryStore()
	m, err := exampleManager()
	if err != nil {
		fmt.Println(err)
		return
	}
	sheet, err := m.Generate(ctx, st, "account-1", at)
	if err != nil {
		fmt.Println(err)
		return
	}
	code := sheet.Codes[0].Reveal()

	recoverAccount := func(queue func() error) error {
		if err := m.Check(ctx, st, "account-1", code, at); err != nil {
			return err
		}
		if err := queue(); err != nil {
			return err
		}
		_, err := m.Spend(ctx, st, "account-1", code, at)
		return err
	}
	fmt.Println(recoverAccount(func() error { return errors.New("the queue is down") }))
	fmt.Println(recoverAccount(func() error { return nil }))
	// Output:
	// the queue is down
	// <nil>
}

// The reader of the credential state answers the sheet, not the codes left on it.
func ExampleFingerprintInputs() {
	spent := recovery.Status{SheetID: "sheet-1", Remaining: 0, CreatedAt: time.Now()}
	fmt.Println("a sheet without a code left is held:", recovery.FingerprintInputs(spent).Any())
	fmt.Println("no sheet is an answer too:", recovery.FingerprintInputs().Answered())
	fmt.Println("a zero status is none:", recovery.FingerprintInputs(recovery.Status{}).Answered())
	// Output:
	// a sheet without a code left is held: true
	// no sheet is an answer too: true
	// a zero status is none: false
}

// An application that still holds codes of an older format reads them the same way.
func ExampleNormalise() {
	code, ok := recovery.Normalise(strings.Repeat("oIl7 ", 4))
	fmt.Println(len(code), ok)
	code, ok = recovery.Normalise("not a code")
	fmt.Println(len(code), ok)
	// Output:
	// 16 true
	// 0 false
}
