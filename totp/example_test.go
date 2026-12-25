package totp_test

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// exampleManager is what an application makes once, at start.
func exampleManager() (*totp.Manager, error) {
	key := make([]byte, 32) // yours comes from a secret store
	rand.Read(key)
	ring, err := keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(key)), State: keyring.Active})
	if err != nil {
		return nil, err
	}
	return totp.New(totp.Config{
		Ring:        ring,
		Audit:       audit.Discard(), // yours records
		Issuer:      "Example",
		PendingTTL:  10 * time.Minute,
		MaxFailures: 10,
	})
}

// An account enrolls an app, confirms it with the first code and signs in with a
// later one. A code is accepted once.
func Example() {
	ctx, at := context.Background(), time.Now()
	st := totptest.NewMemoryStore() // your store, over your database
	m, err := exampleManager()
	if err != nil {
		fmt.Println(err)
		return
	}

	enrolment, err := m.Enrol(ctx, st, "account-1", "ann@example.com", at)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Show enrolment.URI as a QR code and enrolment.Secret beside it, once.

	code, err := totptest.Code(enrolment.Secret.Reveal(), at) // the person's app
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = m.Confirm(ctx, st, "account-1", code, at)
	fmt.Println("confirmed:", err == nil)

	_, err = m.Verify(ctx, st, "account-1", code, at)
	fmt.Println("the confirming code again:", err)

	at = at.Add(time.Minute)
	if code, err = totptest.Code(enrolment.Secret.Reveal(), at); err != nil {
		fmt.Println(err)
		return
	}
	fact, err := m.Verify(ctx, st, "account-1", code, at)
	fmt.Println("a later code:", fact.Subject, fact.Method, err)
	// Output:
	// confirmed: true
	// the confirming code again: totp: invalid code
	// a later code: account-1 otp <nil>
}

// Verify answers a refusal or a fault, and only a refusal is told to the person.
func ExampleManager_Verify() {
	m, err := exampleManager()
	if err != nil {
		fmt.Println(err)
		return
	}
	answer := func(code string) string {
		fact, err := m.Verify(context.Background(), totptest.NewMemoryStore(), "account-1", code, time.Now())
		switch {
		case errors.Is(err, totp.ErrInvalidCode):
			return "401: that code is not right"
		case errors.Is(err, totp.ErrLocked):
			return "403: this app is locked, use a recovery code"
		case err != nil:
			return "500: try again" // an outage never means that no app is enrolled
		}
		return "signed in with " + string(fact.Method)
	}
	fmt.Println(answer("123 456"))
	// Output:
	// 401: that code is not right
}

// An application answers the TOTP part of a subject's credential state from the
// record its store holds. An error of the store is returned, never read as none.
func ExampleFingerprintInputs() {
	st := totptest.NewMemoryStore()
	answer := func(subject string) (amr.Inputs, error) {
		r, err := st.Current(context.Background(), subject)
		if errors.Is(err, store.ErrNotFound) {
			return totp.FingerprintInputs(), nil
		}
		if err != nil {
			return amr.Inputs{}, err
		}
		return totp.FingerprintInputs(r), nil
	}
	in, err := answer("account-1")
	fmt.Println("answered:", in.Answered(), "held:", in.Any(), err)
	// Output:
	// answered: true held: false <nil>
}

// A secret that another system enrolled is moved once. A second run finds the
// subject's record and leaves it.
func ExampleManager_Import() {
	ctx, at := context.Background(), time.Now()
	st := totptest.NewMemoryStore()
	m, err := exampleManager()
	if err != nil {
		fmt.Println(err)
		return
	}
	raw := make([]byte, 20) // decrypted from the other system
	rand.Read(raw)
	moved := keyring.NewSecret(base32.StdEncoding.EncodeToString(raw))

	r, err := m.Import(ctx, st, "account-1", moved, 0, at)
	fmt.Println("enabled:", r.State == totp.Enabled, err)
	_, err = m.Import(ctx, st, "account-1", moved, 0, at)
	fmt.Println("held already:", errors.Is(err, store.ErrDuplicate))
	// Output:
	// enabled: true <nil>
	// held already: true
}
