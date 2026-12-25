package webauthntest_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// Call Suite from a test of your own, with constructors of your stores in place
// of the ones in memory.
func ExampleSuite() {
	_ = func(t *testing.T) { // TestWebAuthnStores in your package
		webauthntest.Suite(webauthntest.Harness{
			New: func(*testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
				s := webauthntest.NewMemoryStore()
				return s, s
			},
			NewSubject: func(*testing.T) string { return "the key of a new user row" },
			Atomic:     []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"},
		})(t)
	}
}

// oneFlow stands in for your flow store in ExampleNewAuthenticator: it holds one
// flow, which is all the example begins.
type oneFlow struct{ flow store.Flow }

func (o *oneFlow) Put(_ context.Context, _ string, f store.Flow, _ time.Time) error {
	o.flow = f
	return nil
}

func (o *oneFlow) Take(context.Context, string, string, time.Time) (store.Flow, error) {
	return o.flow, nil
}

// A passkey registration with no browser: the authenticator signs what
// navigator.credentials.create would.
func ExampleNewAuthenticator() {
	ctx := context.Background()
	const origin = "https://app.example.test"
	rp, err := webauthn.New(webauthn.Config{
		RPID: "example.test", RPName: "Example", Origins: []string{origin}, Audit: audit.Discard(),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	key, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true})
	if err != nil {
		fmt.Println(err)
		return
	}
	flows, creds := &oneFlow{}, webauthntest.NewMemoryStore()
	begun, err := rp.BeginRegistration(ctx, flows, creds, creds, webauthn.Subject{ID: "user-1", Name: "user@example.test"},
		webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
	if err != nil {
		fmt.Println(err)
		return
	}
	response, err := key.Register(begun.Options, origin)
	if err != nil {
		fmt.Println(err)
		return
	}
	c, err := rp.FinishRegistration(ctx, flows, creds, webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: "user-1"}, response)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("registered for", c.Subject)
	// Output: registered for user-1
}
