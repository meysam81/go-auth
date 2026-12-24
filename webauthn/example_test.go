package webauthn_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

const (
	exampleOrigin = "https://app.example.test"
	exampleSub    = "user-1"
)

// exampleEnv wires a relying party to in-memory stores, with a virtual
// authenticator standing in for the browser and the user's passkey.
type exampleEnv struct {
	rp    *webauthn.RP
	flows store.FlowStore
	creds *webauthntest.MemoryStore
	key   *webauthntest.Authenticator
}

// newExampleEnv builds a relying party, in-memory stores and a virtual
// authenticator. synced makes the authenticator a passkey provider whose
// credentials are backed up (BE=1); a hardware security key is not.
func newExampleEnv(synced bool) (*exampleEnv, error) {
	rp, err := webauthn.New(webauthn.Config{
		RPID:    "example.test",
		RPName:  "Example",
		Origins: []string{exampleOrigin},
		Audit:   audit.Discard(),
	})
	if err != nil {
		return nil, err
	}
	key, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{
		UserVerified:   true,
		Discoverable:   true,
		BackupEligible: synced,
	})
	if err != nil {
		return nil, err
	}
	return &exampleEnv{rp: rp, flows: flowtest.NewMemoryStore(), creds: webauthntest.NewMemoryStore(), key: key}, nil
}

// register enrolls the passkey for exampleSub, as the registration example does.
func (e *exampleEnv) register(ctx context.Context, kind webauthn.CredentialKind) error {
	sub := webauthn.Subject{ID: exampleSub, Name: "user@example.test"}
	begun, err := e.rp.BeginRegistration(ctx, e.flows, e.creds, e.creds, sub,
		webauthn.RegistrationOptions{Kind: kind, Purpose: "enroll"})
	if err != nil {
		return err
	}
	response, err := e.key.Register(begun.Options, exampleOrigin)
	if err != nil {
		return err
	}
	_, err = e.rp.FinishRegistration(ctx, e.flows, e.creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: exampleSub}, response)
	return err
}

func ExampleRP_BeginRegistration() {
	ctx := context.Background()
	env, err := newExampleEnv(true)
	if err != nil {
		fmt.Println(err)
		return
	}

	// The user is already signed in. Begin returns the options for the browser
	// (navigator.credentials.create) and a flow ID to keep in the session.
	sub := webauthn.Subject{ID: exampleSub, Name: "user@example.test"}
	begun, err := env.rp.BeginRegistration(ctx, env.flows, env.creds, env.creds, sub,
		webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
	if err != nil {
		fmt.Println(err)
		return
	}

	// Here the browser asks the authenticator to create the credential and
	// posts back PublicKeyCredential.toJSON(). The virtual authenticator
	// plays that part.
	response, err := env.key.Register(begun.Options, exampleOrigin)
	if err != nil {
		fmt.Println(err)
		return
	}

	// Finish verifies the response; persist nothing yourself, the
	// CredentialStore already holds the new credential.
	cred, err := env.rp.FinishRegistration(ctx, env.flows, env.creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: sub.ID}, response)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("registered:", cred.Subject == sub.ID)
	fmt.Println("backup eligible:", cred.BackupEligible)
	// Output:
	// registered: true
	// backup eligible: true
}

func ExampleRP_BeginPasskey() {
	ctx := context.Background()
	env, err := newExampleEnv(true)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err = env.register(ctx, webauthn.Passkey); err != nil {
		fmt.Println(err)
		return
	}

	// Nobody is signed in yet, so Begin takes no identifier: the browser
	// offers whichever passkeys it holds for this site.
	begun, err := env.rp.BeginPasskey(ctx, env.flows, webauthn.PasskeyOptions{Purpose: "login"})
	if err != nil {
		fmt.Println(err)
		return
	}

	// The browser signs in with navigator.credentials.get; the virtual
	// authenticator answers with the user handle it remembered.
	response, err := env.key.Assert(begun.Options, exampleOrigin)
	if err != nil {
		fmt.Println(err)
		return
	}

	// The subject comes from the assertion, so Expect names none. Issue the
	// session from the verified facts.
	verified, err := env.rp.FinishPasskey(ctx, env.flows, env.creds, env.creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "login"}, response)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("subject:", verified.Subject)
	fmt.Println("methods:", verified.Methods)
	// Output:
	// subject: user-1
	// methods: [swk mfa]
}

func ExampleRP_BeginSecondFactor() {
	ctx := context.Background()
	// A hardware security key: its credential is never backed up, which is
	// what makes it a hardware-bound factor in the methods below.
	env, err := newExampleEnv(false)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err = env.register(ctx, webauthn.SecurityKey); err != nil {
		fmt.Println(err)
		return
	}

	// The password step already identified the subject, so the options list
	// exactly that subject's credentials. RequireUV asks for a PIN or
	// biometric; leave it off to accept a touch alone.
	begun, err := env.rp.BeginSecondFactor(ctx, env.flows, env.creds, env.creds, exampleSub,
		webauthn.SecondFactorOptions{Purpose: "login", RequireUV: true})
	if err != nil {
		fmt.Println(err)
		return
	}

	response, err := env.key.Assert(begun.Options, exampleOrigin)
	if err != nil {
		fmt.Println(err)
		return
	}

	verified, err := env.rp.FinishSecondFactor(ctx, env.flows, env.creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "login", Subject: exampleSub}, response)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("subject:", verified.Subject)
	fmt.Println("user verified:", verified.UserVerified)
	fmt.Println("methods:", verified.Methods)
	// Output:
	// subject: user-1
	// user verified: true
	// methods: [hwk mfa]
}

// Every ceremony leaves an event. NewSlog writes them to your log, a Logger of your
// own anywhere else, and audit.Discard says by name that there are none.
func ExampleNew() {
	events, err := audit.NewSlog(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey || a.Key == slog.LevelKey {
				return slog.Attr{} // for an output that stays the same
			}
			return a
		},
	})))
	if err != nil {
		fmt.Println(err)
		return
	}
	rp, err := webauthn.New(webauthn.Config{
		RPID:    "example.test",
		RPName:  "Example",
		Origins: []string{exampleOrigin},
		Audit:   events,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	stores := webauthntest.NewMemoryStore()
	_, err = rp.FinishPasskey(context.Background(), flowtest.NewMemoryStore(), stores, stores,
		webauthn.Expect{FlowID: "made up", Purpose: "login"}, []byte("{}"))
	fmt.Println(errors.Is(err, webauthn.ErrInvalidCredentials))

	// An origin is compared byte for byte, so New refuses one no browser sends.
	_, err = webauthn.New(webauthn.Config{
		RPID: "example.test", RPName: "Example", Origins: []string{"https://example.test:443"}, Audit: events,
	})
	fmt.Println(err != nil)
	// Output:
	// msg=webauthn_refused event=webauthn_refused purpose=login reason=flow
	// true
	// true
}

// What a subject's passkeys answer in its amr.CredentialState: all of them are held,
// and one that is marked or unconfirmed proves nothing.
func ExampleFingerprintInputs() {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	creds := []webauthn.Credential{ // your CredentialStore's List
		{ID: []byte("phone"), CreatedAt: created, Confirmation: webauthn.Confirmed},
		{ID: []byte("key"), CreatedAt: created, Confirmation: webauthn.Confirmed, CloneSuspectedAt: created},
		{ID: []byte("upgrade"), CreatedAt: created, Confirmation: webauthn.Unconfirmed},
	}
	inputs := webauthn.FingerprintInputs(creds)
	fmt.Println("held:", len(inputs.IDs()))
	for i := range creds {
		fmt.Printf("%s may prove: %v\n", creds[i].ID, inputs.Contains(webauthn.ProofOf(creds[i]).ID))
	}
	// Output:
	// held: 3
	// phone may prove: true
	// key may prove: false
	// upgrade may prove: false
}

// inTx stands in for your database transaction: it commits when fn returns nil.
func inTx(fn func() error) error { return fn() }

// A sign-in inside a transaction of the application. The flow is taken outside it,
// so it stays spent when the transaction rolls back; the transaction commits on a
// suspected clone, so the mark survives, and the error is returned afterwards.
func Example_takeFirst() {
	ctx := context.Background()
	env, err := newExampleEnv(false)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err = env.register(ctx, webauthn.Passkey); err != nil {
		fmt.Println(err)
		return
	}
	begun, err := env.rp.BeginPasskey(ctx, env.flows, webauthn.PasskeyOptions{Purpose: "login"})
	if err != nil {
		fmt.Println(err)
		return
	}
	response, err := env.key.Assert(begun.Options, exampleOrigin)
	if err != nil {
		fmt.Println(err)
		return
	}
	expect := webauthn.Expect{FlowID: begun.FlowID, Purpose: "login"}

	taken := store.TakeFirst(ctx, env.flows, expect.FlowID, webauthn.KindPasskey, time.Now())
	var verified webauthn.Verified
	var clone error
	err = inTx(func() error {
		// With your stores on the transaction.
		v, finishErr := env.rp.FinishPasskey(ctx, taken, env.creds, env.creds, expect, response)
		var suspected *webauthn.CloneSuspectedError
		if errors.As(finishErr, &suspected) {
			clone = finishErr
			// When suspected.New, raise the subject's credential epoch here: a new
			// mark is a credential change.
			return nil // commit: the mark must survive
		}
		verified = v
		return finishErr
	})
	if err == nil {
		err = clone
	}
	fmt.Println(verified.Subject, verified.Methods, err)

	_, err = env.rp.FinishPasskey(ctx, env.flows, env.creds, env.creds, expect, response)
	fmt.Println("again:", errors.Is(err, webauthn.ErrInvalidCredentials))
	// Output:
	// user-1 [hwk mfa] <nil>
	// again: true
}
