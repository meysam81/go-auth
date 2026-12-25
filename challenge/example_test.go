package challenge_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/challengetest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// newExampleManager is what an application does once, at its start. A real one
// loads the secret of its ring and passes its own audit.Logger.
func newExampleManager() *challenge.Manager {
	secret := make([]byte, 32)
	rand.Read(secret)
	ring, err := keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	if err != nil {
		panic(err)
	}
	budget := challenge.Budget{PerChallenge: 5, PerSubject: 10, Window: 15 * time.Minute}
	stepUp := budget
	stepUp.PerSession = 5
	m, err := challenge.New(challenge.Config{
		Ring: ring, Audit: audit.Discard(),
		Policy: amr.Standard().With("recovery", amr.Factor{Class: amr.Possession, Input: amr.RecoveryInput}),
		TTL:    10 * time.Minute, StageTTL: 10 * time.Minute, HardTTL: time.Hour,
		SignIn: budget, FederatedSignIn: budget, StepUp: stepUp, Recovery: budget,
	})
	if err != nil {
		panic(err)
	}
	return m
}

// exampleState is what the application reads from its own tables: a password, an
// authenticator and a recovery sheet.
func exampleState() amr.CredentialState {
	return amr.CredentialState{
		Epoch: 7, Password: amr.Held(amr.PasswordVersion(1)), TOTP: amr.Held([]byte("authenticator-1")),
		Recovery: amr.Held([]byte("sheet-1")),
		Passkeys: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}
}

// What the packages that verify a credential return.
func examplePassword() challenge.Proven {
	return challenge.Proven{Methods: []amr.Method{amr.PWD}, Proof: amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}
}

func exampleCode() challenge.Proven {
	return challenge.Proven{Methods: []amr.Method{amr.OTP}, Proof: amr.Proof{Kind: amr.TOTPInput, ID: []byte("authenticator-1")}}
}

// A password, then a code from an authenticator.
func Example() {
	ctx, now := context.Background(), time.Now()
	chal, st := newExampleManager(), challengetest.NewMemoryStore()

	// The password endpoint: the password was right.
	pwd := examplePassword()
	if chal.Satisfied(exampleState(), pwd.Methods, []amr.Proof{pwd.Proof}) {
		fmt.Println("mint a session")
		return
	}
	handoff, err := chal.Start(ctx, st, challenge.StartRequest{
		Subject: "account-1", Class: challenge.SignIn, Proven: []challenge.Proven{pwd},
		Since: "fingerprint read before the password", // sessions.Fingerprint
	}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("ask for the second factor")

	// The second-factor endpoint. The attempt is spent before the code is looked
	// at, so a guess is never free.
	attempt, err := chal.Open(ctx, st, handoff.Token, challenge.ExpectSignIn(), now)
	if err != nil {
		fmt.Println(err)
		return
	}
	code := exampleCode() // totp.Verify, for attempt.Record().Subject
	done, err := chal.Complete(ctx, st, exampleState(), attempt, &code, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("mint a session for", done.Subject, "with", done.Methods)

	_, err = chal.Open(ctx, st, handoff.Token, challenge.ExpectSignIn(), now)
	fmt.Println("again:", errors.Is(err, challenge.ErrInvalidChallenge))
	// Output:
	// ask for the second factor
	// mint a session for account-1 with [pwd otp]
	// again: true
}

// A recovery in three stages: a recovery code, a mailed code, a new
// authenticator. Real code runs the steps in the transactions the package
// comment names.
func ExampleManager_Advance() {
	ctx, now := context.Background(), time.Now()
	chal, st := newExampleManager(), challengetest.NewMemoryStore()
	handoff, err := chal.Start(ctx, st, challenge.StartRequest{
		Subject: "account-1", Class: challenge.SignIn, Proven: []challenge.Proven{examplePassword()}, Since: "fingerprint",
	}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	check := func(err error) bool {
		if err != nil {
			fmt.Println(err)
		}
		return err == nil
	}

	// Step 1: the recovery code.
	a, err := chal.OpenRecovery(ctx, st, handoff.Token, challenge.ExpectSignIn(), now)
	if !check(err) {
		return
	}
	sheet := challenge.Proven{Methods: []amr.Method{"recovery"}, Proof: amr.Proof{Kind: amr.RecoveryInput, ID: []byte("sheet-1")}}
	handoff, err = chal.Advance(ctx, st, a, challenge.Step{Proven: &sheet, Stage: "mailed", Facts: []byte("digest of the mailed code")}, now)
	if !check(err) {
		return
	}
	// The ordinary second-factor endpoint names no stage and cannot finish this.
	_, err = chal.Open(ctx, st, handoff.Token, challenge.ExpectSignIn(), now)
	fmt.Println("the ordinary endpoint:", err)

	// Step 2: the mailed code, which is no factor. Recheck comes before a write.
	a, err = chal.OpenRecovery(ctx, st, handoff.Token, challenge.ExpectSignIn().At("mailed"), now)
	if !check(err) || !check(chal.Recheck(ctx, st, exampleState(), a, now)) {
		return
	}
	handoff, err = chal.Advance(ctx, st, a, challenge.Step{Stage: "new authenticator"}, now)
	if !check(err) {
		return
	}

	// Step 3: a code from the new authenticator.
	a, err = chal.OpenRecovery(ctx, st, handoff.Token, challenge.ExpectSignIn().At("new authenticator"), now)
	if !check(err) || !check(chal.Recheck(ctx, st, exampleState(), a, now)) {
		return
	}
	enrolled := exampleState()
	enrolled.TOTP = amr.Held([]byte("authenticator-2"))
	last := challenge.Proven{Methods: []amr.Method{amr.OTP}, Proof: amr.Proof{Kind: amr.TOTPInput, ID: []byte("authenticator-2")}}
	done, err := chal.Complete(ctx, st, enrolled, a, &last, now)
	if !check(err) {
		return
	}
	fmt.Println(done.Class, done.Methods)
	// Output:
	// the ordinary endpoint: challenge: invalid challenge
	// recovery [pwd recovery otp]
}

// A change of the email address, whose proof arrives with the request.
func ExampleManager_SpendOneShot() {
	ctx, now := context.Background(), time.Now()
	chal, st := newExampleManager(), challengetest.NewMemoryStore()

	attempt, err := chal.SpendOneShot(ctx, st, challenge.OneShotRequest{
		Subject: "account-1", Session: "family-1", Action: "email.change",
	}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	// The password first, and the code only when the password matched. The session
	// itself is no proof, however recent its sign-in.
	pwd := examplePassword()
	_, err = chal.CompleteOneShot(ctx, st, exampleState(), attempt, []challenge.Proven{pwd}, now)
	fmt.Println("a password alone:", errors.Is(err, challenge.ErrProofRequired))

	done, err := chal.CompleteOneShot(ctx, st, exampleState(), attempt, []challenge.Proven{pwd, exampleCode()}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("allowed:", done.Action)
	// Output:
	// a password alone: true
	// allowed: email.change
}
