package amr_test

import (
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
)

func ExamplePolicy_Satisfies() {
	policy := amr.Standard()

	passwordOnly := []amr.Method{amr.PWD}
	passwordAndOTP := []amr.Method{amr.PWD, amr.OTP}
	passkey := []amr.Method{amr.SWK, amr.MFA} // one assertion that verified the user

	fmt.Println("password, any factor:", policy.Satisfies(passwordOnly, amr.AnyFactor))
	fmt.Println("password, multi-factor:", policy.Satisfies(passwordOnly, amr.MultiFactor))
	fmt.Println("password + otp, multi-factor:", policy.Satisfies(passwordAndOTP, amr.MultiFactor))
	fmt.Println("password + otp, phishing-resistant:", policy.Satisfies(passwordAndOTP, amr.PhishingResistant))
	fmt.Println("passkey, phishing-resistant:", policy.Satisfies(passkey, amr.PhishingResistant))

	// A method the policy does not classify counts for nothing.
	fmt.Println("unknown method:", policy.Satisfies([]amr.Method{"sms"}, amr.AnyFactor))
	// Output:
	// password, any factor: true
	// password, multi-factor: false
	// password + otp, multi-factor: true
	// password + otp, phishing-resistant: false
	// passkey, phishing-resistant: true
	// unknown method: false
}

func ExamplePolicy_Backed() {
	policy := amr.Standard()

	// What a session recorded when its subject signed in with a password.
	methods := []amr.Method{amr.PWD}
	proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}

	// What the application answers for the subject now.
	state := amr.CredentialState{
		Epoch:     1,
		Password:  amr.Held(amr.PasswordVersion(1)),
		Passkeys:  amr.NoneHeld(),
		TOTP:      amr.NoneHeld(),
		Recovery:  amr.NotOffered(),
		Federated: amr.NotOffered(),
		Other:     amr.NotOffered(),
	}
	fmt.Println("password unchanged:", policy.Backed(methods, proofs, state))

	state.Epoch = 2
	state.Password = amr.Held(amr.PasswordVersion(2))
	fmt.Println("password changed:", policy.Backed(methods, proofs, state))

	state.TOTP = amr.Inputs{} // a reader that forgot a kind
	fmt.Println("state incomplete:", policy.Backed(methods, proofs, state))
	// Output:
	// password unchanged: true
	// password changed: false
	// state incomplete: false
}

func ExampleInputs_Suspend() {
	key := []byte("credential-1")
	passkeys := amr.Held(key).Suspend(key) // marked as a possible clone

	fmt.Println("held:", passkeys.Any())
	fmt.Println("may prove:", passkeys.Contains(key))
	// Output:
	// held: true
	// may prove: false
}

func ExampleCredentialState_Floor() {
	policy := amr.Standard()
	state := amr.CredentialState{
		Epoch:     7,
		Password:  amr.Held(amr.PasswordVersion(3)),
		Passkeys:  amr.NoneHeld(),
		TOTP:      amr.Held([]byte("totp-1")),
		Recovery:  amr.NoneHeld(),
		Federated: amr.NotOffered(),
		Other:     amr.NotOffered(),
	}

	// A subject with a second factor must use it.
	floor := state.Floor()
	fmt.Println("password:", policy.Satisfies([]amr.Method{amr.PWD}, floor))
	fmt.Println("password + otp:", policy.Satisfies([]amr.Method{amr.PWD, amr.OTP}, floor))

	// A state with an unanswered part admits nobody.
	state.Epoch = 0
	fmt.Println("no epoch:", policy.Satisfies([]amr.Method{amr.PWD, amr.OTP}, state.Floor()))
	// Output:
	// password: false
	// password + otp: true
	// no epoch: false
}

func ExampleFresh() {
	now := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	within := 5 * time.Minute

	recent := now.Add(-2 * time.Minute)
	stale := now.Add(-30 * time.Minute)

	fmt.Println("2 minutes ago:", amr.Fresh(recent, within, now))
	fmt.Println("30 minutes ago:", amr.Fresh(stale, within, now))
	fmt.Println("never:", amr.Fresh(time.Time{}, within, now))
	// Output:
	// 2 minutes ago: true
	// 30 minutes ago: false
	// never: false
}
