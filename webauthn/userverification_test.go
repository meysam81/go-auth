package webauthn_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

var conditionalPasskey = webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: purpose, Conditional: true}

// trusted is a second factor after the application verified the password.
var trusted = webauthn.SecondFactorOptions{Purpose: stepUpPurpose, TrustUserVerification: true}

func TestRegister_UVInitializedAndConfirmation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		opts          webauthn.RegistrationOptions
		uv            bool
		refused       bool
		uvInitialized bool
		confirmation  webauthn.Confirmation
	}{
		{"passkey", passkey, true, false, true, webauthn.Confirmed},
		{"passkey", passkey, false, true, false, webauthn.ConfirmationUnset},
		{"conditional passkey", conditionalPasskey, true, false, false, webauthn.Unconfirmed},
		{"conditional passkey", conditionalPasskey, false, false, false, webauthn.Unconfirmed},
		{"security key", securityKey, true, false, true, webauthn.Confirmed},
		{"security key", securityKey, false, false, false, webauthn.Confirmed},
	} {
		t.Run(fmt.Sprintf("%s/user verified %v", tc.name, tc.uv), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, &webauthntest.AuthenticatorConfig{UserVerified: tc.uv, Discoverable: true})
			r.registration = tc.opts
			err := r.run(t)
			if tc.refused {
				r.h.requireRefused(t, err, alice)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for what, c := range map[string]webauthn.Credential{"returned": r.credential, "stored": r.h.only(t, alice)} {
				if c.UVInitialized != tc.uvInitialized || c.Confirmation != tc.confirmation {
					t.Errorf("%s UVInitialized %v, Confirmation %d; want %v, %d", what, c.UVInitialized, c.Confirmation, tc.uvInitialized, tc.confirmation)
				}
			}
		})
	}
}

// requireMethods fails unless the last Finish reported exactly want.
func (r *trial) requireMethods(t *testing.T, want ...amr.Method) {
	t.Helper()
	if !slices.Equal(r.verified.Methods, want) {
		t.Fatalf("Methods = %v, want %v", r.verified.Methods, want)
	}
}

// Every combination of the assertion's flag, the stored flag, the confirmation and
// what the application vouches for. The expectation is the three rules as they are
// written: mfa needs both flags; the stored flag rises only behind another factor,
// with user verification, on a confirmed credential; nothing else moves it.
func TestAssert_UserVerificationTruthTable(t *testing.T) {
	t.Parallel()
	bools := []bool{false, true}
	rows := 0
	for _, kind := range assertions {
		trusts := bools
		if kind == webauthn.KindPasskey {
			trusts = bools[:1] // a passkey sign-in has no such option
		}
		for _, uv := range bools {
			for _, initialized := range bools {
				for _, state := range []webauthn.Confirmation{webauthn.Confirmed, webauthn.Unconfirmed} {
					for _, trust := range trusts {
						rows++
						t.Run(fmt.Sprintf("%s/uv %v/initialized %v/state %d/trust %v", name(kind), uv, initialized, state, trust), func(t *testing.T) {
							t.Parallel()
							r := newTrial(t, kind, nil)
							r.secondFactor.TrustUserVerification = trust
							r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.UVInitialized, c.Confirmation = initialized, state })
							var tamper webauthntest.Tamper
							if !uv {
								tamper = clearFlag(0x04)
							}
							err := r.run(t, tamper)
							after := r.h.only(t, alice)
							if after.Confirmation != state {
								t.Errorf("Confirmation = %d, want it unchanged, %d", after.Confirmation, state)
							}
							if kind == webauthn.KindPasskey && !uv {
								r.h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
								if after.UVInitialized != initialized {
									t.Errorf("a refused sign-in changed UVInitialized to %v", after.UVInitialized)
								}
								return
							}
							if err != nil {
								t.Fatal(err)
							}
							if r.verified.UserVerified != uv {
								t.Errorf("UserVerified = %v, want the assertion's flag, %v", r.verified.UserVerified, uv)
							}
							if mfa := slices.Contains(r.verified.Methods, amr.MFA); mfa != (uv && initialized) {
								t.Errorf("Methods = %v, want mfa %v", r.verified.Methods, uv && initialized)
							}
							if want := initialized || trust && uv && state == webauthn.Confirmed; after.UVInitialized != want {
								t.Errorf("stored UVInitialized = %v, want %v", after.UVInitialized, want)
							}
						})
					}
				}
			}
		}
	}
	if want := 8 + 16; rows != want {
		t.Errorf("%d rows, want %d", rows, want)
	}
}

// The attack: a stolen security key that was registered without a PIN is given one
// by the thief (WebAuthn Level 3 section 7.2 step 24). Its flag would make two
// factors of the one object.
func TestAssert_UVNotInitializedNoMFA(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, &webauthntest.AuthenticatorConfig{Discoverable: true}) // registered without user verification
			for range 3 {
				if err := r.run(t, setFlag(0x04)); err != nil {
					t.Fatal(err)
				}
				r.requireMethods(t, amr.HWK)
				if !r.verified.UserVerified {
					t.Error("UserVerified = false, want the assertion's own flag")
				}
			}
		})
	}
}

// The assertion that establishes user verification is itself no second factor: the
// password beside it is.
func TestSecondFactor_TrustedUserVerificationInitialises(t *testing.T) {
	t.Parallel()
	for _, next := range assertions {
		t.Run("then "+name(next), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindSecondFactor, &webauthntest.AuthenticatorConfig{Discoverable: true})
			r.secondFactor = trusted
			if err := r.run(t); err != nil { // without user verification
				t.Fatal(err)
			}
			if r.h.only(t, alice).UVInitialized {
				t.Fatal("an assertion without user verification initialized it")
			}
			if err := r.run(t, setFlag(0x04)); err != nil {
				t.Fatal(err)
			}
			r.requireMethods(t, amr.HWK)
			if !r.h.only(t, alice).UVInitialized {
				t.Fatal("UVInitialized = false after a trusted assertion with user verification")
			}
			r.kind, r.secondFactor = next, stepUp
			if err := r.run(t, setFlag(0x04)); err != nil {
				t.Fatal(err)
			}
			r.requireMethods(t, amr.HWK, amr.MFA)
		})
	}
}

// Nothing stands beside a passkey sign-in that could vouch for its user
// verification.
func TestPasskey_NeverInitialisesUserVerification(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindPasskey, &webauthntest.AuthenticatorConfig{Discoverable: true})
	creds := &recordOverride{CredentialStore: r.creds}
	r.creds = creds
	for range 2 {
		if err := r.run(t, setFlag(0x04)); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range creds.recorded() {
		if u.UVInitialized {
			t.Errorf("AssertionUpdate.UVInitialized = true in %+v", u)
		}
	}
	if r.h.only(t, alice).UVInitialized {
		t.Error("a passkey sign-in initialized user verification")
	}
}

// The attack: whoever holds a stolen session answers a conditional create, which
// asks for no gesture, with a software authenticator that sets every flag.
func TestPasskey_ConditionalCreateNoMFA(t *testing.T) {
	t.Parallel()
	r := newTrial(t, webauthn.KindRegistration, nil)
	r.registration = conditionalPasskey
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	if c := r.h.only(t, alice); c.UVInitialized || c.Confirmation != webauthn.Unconfirmed {
		t.Fatalf("UVInitialized %v, Confirmation %d; want false, %d", c.UVInitialized, c.Confirmation, webauthn.Unconfirmed)
	}

	r.kind = webauthn.KindPasskey
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	r.requireMethods(t, amr.HWK)

	r.kind, r.secondFactor = webauthn.KindSecondFactor, trusted
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	r.requireMethods(t, amr.HWK)
	if r.h.only(t, alice).UVInitialized {
		t.Fatal("a trusted ceremony initialized user verification of an unconfirmed credential")
	}

	r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.Confirmation = webauthn.Confirmed })
	if err := r.run(t); err != nil {
		t.Fatal(err)
	}
	if !r.h.only(t, alice).UVInitialized {
		t.Fatal("a trusted ceremony did not initialize user verification of a confirmed credential")
	}
}
