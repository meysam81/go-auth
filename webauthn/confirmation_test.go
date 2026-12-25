package webauthn_test

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// A store that does not keep the confirmation must not make a planted key look
// like the owner's: a credential that comes back without one fails every ceremony,
// also when it is only a sibling of the one asserted.
func TestLoad_ConfirmationUnsetIsAStoreFault(t *testing.T) {
	t.Parallel()
	for _, state := range []webauthn.Confirmation{0, 1, 2, 3, 255} {
		ok := state == webauthn.Confirmed || state == webauthn.Unconfirmed
		for _, sibling := range []bool{false, true} {
			answer := func(t *testing.T, r *trial) {
				t.Helper()
				r.creds = listOverride{CredentialStore: r.creds, list: func(subject, rp string) ([]webauthn.Credential, error) {
					list, err := r.h.creds.List(t.Context(), subject, rp)
					if len(list) == 0 {
						return list, err
					}
					faulty := list[0]
					faulty.Confirmation = state
					if sibling {
						faulty.ID = []byte{1, 2, 3}
						return append(list, faulty), err
					}
					return []webauthn.Credential{faulty}, err
				}}
			}
			t.Run(fmt.Sprintf("begin/state %d/sibling %v", state, sibling), func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, webauthn.KindPasskey, nil)
				r.h.log.reset()
				answer(t, r)
				_, regErr := r.h.rp.BeginRegistration(t.Context(), r.flows, r.creds, r.handles, alice, passkey)
				_, stepErr := r.h.rp.BeginSecondFactor(t.Context(), r.flows, r.creds, r.handles, alice.ID, stepUp)
				for method, err := range map[string]error{"BeginRegistration": regErr, "BeginSecondFactor": stepErr} {
					if ok && err != nil {
						t.Errorf("%s: %v", method, err)
					}
					if !ok {
						requireBeginStoreFault(t, err)
					}
				}
				r.h.log.requireEvents(t)
			})
			for _, kind := range assertions {
				t.Run(fmt.Sprintf("%s/state %d/sibling %v", name(kind), state, sibling), func(t *testing.T) {
					t.Parallel()
					r := newTrial(t, kind, nil)
					r.begin(t)
					r.answer(t)
					answer(t, r)
					err := r.finish(t)
					if ok {
						if err != nil {
							t.Fatal(err)
						}
						return
					}
					r.h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
					r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: alice.ID, Reason: audit.ReasonMalformed})
				})
			}
		}
	}
}

func TestBeginRegistration_KindUnsetRefused(t *testing.T) {
	t.Parallel()
	for _, kind := range []webauthn.CredentialKind{webauthn.KindUnset, 3, 255} {
		h := newHarness(t, nil)
		none := untouchable{t}
		_, err := h.rp.BeginRegistration(t.Context(), h.flows, none, none, alice, webauthn.RegistrationOptions{Kind: kind, Purpose: purpose})
		if err == nil || isAnySentinel(err) {
			t.Errorf("kind %d: err = %v, want a plain error", kind, err)
		}
		if puts, _ := h.flows.recorded(); len(puts) != 0 {
			t.Errorf("kind %d: a refused Begin wrote %d flow(s)", kind, len(puts))
		}
	}
}

// An application may store the kind it asked for.
func TestCredentialKind_StoredValues(t *testing.T) {
	t.Parallel()
	if webauthn.KindUnset != 0 || webauthn.Passkey != 1 || webauthn.SecurityKey != 2 {
		t.Errorf("KindUnset, Passkey, SecurityKey = %d, %d, %d; want 0, 1, 2", webauthn.KindUnset, webauthn.Passkey, webauthn.SecurityKey)
	}
}

// Every credential is stored with one of these numbers.
func TestConfirmation_StoredValues(t *testing.T) {
	t.Parallel()
	if webauthn.ConfirmationUnset != 0 || webauthn.Confirmed != 1 || webauthn.Unconfirmed != 2 {
		t.Errorf("ConfirmationUnset, Confirmed, Unconfirmed = %d, %d, %d; want 0, 1, 2",
			webauthn.ConfirmationUnset, webauthn.Confirmed, webauthn.Unconfirmed)
	}
}
