package webauthn_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// allKinds are the three ceremonies, by the kind of their flow.
var allKinds = []string{webauthn.KindRegistration, webauthn.KindPasskey, webauthn.KindSecondFactor}

// assertions are the two ceremonies that need a stored credential.
var assertions = allKinds[1:]

// trial runs one ceremony for alice, step by step. A test changes any part of it
// between the steps: the authenticator's answer, the stores, what the caller
// expects.
type trial struct {
	kind    string
	h       *harness
	a       *webauthntest.Authenticator
	flows   store.FlowStore
	creds   webauthn.CredentialStore
	handles webauthn.HandleStore

	registration webauthn.RegistrationOptions
	secondFactor webauthn.SecondFactorOptions

	begun      webauthn.Begun
	expect     webauthn.Expect
	response   []byte
	credential webauthn.Credential // what FinishRegistration returned
	verified   webauthn.Verified   // what another Finish returned
}

// newTrial returns a trial of kind with a new relying party. The authenticator
// verifies the user and holds a discoverable credential unless cfg says
// otherwise; for an assertion it is enrolled for alice.
func newTrial(t *testing.T, kind string, cfg *webauthntest.AuthenticatorConfig) *trial {
	t.Helper()
	if cfg == nil {
		cfg = &webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true}
	}
	h := newHarness(t, nil)
	r := &trial{
		kind: kind, h: h, a: newAuthenticator(t, *cfg), flows: h.flows, creds: h.creds, handles: h.creds,
		registration: passkey, secondFactor: stepUp,
	}
	if kind != webauthn.KindRegistration {
		opts := passkey
		if !cfg.UserVerified {
			opts = securityKey
		}
		if _, err := h.attempt(t, r.a, alice, opts, nil); err != nil {
			t.Fatalf("enroll: %v", err)
		}
	}
	return r
}

func (r *trial) begin(t *testing.T) {
	t.Helper()
	if err := r.tryBegin(t); err != nil {
		t.Fatalf("begin %s: %v", r.kind, err)
	}
}

func (r *trial) tryBegin(t *testing.T) (err error) {
	t.Helper()
	switch r.kind {
	case webauthn.KindRegistration:
		r.begun, err = r.h.rp.BeginRegistration(t.Context(), r.flows, r.creds, r.handles, alice, r.registration)
		r.expect = webauthn.Expect{FlowID: r.begun.FlowID, Purpose: r.registration.Purpose, Subject: alice.ID}
	case webauthn.KindPasskey:
		r.begun, err = r.h.rp.BeginPasskey(t.Context(), r.flows, signIn)
		r.expect = webauthn.Expect{FlowID: r.begun.FlowID, Purpose: signInPurpose}
	default:
		r.begun, err = r.h.rp.BeginSecondFactor(t.Context(), r.flows, r.creds, r.handles, alice.ID, r.secondFactor)
		r.expect = webauthn.Expect{FlowID: r.begun.FlowID, Purpose: r.secondFactor.Purpose, Subject: alice.ID}
	}
	return err
}

func (r *trial) answer(t *testing.T, tampers ...webauthntest.Tamper) {
	t.Helper()
	if r.kind == webauthn.KindRegistration {
		r.response = respond(t, r.a, r.begun, tampers...)
		return
	}
	r.response = assertion(t, r.a, r.begun, tampers...)
}

// finish runs the Finish. The events the harness holds afterwards are those of
// this call alone. A value beside an error is a failure of the test.
func (r *trial) finish(t *testing.T) error {
	t.Helper()
	return r.finishIn(t.Context(), t)
}

// finishIn is finish for a request whose context is ctx.
func (r *trial) finishIn(ctx context.Context, t *testing.T) error {
	t.Helper()
	r.h.log.reset()
	r.credential, r.verified = webauthn.Credential{}, webauthn.Verified{}
	var err error
	switch r.kind {
	case webauthn.KindRegistration:
		r.credential, err = r.h.rp.FinishRegistration(ctx, r.flows, r.creds, r.expect, r.response)
	case webauthn.KindPasskey:
		r.verified, err = r.h.rp.FinishPasskey(ctx, r.flows, r.creds, r.handles, r.expect, r.response)
	default:
		r.verified, err = r.h.rp.FinishSecondFactor(ctx, r.flows, r.creds, r.expect, r.response)
	}
	if err != nil && (!reflect.DeepEqual(r.credential, webauthn.Credential{}) || !reflect.DeepEqual(r.verified, webauthn.Verified{})) {
		t.Fatalf("Finish returned %+v %+v beside the error %v", r.credential, r.verified, err)
	}
	return err
}

// run begins the ceremony, answers it with tampers and finishes it.
func (r *trial) run(t *testing.T, tampers ...webauthntest.Tamper) error {
	t.Helper()
	r.begin(t)
	r.answer(t, tampers...)
	return r.finish(t)
}

// runEdited is run with the response edited in between.
func (r *trial) runEdited(t *testing.T, edit func(response []byte) []byte) error {
	t.Helper()
	r.begin(t)
	r.answer(t)
	r.response = edit(r.response)
	return r.finish(t)
}

// requireSpent fails unless the flow of the last Begin is consumed: the good
// answer to it is refused.
func (r *trial) requireSpent(t *testing.T) {
	t.Helper()
	r.answer(t)
	requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
}

// editResponse decodes the members inside response, lets edit change them, and
// encodes the result.
func editResponse(t *testing.T, resp []byte, edit func(map[string]json.RawMessage)) []byte {
	t.Helper()
	return editJSON(t, resp, func(top map[string]json.RawMessage) {
		var inner map[string]json.RawMessage
		if err := json.Unmarshal(top["response"], &inner); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		edit(inner)
		b, err := json.Marshal(inner)
		if err != nil {
			t.Fatalf("encode response: %v", err)
		}
		top["response"] = b
	})
}

func name(kind string) string {
	return []string{"registration", "passkey", "second factor"}[slices.Index(allKinds, kind)]
}
