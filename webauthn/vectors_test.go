package webauthn_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// fixedChallenge is a FlowStore whose flows ask for a challenge that was fixed
// before they began.
type fixedChallenge struct {
	store.FlowStore
	challenge []byte
}

func (s fixedChallenge) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	f, err := s.FlowStore.Take(ctx, id, kind, now)
	if err != nil {
		return f, err
	}
	return webauthn.RewriteChallenge(f, s.challenge)
}

// toJSON is the PublicKeyCredential.toJSON() of a response with these members.
func toJSON(tb testing.TB, id []byte, members map[string][]byte) []byte {
	tb.Helper()
	inner := make(map[string]string, len(members))
	for name, value := range members {
		inner[name] = base64.RawURLEncoding.EncodeToString(value)
	}
	encoded := base64.RawURLEncoding.EncodeToString(id)
	b, err := json.Marshal(map[string]any{
		"id": encoded, "rawId": encoded, "type": "public-key", "response": inner, "clientExtensionResults": struct{}{},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// newVectorTrial is a trial on the relying party of the vectors, before Begin.
func newVectorTrial(t *testing.T, kind string, challenge []byte) *trial {
	t.Helper()
	h := newHarness(t, func(c *webauthn.Config) { c.RPID, c.Origins = "example.org", []string{"https://example.org"} })
	return &trial{
		kind: kind, h: h, flows: fixedChallenge{h.flows, challenge}, creds: h.creds, handles: h.creds,
		registration: securityKey, secondFactor: stepUp,
	}
}

func (v *vector) register(t *testing.T) (*trial, error) {
	t.Helper()
	r := newVectorTrial(t, webauthn.KindRegistration, v.create.challenge)
	r.begin(t)
	r.response = toJSON(t, v.id, map[string][]byte{
		"clientDataJSON": v.create.clientData, "attestationObject": v.create.attestationObject,
	})
	err := r.finish(t)
	return r, err //nolint:nilnil // the trial holds what the refusal left behind
}

// assert runs the authentication half against the stores of r.
func (v *vector) assert(t *testing.T, r *trial) error {
	t.Helper()
	r.kind, r.flows = webauthn.KindSecondFactor, fixedChallenge{r.h.flows, v.get.challenge}
	r.begin(t)
	r.response = toJSON(t, v.id, map[string][]byte{
		"clientDataJSON": v.get.clientData, "authenticatorData": v.get.authData, "signature": v.get.signature,
	})
	return r.finish(t)
}

// attested parses the authenticator data of the registration, apart from the
// package.
func (v *vector) attested(t *testing.T) protocol.AuthenticatorData {
	t.Helper()
	parsed, err := protocol.ParseCredentialCreationResponseBytes(toJSON(t, v.id, map[string][]byte{
		"clientDataJSON": v.create.clientData, "attestationObject": v.create.attestationObject,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Response.AttestationObject.AuthData
}

// stored returns a trial whose store holds the vector's credential, for a
// registration that the package refuses.
func (v *vector) stored(t *testing.T, alg int) *trial {
	t.Helper()
	r := newVectorTrial(t, webauthn.KindSecondFactor, v.get.challenge)
	data := v.attested(t)
	if err := r.h.creds.Insert(t.Context(), webauthn.Credential{
		Version: webauthn.CurrentVersion, ID: v.id, Subject: alice.ID, RPID: "example.org",
		PublicKey: data.AttData.CredentialPublicKey, Algorithm: alg, SignCount: data.Counter,
		BackupEligible: data.Flags.HasBackupEligible(), BackupState: data.Flags.HasBackupState(),
		Confirmation: webauthn.Confirmed, CreatedAt: r.h.clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

// The vectors of W3C WebAuthn Level 3 section 16, with the outcome of a relying
// party that asks for no attestation and allows no cross-origin use. No vector is
// left out.
func TestWebAuthnVectors(t *testing.T) {
	t.Parallel()
	type outcome struct {
		register, assert audit.Reason // "" is accepted
		alg              int
	}
	want := map[string]outcome{
		"16.2": {alg: -7}, "16.6": {alg: -7},
		"16.3": {register: audit.ReasonInput}, // self attestation that names its AAGUID
		"16.4": {register: audit.ReasonClaims, assert: audit.ReasonSignature, alg: -7},
		"16.5": {register: audit.ReasonClaims, assert: audit.ReasonSignature, alg: -7},
		"16.7": {register: audit.ReasonInput}, "16.8": {register: audit.ReasonInput}, "16.9": {register: audit.ReasonInput},
		"16.10": {register: audit.ReasonInput, alg: -257}, "16.11": {register: audit.ReasonInput, alg: -8},
		"16.12": {register: audit.ReasonInput}, "16.13": {register: audit.ReasonInput}, "16.14": {register: audit.ReasonInput},
		"16.15": {register: audit.ReasonInput}, "16.16": {register: audit.ReasonInput},
	}
	if len(vectors) != len(want) {
		t.Errorf("%d vectors, want %d", len(vectors), len(want))
	}
	for i := range vectors {
		v := &vectors[i]
		t.Run(v.section+" "+v.title, func(t *testing.T) {
			t.Parallel()
			w, ok := want[v.section]
			if !ok {
				t.Fatal("no outcome is stated for this vector")
			}
			r, err := v.register(t)
			if w.register != "" {
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: purpose, Subject: alice.ID, Reason: w.register})
				if v.get.signature == nil {
					return
				}
				r = v.stored(t, w.alg)
			} else {
				if err != nil {
					t.Fatalf("registration: %v", err)
				}
				data, c := v.attested(t), r.credential
				if c.Algorithm != w.alg || !bytes.Equal(c.ID, v.id) || c.Confirmation != webauthn.Confirmed ||
					c.UVInitialized != data.Flags.HasUserVerified() || c.BackupEligible != data.Flags.HasBackupEligible() ||
					c.BackupState != data.Flags.HasBackupState() || c.SignCount != data.Counter {
					t.Errorf("stored %+v, want the attested data %+v", c, data)
				}
			}
			err = v.assert(t, r)
			if w.assert != "" {
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: stepUpPurpose, Subject: alice.ID, Reason: w.assert})
				return
			}
			if err != nil {
				t.Fatalf("assertion: %v", err)
			}
			if uv := protocol.AuthenticatorFlags(v.get.authData[32]).HasUserVerified(); r.verified.UserVerified != uv || !bytes.Equal(r.verified.CredentialID, v.id) {
				t.Errorf("verified %+v, want the vector's credential and UserVerified %v", r.verified, uv)
			}
			// The same signature over other bytes: the vector's own is what passed.
			v := *v
			v.get.signature = bytes.Clone(v.get.signature)
			v.get.signature[len(v.get.signature)-1] ^= 1
			requireOnly(t, v.assert(t, r), webauthn.ErrInvalidCredentials)
		})
	}
}
