package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// The kinds of flow this package stores: which ceremony wrote it. A Finish
// takes only its own kind. An application names one to [store.TakeFirst].
const (
	KindRegistration = "webauthn.register"
	KindPasskey      = "webauthn.passkey" //nolint:gosec // G101: a flow kind, not a credential
	KindSecondFactor = "webauthn.second_factor"
)

// maxResponseSize bounds the response a Finish reads. A browser's toJSON()
// output is a few KiB; anything past 64 KiB is refused unparsed.
const maxResponseSize = 64 << 10

// flowPayload is the state a Begin writes and its Finish reads. The
// application stores it without interpreting it.
type flowPayload struct {
	Purpose string `json:"purpose"`
	Subject string `json:"subject,omitempty"` // empty for a passkey sign-in
	Handle  []byte `json:"handle,omitempty"`
	RPID    string `json:"rp_id"`

	// RequireUV is the package's own record that the ceremony requires user
	// verification, kept apart from the session go-webauthn enforces it from.
	// takeFlow refuses a payload where the two disagree.
	RequireUV bool `json:"require_uv"`

	// TrustUV is SecondFactorOptions.TrustUserVerification. Conditional is
	// RegistrationOptions.Conditional: kept apart from the mediation in the
	// session, and refused when the two disagree. Each belongs to one ceremony;
	// absent means false.
	TrustUV     bool `json:"trust_uv,omitempty"`
	Conditional bool `json:"conditional,omitempty"`

	Session gowebauthn.SessionData `json:"session"` // go-webauthn's documented JSON form
}

// putFlow stores p as a flow of kind under a fresh ID, expiring one timeout
// from now, and returns the ID.
func (rp *RP) putFlow(ctx context.Context, flows store.FlowStore, kind string, p *flowPayload) (string, error) {
	id, err := store.NewFlowID()
	if err != nil {
		return "", fmt.Errorf("webauthn: %w", err)
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("webauthn: encode flow: %w", err)
	}
	now := rp.now()
	if err = flows.Put(ctx, id, store.Flow{Kind: kind, Payload: payload, ExpiresAt: now.Add(rp.timeout)}, now); err != nil {
		return "", infra("store flow", err)
	}
	return id, nil
}

// takeFlow consumes the flow e names and returns its payload, decoded into a
// fresh value. The flow must be of kind, written by this relying party, for
// e.Purpose and for e.Subject, and agree with what the package itself writes
// (payloadFault). An ID that is not one of the library's is refused without a
// store call, so a client cannot consume a flow of the application's own by
// naming it. Every refusal is ErrInvalidCredentials; a store error other
// than store.ErrNotFound is returned wrapped, as the infrastructure failure it
// is.
func (rp *RP) takeFlow(ctx context.Context, flows store.FlowStore, e Expect, kind string) (flowPayload, error) {
	if !store.ValidFlowID(e.FlowID) {
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "malformed flow ID", nil)
	}
	f, err := flows.Take(ctx, e.FlowID, kind, rp.now())
	switch {
	case verdicts.Is(err, store.ErrNotFound):
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "flow missing, expired, already used or of another ceremony", nil)
	case err != nil:
		return flowPayload{}, infra("take flow", err)
	case f.Kind != kind:
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "store fault: flow of another ceremony", nil)
	}

	var p flowPayload
	if err = json.Unmarshal(f.Payload, &p); err != nil {
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "store fault: unreadable flow payload", err)
	}
	switch {
	case p.RPID != rp.id:
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "flow of another relying party", nil)
	case p.Purpose != e.Purpose:
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "flow for another purpose", nil)
	case p.Subject != e.Subject:
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "flow for another subject", nil)
	}
	if reason := rp.payloadFault(&p, kind); reason != "" {
		return flowPayload{}, fail(ErrInvalidCredentials, audit.ReasonFlow, "store fault: "+reason, nil)
	}
	return p, nil
}

// payloadFault names what in a flow of kind disagrees with what the package
// writes, or returns "". The flow store is the application's, so every value
// the package can derive from its own configuration or from the payload itself
// is checked again: register and second-factor flows name a subject and carry
// the user handle their session was begun for, a second-factor session lists
// the credentials it offered, a passkey flow names no subject and requires
// user verification, the session is for this RP ID and bound to no single
// origin, its algorithms are configured ones, the two user-verification
// records agree, as do the two of a conditional create, the flags of one ceremony
// are not set in another, and it requested no extension but credProps. A session that
// claims more, such as prf or hmac-secret, would let go-webauthn accept that
// extension's output as solicited.
func (rp *RP) payloadFault(p *flowPayload, kind string) string {
	s := &p.Session
	switch {
	case (kind == KindRegistration || kind == KindSecondFactor) && p.Subject == "":
		return "flow names no subject"
	case (kind == KindRegistration || kind == KindSecondFactor) && !bytes.Equal(s.UserID, p.Handle):
		return "session user ID differs from the flow's user handle"
	case kind == KindSecondFactor && len(s.AllowedCredentialIDs) == 0:
		return "second-factor session lists no credentials"
	case kind == KindPasskey && p.Subject != "":
		return "passkey flow names a subject"
	case kind == KindPasskey && !p.RequireUV:
		return "passkey flow without user verification"
	case kind != KindSecondFactor && p.TrustUV:
		return "flow of another ceremony trusts user verification"
	case kind != KindRegistration && p.Conditional:
		return "flow of another ceremony records a conditional create"
	case kind == KindRegistration && p.Conditional != (s.Mediation == protocol.MediationConditional):
		return "conditional create records disagree"
	case s.RelyingPartyID != rp.id:
		return "session for another RP ID"
	case s.Origin != "":
		return "session bound to an origin"
	case p.RequireUV != (s.UserVerification == protocol.VerificationRequired):
		return "user verification records disagree"
	}
	for _, cp := range s.CredParams {
		if !slices.Contains(rp.algorithms, int(cp.Algorithm)) {
			return fmt.Sprintf("session algorithm %d is not configured", cp.Algorithm)
		}
	}
	for _, x := range s.Extensions.Requested {
		if x != protocol.ExtensionCredProps {
			return "session requested an extension the package never requests"
		}
	}
	return ""
}
