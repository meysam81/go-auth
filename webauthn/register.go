package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// RegistrationOptions selects what a registration creates.
type RegistrationOptions struct {
	Kind        CredentialKind
	Purpose     string // bound into the flow; FinishRegistration's Expect must name it
	Conditional bool   // mediation "conditional" (an upgrade after a password sign-in); Passkey only. Stored Unconfirmed
}

// BeginRegistration starts adding a credential for sub, a subject the caller
// has already authenticated. It creates the subject's user handle on first
// use, lists the subject's credentials in excludeCredentials, and writes one
// flow that FinishRegistration consumes.
//
// A sub.ID that is not 1 to 255 bytes of UTF-8 without a NUL byte, an empty
// sub.Name or opts.Purpose, a Kind other than Passkey or SecurityKey, or a
// conditional SecurityKey, is a programming error: Begin returns a plain error
// and writes nothing. A store error is returned wrapped, and a user handle or
// stored credential that fails the store contract is a store fault: both are
// infrastructure failures that match no sentinel.
func (rp *RP) BeginRegistration(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, sub Subject, opts RegistrationOptions) (Begun, error) {
	if err := rp.usable(); err != nil {
		return Begun{}, err
	}
	if err := validateRegistration(sub, opts); err != nil {
		return Begun{}, err
	}
	handle, err := ensureHandle(ctx, handles, sub.ID)
	if err != nil {
		return Begun{}, err
	}
	existing, err := rp.credentials(ctx, creds, sub.ID)
	if err != nil {
		return Begun{}, err
	}

	u := newUser(handle, sub.Name, sub.DisplayName, existing)
	mediation := protocol.MediationDefault
	if opts.Conditional {
		mediation = protocol.MediationConditional
	}
	creation, session, err := rp.wa.BeginMediatedRegistration(u, mediation, rp.registrationOptions(u, opts)...)
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: begin registration: %w", err)
	}
	options, err := json.Marshal(creation.Response)
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: encode creation options: %w", err)
	}
	id, err := rp.putFlow(ctx, flows, KindRegistration, &flowPayload{
		Purpose:   opts.Purpose,
		Subject:   sub.ID,
		Handle:    handle,
		RPID:      rp.id,
		RequireUV: session.UserVerification == protocol.VerificationRequired,

		Conditional: opts.Conditional,

		Session: *session,
	})
	if err != nil {
		return Begun{}, err
	}
	return Begun{FlowID: id, Options: options, Mediation: string(creation.Mediation)}, nil
}

func validateRegistration(sub Subject, opts RegistrationOptions) error {
	if err := checkSubject(sub.ID); err != nil {
		return err
	}
	switch {
	case sub.Name == "":
		return errors.New("webauthn: subject name is required")
	case opts.Purpose == "":
		return errors.New("webauthn: purpose is required")
	case opts.Kind != Passkey && opts.Kind != SecurityKey:
		return fmt.Errorf("webauthn: unknown credential kind %d", opts.Kind)
	case opts.Conditional && opts.Kind != Passkey:
		// Conditional create is a password manager upgrading a password
		// sign-in to a passkey, and it skips user presence.
		return errors.New("webauthn: only a passkey registration can be conditional")
	}
	return nil
}

// registrationOptions returns the creation options for opts: the configured
// algorithms only, credProps, no attestation, the subject's credentials
// excluded. A passkey requires a resident key and user verification (preferred
// for a conditional create); a security key discourages a resident key,
// prefers user verification and carries the security-key hint.
func (rp *RP) registrationOptions(u *user, opts RegistrationOptions) []gowebauthn.RegistrationOption {
	params := make([]protocol.CredentialParameter, len(rp.algorithms))
	for i, alg := range rp.algorithms {
		params[i] = protocol.CredentialParameter{
			Type:      protocol.PublicKeyCredentialType,
			Algorithm: webauthncose.COSEAlgorithmIdentifier(alg),
		}
	}
	common := []gowebauthn.RegistrationOption{
		gowebauthn.WithExclusions(u.descriptors()),
		gowebauthn.WithCredentialParameters(params),
		gowebauthn.WithExtensions(gowebauthn.WithExtensionCredProps()),
		gowebauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	}

	if opts.Kind == Passkey {
		uv := protocol.VerificationRequired
		if opts.Conditional {
			uv = protocol.VerificationPreferred
		}
		return append(common,
			gowebauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: uv}),
			gowebauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	}
	return append(common,
		gowebauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationPreferred}),
		gowebauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementDiscouraged),
		gowebauthn.WithPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{protocol.PublicKeyCredentialHintSecurityKey}))
}

// FinishRegistration verifies response, the browser's
// PublicKeyCredential.toJSON() of the new credential, against the flow e
// names, and stores the credential.
//
// A conditional create is stored Unconfirmed and with UVInitialized false,
// whatever its flags say: it asks for no gesture, so it shows neither that the
// owner wants the key nor that a person was verified. A registration proves
// nothing about the session either: no signature of the new key is checked, so
// never add a method to a session because one succeeded.
//
// Every verification failure is ErrInvalidCredentials, a response larger than
// 64 KiB included, one from an origin that is not a configured one byte for
// byte, and one with a base64url member that is padded, broken over lines or
// otherwise not the one spelling of its bytes, which toJSON() always sends. An
// attestation is refused as well, since none was requested, and so are an RSA key
// under 2048 or over 8192 bits and an Ed25519 key of small order, under which
// anyone can sign. A credential ID any subject already holds is returned so
// that errors.Is(err, store.ErrDuplicate) holds; the application must not
// resolve it by re-binding the credential. Any other store error is returned
// wrapped. The flow is consumed by every attempt that reaches it, a response
// that fails to parse included, and that Take must persist when Finish fails:
// pass a FlowStore outside any transaction you roll back on failure.
func (rp *RP) FinishRegistration(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Credential, error) {
	if err := rp.usable(); err != nil {
		return Credential{}, err
	}
	if err := checkExpected(e); err != nil {
		return Credential{}, err
	}
	c, err := rp.finishRegistration(ctx, flows, creds, e, response)
	if err != nil {
		return Credential{}, rp.refused(ctx, ceremony{purpose: e.Purpose, subject: e.Subject}, err)
	}
	return c, nil
}

// finishRegistration is FinishRegistration without the event of a refusal.
func (rp *RP) finishRegistration(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Credential, error) {
	if len(response) > maxResponseSize {
		return Credential{}, fail(ErrInvalidCredentials, audit.ReasonInput, "response larger than 64 KiB", nil)
	}
	p, err := rp.takeFlow(ctx, flows, e, KindRegistration)
	if err != nil {
		return Credential{}, err
	}
	err = refuseUnreadable(response)
	if err != nil {
		return Credential{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Credential{}, fail(ErrInvalidCredentials, audit.ReasonMalformed, "unreadable registration response", err)
	}
	err = rp.exactOrigin(parsed.Response.CollectedClientData.Origin)
	if err != nil {
		return Credential{}, err
	}
	attested := &parsed.Response.AttestationObject
	err = acceptAttestation(attested)
	if err != nil {
		return Credential{}, err
	}
	alg, err := attestedKey(attested.AuthData.AttData.CredentialPublicKey)
	if err != nil {
		return Credential{}, err
	}
	// go-webauthn checks the challenge, type, origin, crossOrigin and
	// topOrigin, the RP ID hash, UP (unless conditional), UV when the session
	// requires it, the key's algorithm against the session's credParams, and
	// BE=0 with BS=1.
	got, err := rp.wa.CreateCredential(newUser(p.Handle, "", "", nil), p.Session, parsed)
	if err != nil {
		return Credential{}, fail(ErrInvalidCredentials, audit.ReasonClaims, "registration response refused", err)
	}

	c := Credential{
		Version:        CurrentVersion,
		ID:             got.ID,
		Subject:        p.Subject,
		RPID:           rp.id,
		PublicKey:      got.PublicKey,
		Algorithm:      alg,
		SignCount:      got.Authenticator.SignCount,
		BackupEligible: got.Flags.BackupEligible,
		BackupState:    got.Flags.BackupState,
		UVInitialized:  got.Flags.UserVerified && !p.Conditional,
		Confirmation:   Confirmed,
		Discoverable:   got.Extensions.RK,
		// As exact as a store keeps it: ProofOf must give one id before and after.
		CreatedAt: rp.now().Truncate(time.Microsecond),
	}
	if p.Conditional {
		// Nothing shows that a person was asked for anything: whoever holds the
		// session could have answered with a software authenticator.
		c.Confirmation = Unconfirmed
	}
	copy(c.AAGUID[:], got.Authenticator.AAGUID)
	for _, t := range got.Transport {
		c.Transports = append(c.Transports, string(t))
	}

	// The event goes first: the store has no delete, so a credential could
	// otherwise exist without one.
	registered := audit.PasskeyRegistered{
		Subject: c.Subject, CredentialRef: audit.CredentialRef(c.ID), UserVerified: got.Flags.UserVerified,
	}
	err = rp.record(ctx, registered)
	if err != nil {
		return Credential{}, err
	}
	if err = creds.Insert(ctx, c); err != nil {
		if verdicts.Is(err, store.ErrDuplicate) {
			return Credential{}, &duplicateError{store: err.Error()}
		}
		return Credential{}, infra("insert credential", err)
	}
	return c, nil
}
