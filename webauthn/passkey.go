package webauthn

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// PasskeyOptions selects how a passkey sign-in is offered.
type PasskeyOptions struct {
	Purpose     string // bound into the flow; FinishPasskey's Expect must name it
	Conditional bool   // mediation "conditional" (autofill)
}

// BeginPasskey starts a sign-in with no identifier. The options list no
// credentials and require user verification, so every caller gets the same
// answer whether or not any account exists. It writes one flow that
// FinishPasskey consumes.
//
// An empty opts.Purpose is a programming error: Begin returns a plain error
// and writes nothing. A store error is returned wrapped.
func (rp *RP) BeginPasskey(ctx context.Context, flows store.FlowStore, opts PasskeyOptions) (Begun, error) {
	if err := rp.usable(); err != nil {
		return Begun{}, err
	}
	if opts.Purpose == "" {
		return Begun{}, errors.New("webauthn: purpose is required")
	}
	mediation := protocol.MediationDefault
	if opts.Conditional {
		mediation = protocol.MediationConditional
	}
	request, session, err := rp.wa.BeginDiscoverableMediatedLogin(mediation,
		gowebauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: begin passkey sign-in: %w", err)
	}
	options, err := json.Marshal(request.Response)
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: encode request options: %w", err)
	}
	id, err := rp.putFlow(ctx, flows, KindPasskey, &flowPayload{
		Purpose:   opts.Purpose,
		RPID:      rp.id,
		RequireUV: session.UserVerification == protocol.VerificationRequired,
		Session:   *session,
	})
	if err != nil {
		return Begun{}, err
	}
	return Begun{FlowID: id, Options: options, Mediation: string(request.Mediation)}, nil
}

// FinishPasskey verifies response, the browser's PublicKeyCredential.toJSON()
// of a discoverable assertion, against the flow e names. The subject comes
// from the assertion's user handle, so e.Subject must be empty.
//
// Verified.Methods holds mfa under the rule of FinishSecondFactor. A passkey
// sign-in never establishes user verification: nothing stands beside it. The
// assertion of an Unconfirmed credential verifies like any other; the application
// gives it no session (see FingerprintInputs).
//
// A user handle no subject holds, or a credential ID that subject does not
// hold for this RP ID, is ErrUnknownCredential: the credential's holder may
// tell its authenticator the credential is gone. Finish answers it only to a
// response whose client data (type, challenge, origin, crossOrigin,
// topOrigin) and authenticator data (RP ID hash, UP, UV) pass for this flow;
// those checks run before either store is read. A valid signature whose
// counter did not advance past a non-zero stored counter marks a credential that
// is not backup eligible clone-suspected and is ErrCloneSuspected (a synced
// passkey is copied by design, so for it the event alone says so); a valid signature of a credential
// already marked is ErrCloneSuspected too, with no new mark and no recorded
// use. Either is a *CloneSuspectedError, which names the subject. Every other
// verification failure is ErrInvalidCredentials: a response larger than 64
// KiB, one from an origin that is not a configured one byte for byte, one with a
// base64url member that is not the one spelling of its bytes (see
// FinishRegistration), one without user verification or without a user handle or
// with one longer than 64 bytes, and an assertion the store did not record
// included. A
// store error is returned wrapped. The flow is consumed by every attempt that
// reaches it, a response that fails to parse included. That Take and the mark
// must persist when Finish fails: pass a FlowStore outside any transaction
// you roll back on failure, and commit MarkCloneSuspected (or give it a store
// of its own) before rolling back. Error text is for logs, never for a client.
func (rp *RP) FinishPasskey(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, e Expect, response []byte) (Verified, error) {
	if err := rp.usable(); err != nil {
		return Verified{}, err
	}
	if err := checkExpected(e); err != nil {
		return Verified{}, err
	}
	c := ceremony{purpose: e.Purpose} // the subject is not known until a handle resolves
	v, regressed, err := rp.finishPasskey(ctx, flows, creds, handles, e, response, &c)
	if err != nil {
		return Verified{}, rp.refused(ctx, c, err)
	}
	if err := rp.record(ctx, audit.PasskeySignedIn{
		Subject: v.Subject, CredentialRef: audit.CredentialRef(v.CredentialID),
		UserVerified: v.UserVerified, CounterRegressed: regressed,
	}); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// finishPasskey is FinishPasskey without its event. It names the subject in c
// once the user handle has resolved to one, and reports whether the counter of a
// backup-eligible credential did not advance.
func (rp *RP) finishPasskey(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, e Expect, response []byte, c *ceremony) (Verified, bool, error) {
	if len(response) > maxResponseSize {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonInput, "response larger than 64 KiB", nil)
	}
	p, err := rp.takeFlow(ctx, flows, e, KindPasskey)
	if err != nil {
		return Verified{}, false, err
	}
	err = refuseUnreadable(response)
	if err != nil {
		return Verified{}, false, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonMalformed, "unreadable assertion response", err)
	}
	err = rp.exactOrigin(parsed.Response.CollectedClientData.Origin)
	if err != nil {
		return Verified{}, false, err
	}
	switch n := len(parsed.Response.UserHandle); {
	case n == 0:
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonInput, "discoverable assertion without a user handle", nil)
	case n > userHandleSize:
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonInput, fmt.Sprintf("user handle of %d bytes, longer than 64", n), nil)
	}
	if err = rp.verifyUnkeyed(&p.Session, parsed); err != nil {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonClaims, "assertion refused before lookup", err)
	}

	// go-webauthn calls the handler before verifying the assertion and wraps
	// its error in its own; the handler's outcome is carried out unchanged in
	// lookupErr instead, so an unknown credential, a store fault, a store outage
	// and a refused key each keep their own classification.
	var (
		stored    Credential
		lookupErr error
	)
	handler := func(rawID, handle []byte) (gowebauthn.User, error) {
		if stored, lookupErr = rp.discover(ctx, creds, handles, rawID, handle, c); lookupErr != nil {
			return nil, lookupErr
		}
		lookupErr = refuseStoredKey(stored.PublicKey)
		if lookupErr != nil {
			return nil, lookupErr
		}
		lc := assertionCredential(&stored, parsed.Response.AuthenticatorData.Flags)
		return &user{handle: handle, creds: []gowebauthn.Credential{lc}}, nil
	}
	// go-webauthn checks again what verifyUnkeyed checked (the challenge,
	// type, origin, crossOrigin and topOrigin, the RP ID hash, UP, and UV,
	// which the session requires), then the signature (canonical DER for
	// ECDSA), that the user handle is the handler's user's, BE against the
	// credential's and BE=0 with BS=1.
	_, _, err = rp.wa.ValidatePasskeyLogin(handler, p.Session, parsed)
	switch {
	case lookupErr != nil:
		return Verified{}, false, lookupErr
	case err != nil:
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonSignature, "assertion refused", err)
	}
	return rp.settle(ctx, creds, stored, &parsed.Response.AuthenticatorData, false, rp.now())
}

// verifyUnkeyed runs, before either store is read, the checks that bind a
// passkey assertion to this flow, origin and RP ID: the client data's type,
// challenge, origin, crossOrigin and topOrigin, the RP ID hash, UP and UV. A
// response failing one is ErrInvalidCredentials, never ErrUnknownCredential,
// and neither the credential store nor the handle store sees it.
// go-webauthn's validateLogin (v0.18.2; re-diff on upgrade) runs these again
// with the same inputs. A discoverable session never carries the AppID
// extension, so no AppID hash applies. go-webauthn checks the session's
// expiry itself, before it calls the handler.
//
// This is defense in depth, not secrecy: none of these values is
// authenticated until the signature verifies, which needs the stored key,
// and BeginPasskey hands every caller a flow. Any caller who already holds a
// user handle and a credential ID can still learn whether that pair is held.
func (rp *RP) verifyUnkeyed(s *gowebauthn.SessionData, parsed *protocol.ParsedCredentialAssertionData) error {
	c := rp.wa.Config
	if err := parsed.Response.CollectedClientData.Verify(s.Challenge, protocol.AssertCeremony,
		s.GetOrigins(c.RPOrigins), c.RPOpaqueOrigins, c.RPTopOrigins, c.RPTopOriginVerificationMode, c.RPAllowCrossOrigin); err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(s.GetRelyingPartyID(c.RPID)))
	return parsed.Response.AuthenticatorData.Verify(hash[:], nil, s.UserVerification == protocol.VerificationRequired, true)
}

// discover resolves a discoverable assertion to the stored credential: the user
// handle must resolve to a subject, and the credential ID must be among that
// subject's credentials for this RP ID. Either miss is ErrUnknownCredential. A
// store error is returned wrapped; a subject no store can hold, an empty one
// included, or a listed credential that breaks the store contract is a store
// fault, refused as ErrInvalidCredentials. It names the subject in c once the
// handle resolves.
func (rp *RP) discover(ctx context.Context, creds CredentialStore, handles HandleStore, rawID, handle []byte, c *ceremony) (Credential, error) {
	subject, err := handles.Subject(ctx, handle)
	switch {
	case verdicts.Is(err, store.ErrNotFound):
		return Credential{}, fail(ErrUnknownCredential, audit.ReasonUnknown, "user handle held by no subject", nil)
	case err != nil:
		return Credential{}, infra("resolve user handle", err)
	case subject == "":
		return Credential{}, fail(ErrInvalidCredentials, audit.ReasonMalformed, "store fault: user handle resolves to an empty subject", nil)
	case checkSubject(subject) != nil:
		return Credential{}, fail(ErrInvalidCredentials, audit.ReasonMalformed, "store fault: user handle resolves to a subject no store can hold", nil)
	}
	c.subject = subject
	list, err := rp.credentials(ctx, creds, subject)
	if err != nil {
		return Credential{}, refuseStoreFault(err)
	}
	if i := indexOf(list, rawID); i >= 0 {
		return list[i], nil
	}
	return Credential{}, fail(ErrUnknownCredential, audit.ReasonUnknown, "credential not held by the user handle's subject for this RP ID", nil)
}
