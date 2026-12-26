package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
)

// SecondFactorOptions selects how a second-factor or step-up assertion is
// requested.
type SecondFactorOptions struct {
	Purpose   string // e.g. "login", "stepup"; bound into the flow, FinishSecondFactor's Expect must name it
	RequireUV bool   // user verification "required" instead of "preferred"

	// TrustUserVerification says the application has verified another factor of
	// this subject in the same exchange, such as the password. The assertion may
	// then establish the credential's user verification; see FinishSecondFactor.
	// Never set it for a step-up that rests on the session alone.
	TrustUserVerification bool
}

// BeginSecondFactor starts an assertion for subject, whom the caller has
// already authenticated: a second factor after a password sign-in, or a
// step-up within a session. The options list exactly the subject's
// credentials for this RP ID in allowCredentials and set user verification to
// "preferred", or "required" when opts.RequireUV is set. It writes one flow
// that FinishSecondFactor consumes.
//
// A subject with no credential for this RP ID is ErrInvalidCredentials; no
// flow is written and no user handle created. Decide whether a subject must
// pass a second factor from your own records, never from this error: a
// subject your records hold as enrolled whose Begin fails, for any reason, is
// refused, never let through without the factor. A subject that is not 1 to 255
// bytes of UTF-8 without a NUL byte, or an empty opts.Purpose, is a programming
// error: Begin returns a plain error and writes nothing. A store error is
// returned wrapped, and a user handle or stored credential that fails the store
// contract is a store fault: both are infrastructure failures that match no
// sentinel. Error text is for logs, never for a client.
func (rp *RP) BeginSecondFactor(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, subject string, opts SecondFactorOptions) (Begun, error) {
	if err := rp.usable(); err != nil {
		return Begun{}, err
	}
	if err := checkSubject(subject); err != nil {
		return Begun{}, err
	}
	if opts.Purpose == "" {
		return Begun{}, errors.New("webauthn: purpose is required")
	}
	list, err := rp.credentials(ctx, creds, subject)
	if err != nil {
		return Begun{}, err
	}
	if len(list) == 0 {
		return Begun{}, rp.refused(ctx, ceremony{purpose: opts.Purpose, subject: subject},
			fail(ErrInvalidCredentials, audit.ReasonUnknown, "subject holds no credential for this RP ID", nil))
	}
	handle, err := ensureHandle(ctx, handles, subject)
	if err != nil {
		return Begun{}, err
	}

	uv := protocol.VerificationPreferred
	if opts.RequireUV {
		uv = protocol.VerificationRequired
	}
	// BeginLogin lists the adapter's credentials in allowCredentials and
	// records them, with the user handle, in the session.
	request, session, err := rp.wa.BeginLogin(newUser(handle, "", "", list), gowebauthn.WithUserVerification(uv))
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: begin second factor: %w", err)
	}
	options, err := json.Marshal(request.Response)
	if err != nil {
		return Begun{}, fmt.Errorf("webauthn: encode request options: %w", err)
	}
	id, err := rp.putFlow(ctx, flows, KindSecondFactor, &flowPayload{
		Purpose:   opts.Purpose,
		Subject:   subject,
		Handle:    handle,
		RPID:      rp.id,
		RequireUV: session.UserVerification == protocol.VerificationRequired,
		TrustUV:   opts.TrustUserVerification,
		Session:   *session,
	})
	if err != nil {
		return Begun{}, err
	}
	return Begun{FlowID: id, Options: options, Mediation: string(request.Mediation)}, nil
}

// FinishSecondFactor verifies response, the browser's
// PublicKeyCredential.toJSON() of an assertion, against the flow e names.
// e.Subject must name the subject BeginSecondFactor was called for.
//
// The credential must be one the options listed and one the subject still
// holds for this RP ID. A credential of another subject or RP ID, or one
// registered or removed since Begin, is ErrInvalidCredentials, never
// ErrUnknownCredential: the caller already knows the subject. go-webauthn also
// requires the subject to still hold every credential the options listed, so
// removing any of them fails a ceremony in flight; a fresh Begin lists what
// remains.
//
// Finish enforces what Begin recorded in the flow: user verification is
// required only when Begin's opts.RequireUV was set, and Expect carries no UV
// requirement of its own. Give a UV-required ceremony its own purpose, or
// check Verified.UserVerified.
//
// Verified.Methods holds mfa only when this assertion verified the user and the
// credential's UVInitialized was already true (WebAuthn Level 3 section 7.2 step
// 24). It becomes true at a registration that verified the user, or here, when
// Begin's opts.TrustUserVerification was set, this assertion verified the user and
// the credential is Confirmed; that assertion still reports no mfa. Otherwise a
// security key registered without a PIN and then stolen could be given one by the
// thief, and would pass for two factors. The cost falls on a credential registered
// without user verification: until it was once used beside the password, its
// sign-in is one factor.
//
// A valid signature whose counter did not advance past a non-zero stored
// counter marks a credential that is not backup eligible clone-suspected and is
// ErrCloneSuspected; a
// valid signature of a credential already marked is ErrCloneSuspected too,
// with no new mark and no recorded use. Either is a *CloneSuspectedError. Every
// other verification failure is ErrInvalidCredentials: a response larger than
// 64 KiB, one from an origin that is not a configured one byte for byte, one with
// a base64url member that is not the one spelling of its bytes (see
// FinishRegistration), and an assertion the store did not record included. A store error is
// returned wrapped. The flow is consumed by every attempt that reaches it, a
// response that fails to parse included. That Take and the mark must persist
// when Finish fails: pass a FlowStore outside any transaction you roll back on
// failure, and commit MarkCloneSuspected (or give it a store of its own)
// before rolling back. Error text is for logs, never for a client.
func (rp *RP) FinishSecondFactor(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Verified, error) {
	if err := rp.usable(); err != nil {
		return Verified{}, err
	}
	if err := checkExpected(e); err != nil {
		return Verified{}, err
	}
	v, regressed, err := rp.finishSecondFactor(ctx, flows, creds, e, response)
	if err != nil {
		return Verified{}, rp.refused(ctx, ceremony{purpose: e.Purpose, subject: e.Subject}, err)
	}
	if err := rp.record(ctx, audit.SecondFactorVerified{
		Subject: v.Subject, CredentialRef: audit.CredentialRef(v.CredentialID),
		UserVerified: v.UserVerified, CounterRegressed: regressed,
	}); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// finishSecondFactor is FinishSecondFactor without its event. It reports whether
// the counter of a backup-eligible credential did not advance.
func (rp *RP) finishSecondFactor(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Verified, bool, error) {
	if len(response) > maxResponseSize {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonInput, "response larger than 64 KiB", nil)
	}
	p, err := rp.takeFlow(ctx, flows, e, KindSecondFactor)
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

	// Looked up among the credentials the subject holds now: one removed
	// since Begin is simply absent.
	list, err := rp.credentials(ctx, creds, p.Subject)
	if err != nil {
		return Verified{}, false, refuseStoreFault(err)
	}
	i := indexOf(list, parsed.RawID)
	if i < 0 {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonUnknown, "credential not among the subject's credentials for this RP ID", nil)
	}
	err = refuseStoredKey(list[i].PublicKey)
	if err != nil {
		return Verified{}, false, err
	}
	u := newUser(p.Handle, "", "", list)
	u.creds[i] = assertionCredential(&list[i], parsed.Response.AuthenticatorData.Flags)

	// go-webauthn checks that the subject holds every credential the session
	// listed and that this one was listed, the user handle when the response
	// carries one, the challenge, type, origin, crossOrigin and topOrigin, the
	// RP ID hash, UP, UV when the session requires it, the signature
	// (canonical DER for ECDSA), BE against the credential's and BE=0 with
	// BS=1. Its *protocol.ErrorUnknownCredential, like every refusal here, is
	// ErrInvalidCredentials.
	if _, err = rp.wa.ValidateLogin(u, p.Session, parsed); err != nil {
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonSignature, "assertion refused", err)
	}
	return rp.settle(ctx, creds, list[i], &parsed.Response.AuthenticatorData, p.TrustUV, rp.now())
}
