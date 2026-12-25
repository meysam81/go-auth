package session

import (
	"context"

	"github.com/meysam81/go-auth/v2/amr"
)

// Phase says which mint is asking; the zero value is refused.
type Phase uint8

// The phases.
const (
	PhaseUnset Phase = iota
	PhaseSignIn
	PhaseSecondFactor
	PhaseRefresh
	PhaseRecovery
	PhaseReauthentication
)

// signIn reports whether p is one of the phases a Mint may name.
func (p Phase) signIn() bool {
	return p == PhaseSignIn || p == PhaseSecondFactor || p == PhaseRecovery
}

// AdmitRequest is what the account check sees.
type AdmitRequest struct {
	Subject string
	Methods []amr.Method
	State   amr.CredentialState
	Phase   Phase
	Fresh   bool // this sign-in provisioned or linked the account
	// Proofs is the proof list being minted, refreshed or re-authenticated. It
	// names the credential each method rests on, so a waiver can be answered for
	// the one provider link the family rests on.
	Proofs []amr.Proof
	// FederatedStandIn is the family's record at PhaseRefresh and
	// PhaseReauthentication, and false at a sign-in phase.
	FederatedStandIn bool
}

// Verdict of an admission; the zero value refuses.
type Verdict uint8

// The verdicts.
const (
	VerdictRefuse Verdict = iota
	VerdictAdmit
)

// Admission is the application's answer; its zero value refuses.
type Admission struct {
	Verdict Verdict
	Code    string          // the application's refusal code, carried on RefusedError
	Require amr.Requirement // raises the floor the credential state sets; zero keeps the floor
	// FederatedStandsIn is the named waiver: a Federated method meets the floor in
	// place of a held factor. At every phase the application sets it only while the
	// provider's setting allows the stand-in at the moment Admit is asked; the
	// provider is the one whose link AdmitRequest.Proofs names. At a sign-in phase it
	// also needs the decision made at the provider callback, never the method set: a
	// held factor would otherwise be skipped for a connection not allowed to stand
	// in. The callback's decision alone is not enough: a hand-off redeemed after the
	// setting was turned off would mint a waived session after the revoke. At
	// PhaseRefresh and PhaseReauthentication it applies only to a family whose
	// record carries the waiver: the application also checks
	// AdmitRequest.FederatedStandIn.
	FederatedStandsIn bool
}

// Admitter is the account check, asked at every mint and refresh after a credential verified.
type Admitter interface {
	// Admit may do I/O; an error is an infrastructure failure, never a refusal or a pass.
	Admit(ctx context.Context, r AdmitRequest) (Admission, error)
}

type admitAll struct{}

func (admitAll) Admit(context.Context, AdmitRequest) (Admission, error) {
	return Admission{Verdict: VerdictAdmit}, nil
}

// AdmitAll declares, by name, that the application has no account state that refuses a session.
//
// It keeps the floor the credential state sets and never waives a held factor.
func AdmitAll() Admitter { return admitAll{} }
