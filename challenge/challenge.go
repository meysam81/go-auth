package challenge

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Class separates budgets and supersession; the zero value is refused. The
// numbers are persisted and never change; a new class is appended.
type Class uint8

// Classes of a challenge.
const (
	ClassUnset      Class = iota
	SignIn                // the second factor after a local first proof
	FederatedSignIn       // the second factor after an upstream identity provider
	StepUp                // a proof for one action of a live session
	Recovery              // a recovery exchange that has spent a recovery code; only Advance makes one
)

// String returns the audit name: sign_in, federated_sign_in, step_up, recovery.
// It is empty for ClassUnset and for a number that is no class.
func (c Class) String() string {
	switch c {
	case SignIn:
		return "sign_in"
	case FederatedSignIn:
		return "federated_sign_in"
	case StepUp:
		return "step_up"
	case Recovery:
		return "recovery"
	default:
		return ""
	}
}

// signIn reports whether c is a sign-in that has spent no recovery code.
func (c Class) signIn() bool { return c == SignIn || c == FederatedSignIn }

// Record is one open challenge.
type Record struct {
	ID            string
	Token         keyring.Digest // digest of the current hand-off token
	Subject       string
	Class         Class
	Action        string // step-up only: the one action it authorizes
	Session       string // step-up only: the session family it belongs to
	Stage         string // the application's step name, empty until Start or a step sets one
	Methods       []amr.Method
	Proofs        []amr.Proof
	Since         amr.Fingerprint
	Facts         []byte // the application's, at most 2 KiB
	Attempts      int
	CreatedAt     time.Time
	ExpiresAt     time.Time
	HardExpiresAt time.Time // no step moves ExpiresAt past it
}

// Binding returns "challenge:" plus the record id: the purpose string for a
// ceremony that proves this challenge and no other.
func (r Record) Binding() string { return "challenge:" + r.ID }

func (r *Record) clone() Record {
	out := *r
	out.Token = bytes.Clone(r.Token)
	out.Methods = slices.Clone(r.Methods)
	out.Proofs = cloneProofs(r.Proofs)
	out.Facts = bytes.Clone(r.Facts)
	return out
}

func cloneProofs(proofs []amr.Proof) []amr.Proof {
	out := slices.Clone(proofs)
	for i := range out {
		out[i].ID = bytes.Clone(out[i].ID)
	}
	return out
}

// Proven is what one verified credential proved, in the request that hands it
// over. The application verified it for the subject of the challenge: Proven
// names no subject, so this package cannot check that.
type Proven struct {
	Methods []amr.Method // hwk and mfa come from one assertion
	Proof   amr.Proof    // the exact credential
}

// StartRequest opens a challenge.
type StartRequest struct {
	Subject string
	Class   Class
	Action  string          // required for StepUp, empty otherwise
	Session string          // required for StepUp, empty otherwise
	Proven  []Proven        // required except for StepUp
	Since   amr.Fingerprint // required except for StepUp: read before the first proof
	Stage   string          // empty for an ordinary second step
	Facts   []byte
}

// Handoff is what the client returns with its next proof.
type Handoff struct {
	Token     keyring.Secret
	ID        string
	ExpiresAt time.Time
}

// Attempt is a spent attempt: verify the proof, then Advance, Complete or drop
// it. The zero value is refused.
type Attempt struct {
	record   Record
	receipts []Receipt // of the counters it was taken from
	recovery bool      // it came from OpenRecovery
}

// Record returns a copy of the challenge the attempt was spent on.
func (a Attempt) Record() Record { return a.record.clone() }

// Step moves a challenge on without completing it.
type Step struct {
	Proven *Proven // nil when the step proved no method of the policy
	Stage  string  // empty keeps the stage
	Facts  []byte  // nil keeps the facts
}

// Completion is what an accepted exchange yields.
type Completion struct {
	Subject string
	Class   Class
	Action  string
	Session string
	Methods []amr.Method
	Proofs  []amr.Proof
	Since   amr.Fingerprint
	Facts   []byte
}

// OneShotRequest is a step-up whose proof arrives with the action itself.
type OneShotRequest struct {
	Subject string
	Session string
	Action  string
	Since   amr.Fingerprint // read before the proof is verified; needed only to reauthenticate
}

// Binding returns the purpose string for a ceremony that proves this session
// and action and no other: "step-up:" plus the base64url SHA-256 of
// keyring.Frame(session, action).
func (r OneShotRequest) Binding() string {
	sum := sha256.Sum256(keyring.Frame([]byte(r.Session), []byte(r.Action)))
	return "step-up:" + base64.RawURLEncoding.EncodeToString(sum[:])
}
