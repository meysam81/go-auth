package session

import (
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
)

// State of a family. The numbers are persisted and never change.
type State uint8

// The states of a family.
const (
	StateUnset   State = iota // never valid; a stored one is a store fault
	StatePending              // written, not yet activated: invalid, unlisted, swept by revokes
	StateActive
	StateRevoked
)

// TokenState of one token row. The numbers are persisted and never change.
type TokenState uint8

// The states of a token row.
const (
	TokenUnset   TokenState = iota // never valid; a stored one is a store fault
	TokenCurrent                   // the head token of a family
	TokenPending                   // written by a mint or a rotation that has not finished
	TokenRotated                   // presented again it replays or ends the family
)

// Record is one family: all mutable state of one sign-in.
type Record struct {
	Family      string
	Subject     string
	State       State
	Generation  uint64 // of the head token, from 1
	Methods     []amr.Method
	Proofs      []amr.Proof
	Fingerprint amr.Fingerprint
	// FederatedStandIn records that the family was minted under the federated
	// waiver. Create writes it; no other method changes it.
	FederatedStandIn bool
	AuthTime         time.Time
	CreatedAt        time.Time
	ActivateBy       time.Time // CreatedAt + Config.Deadline; a pending family cannot be activated at or after it
	LastSeenAt       time.Time
	ExpiresAt        time.Time // absolute; never extended
	RevokedAt        time.Time
	Attrs            keyring.Sealed // zeroed by revoke and purge
	AttrsVersion     uint16
	AttrsRev         uint64
}

// TokenRow is one token of a family, stored as a digest.
type TokenRow struct {
	Digest     keyring.Digest
	Family     string
	Generation uint64
	State      TokenState
	CreatedAt  time.Time
	RotatedAt  time.Time
	Successor  keyring.Sealed // the sealed next token; read only inside the grace window
}

// Session is a verified family as the application may see it.
type Session struct {
	Family     string
	Subject    string
	Methods    []amr.Method
	Proofs     []amr.Proof // the credentials the sign-in and later steps proved
	AuthTime   time.Time
	CreatedAt  time.Time
	ExpiresAt  time.Time
	IdleAt     time.Time // the earlier of ExpiresAt and the instant it ends unused
	Generation uint64
	Attrs      Attrs
	// FederatedStandIn is Record.FederatedStandIn, so that an application can
	// find and revoke the sessions a provider was allowed to stand in for.
	FederatedStandIn bool
}

// Issued carries a token that left the process only after activation.
type Issued struct {
	Token    keyring.Secret
	Session  Session
	Replaced string // the family ended by Mint, "" if none
}

// Info is one row of a device list.
type Info struct {
	Family     string
	Methods    []amr.Method
	AuthTime   time.Time
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	// FederatedStandIn is Record.FederatedStandIn.
	FederatedStandIn bool
}
