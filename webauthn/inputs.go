package webauthn

import (
	"bytes"
	"encoding/binary"

	"github.com/meysam81/go-auth/v2/amr"
)

// ProofOf is the proof that names a stored credential. Verified.Proof and every id
// in [FingerprintInputs] are built by it, so the two always agree.
//
// The id is the credential ID followed by CreatedAt as 8 bytes, big-endian unix
// microseconds. The authenticator chooses the credential ID, so on its own it is
// not new on every change: a client that invents IDs could remove a credential,
// register the ID again and restore the account's earlier fingerprint. Session
// records hold the id; the layout never changes.
func ProofOf(c Credential) amr.Proof {
	return amr.Proof{
		Kind: amr.PasskeyInput,
		ID:   binary.BigEndian.AppendUint64(bytes.Clone(c.ID), uint64(c.CreatedAt.UnixMicro())),
	}
}

// FingerprintInputs answers the passkey kind of [amr.CredentialState]. Every
// credential is held; one that is marked clone-suspected or is not Confirmed is
// suspended as well: it proves nothing, and still raises the subject's floor.
//
// Pass every credential of the subject that can sign in, for every RP ID the
// application accepts, marked and unconfirmed ones included. One that is left out
// is not held: with no other factor the floor falls, and a password alone signs
// in. For the same reason return the error of a List that failed, and never pass
// an empty slice in its place: no credentials answers "holds none".
func FingerprintInputs(creds []Credential) amr.Inputs {
	var held, suspended [][]byte
	for i := range creds {
		c := &creds[i]
		id := ProofOf(*c).ID
		if c.CloneSuspectedAt.IsZero() && c.Confirmation == Confirmed {
			held = append(held, id)
			continue
		}
		suspended = append(suspended, id)
	}
	return amr.Held(held...).Suspend(suspended...)
}
