package webauthn

import (
	"context"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// assertionCredential returns stored in go-webauthn's form for verifying an
// assertion whose authenticator data carries flags. go-webauthn refuses an
// assertion whose BE differs from the credential's, so a credential
// keeps its stored BE, which is fixed at creation. An ImportedVersion
// credential has no recorded BE: it is verified with BE and BS of this assertion,
// and settle decides whether to record them. BE=0 with BS=1 is refused by
// go-webauthn either way.
func assertionCredential(stored *Credential, flags protocol.AuthenticatorFlags) gowebauthn.Credential {
	c := *stored
	if c.Version == ImportedVersion {
		c.BackupEligible, c.BackupState = flags.HasBackupEligible(), flags.HasBackupState()
	}
	return libraryCredential(&c)
}

// settle completes an assertion go-webauthn has verified against
// assertionCredential(&stored, asserted.Flags): it refuses a credential
// already marked clone-suspected and applies the counter rule, records the
// assertion and returns the verified facts, and whether the counter of a
// backup-eligible credential did not advance.
//
// The mark is written whatever becomes of the request: a client that hangs up must
// not be able to lose it. The store is called with a context that keeps the values
// of ctx and not its cancellation, and that ends after markTimeout.
//
// A clone suspicion leaves its own event, after the mark: the typed error stands
// also when that event is lost, because the owner must still be told.
//
// trustUV says that the application verified another factor beside this assertion.
//
// asserted is the assertion's own authenticator data. The credential
// go-webauthn returns is not read: its UV flag is the stored uvInitialized
// latch, not this assertion's, and after a regression its counter is the
// stored one.
func (rp *RP) settle(ctx context.Context, creds CredentialStore, stored Credential, asserted *protocol.AuthenticatorData, trustUV bool, now time.Time) (Verified, bool, error) {
	// A marked credential stays refused, whatever its counter, until the
	// application clears the mark: a clone that signs past the stored counter,
	// or the real authenticator, would otherwise sign in again. The signature
	// verified, so the refusal is no oracle; it neither marks again nor
	// records a use.
	if !stored.CloneSuspectedAt.IsZero() {
		return Verified{}, false, rp.cloneSuspected(ctx, &CloneSuspectedError{
			Subject: stored.Subject, CredentialID: stored.ID,
			reason: "credential marked clone-suspected at " + stored.CloneSuspectedAt.UTC().Format(time.RFC3339),
		})
	}
	// Both zero is an authenticator that never counts; a counter above the stored
	// one advances. Anything else, with a non-zero stored counter, went backwards
	// or stood still.
	received := asserted.Counter
	regressed := stored.SignCount != 0 && received <= stored.SignCount
	// A synced passkey is copied between devices by design, so its counter is no
	// evidence of a clone, and a mark would lock its owner out: the regression is
	// only logged. The backup eligibility of an imported credential was never
	// recorded, and a clone can claim it: with a counter, such a credential is
	// judged as bound to its device whatever the row or the assertion says.
	synced := stored.BackupEligible && stored.Version != ImportedVersion
	if regressed && !synced {
		markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), markTimeout)
		defer cancel()
		switch err := creds.MarkCloneSuspected(markCtx, stored.Subject, stored.ID, now); {
		case verdicts.Is(err, store.ErrNotFound):
			return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonUnknown, "credential removed during the ceremony", nil)
		case err != nil:
			return Verified{}, false, infra("mark clone suspected", err)
		}
		return Verified{}, false, rp.cloneSuspected(ctx, &CloneSuspectedError{
			Subject: stored.Subject, CredentialID: stored.ID, New: true,
			reason: fmt.Sprintf("signature counter %d did not advance past the stored %d", received, stored.SignCount),
		})
	}

	flags := asserted.Flags
	be, bs := flags.HasBackupEligible(), flags.HasBackupState()
	update := AssertionUpdate{
		Subject:        stored.Subject,
		CredentialID:   stored.ID,
		PrevSignCount:  stored.SignCount,
		SignCount:      max(stored.SignCount, received),
		BackupEligible: be, // the stored BE, or the adopted one of an ImportedVersion credential
		BackupState:    bs,
		UVInitialized:  trustUV && flags.HasUserVerified() && stored.Confirmation == Confirmed,
		Version:        CurrentVersion,
		At:             now,
	}
	// An imported credential that counts and claims BE is not adopted: a clone
	// would make itself exempt from the counter rule and leave the real key refused.
	// Only its counter is news; it stays imported, so judged as bound to its device,
	// until an assertion without BE adopts it.
	if stored.Version == ImportedVersion && stored.SignCount != 0 && be {
		update.Version = ImportedVersion
		update.BackupEligible, update.BackupState = stored.BackupEligible, stored.BackupState
	}
	applied, err := creds.RecordAssertion(ctx, update)
	switch {
	case verdicts.Is(err, store.ErrNotFound):
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonUnknown, "credential removed during the ceremony", nil)
	case err != nil:
		return Verified{}, false, infra("record assertion", err)
	case !applied:
		return Verified{}, false, fail(ErrInvalidCredentials, audit.ReasonReplayed, "assertion not recorded: no row matched the stored counter", nil)
	}

	methods := []amr.Method{amr.HWK}
	if be {
		methods[0] = amr.SWK
	}
	// The flag alone is no factor: whoever holds a key registered without user
	// verification can set it up. The assertion that establishes it counts from
	// the next one on.
	if flags.HasUserVerified() && stored.UVInitialized {
		methods = append(methods, amr.MFA)
	}
	return Verified{
		Subject:        stored.Subject,
		CredentialID:   stored.ID,
		Proof:          ProofOf(stored),
		UserVerified:   flags.HasUserVerified(),
		BackupEligible: be,
		BackupState:    bs,
		AAGUID:         stored.AAGUID,
		Methods:        methods,
		At:             now,
	}, regressed, nil
}
