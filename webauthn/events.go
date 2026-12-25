package webauthn

import (
	"context"
	"errors"
	"fmt"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
)

// ceremony is what the events of one ceremony say it was for. Both values are
// the application's (its Expect or its options) or its stores', never the
// flow's: a refused flow puts nothing it holds into the log.
type ceremony struct {
	purpose string
	subject string // "" while it is not known
}

// record logs e. Its error matches audit.ErrNotRecorded and no sentinel.
func (rp *RP) record(ctx context.Context, e audit.Event) error {
	if err := audit.Record(ctx, rp.audit, e); err != nil {
		return fmt.Errorf("webauthn: %w", err)
	}
	return nil
}

// refused records err when it is a refusal, and joins audit.ErrNotRecorded to it
// when that fails: a refusal stays the refusal it is. Any other error is returned
// as it is and leaves no event: an infrastructure failure, a programming error,
// and a *CloneSuspectedError, which has an event of its own.
func (rp *RP) refused(ctx context.Context, c ceremony, err error) error {
	why := audit.NoReason
	if f, ok := errors.AsType[*failure](err); ok {
		why = f.why
	} else if _, ok := errors.AsType[*duplicateError](err); ok {
		why = audit.ReasonUsed
	}
	if why == audit.NoReason {
		return err
	}
	return joined(err, rp.record(ctx, audit.WebAuthnRefused{Purpose: c.purpose, Subject: c.subject, Reason: why}))
}

// cloneSuspected records e and returns it, whether or not that succeeded.
func (rp *RP) cloneSuspected(ctx context.Context, e *CloneSuspectedError) error {
	return joined(e, rp.record(ctx, audit.PasskeyCloneSuspected{
		Subject: e.Subject, CredentialRef: audit.CredentialRef(e.CredentialID), New: e.New,
	}))
}

// joined returns err itself unless recording it failed.
func joined(err, recordErr error) error {
	if recordErr == nil {
		return err
	}
	return errors.Join(err, recordErr)
}

// duplicateError is the refusal of a credential ID that is already registered.
// It matches store.ErrDuplicate. The store's own words stay in the text only, so
// no sentinel in the store's chain reaches the caller.
type duplicateError struct{ store string }

func (e *duplicateError) Error() string {
	return fmt.Sprintf("webauthn: credential ID already registered: %v (store: %s)", store.ErrDuplicate, e.store)
}

func (e *duplicateError) Unwrap() error { return store.ErrDuplicate }
