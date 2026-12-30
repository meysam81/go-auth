package main

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// An application that comes from another system has second factors and sessions that it did
// not make. This file is what becomes of them.

var (
	errNothingCarried = errors.New("this account has no carried factor that is still in force")
	errHasFactor      = errors.New("this account has a second factor that can prove")
)

// carry records what the other system says about a second factor. It may run any number of
// times. A value that was consumed stays consumed, since what was consumed is named by the
// value; another value is in force.
func (a *app) carry(ctx context.Context, subject, value string, enabled bool) error {
	return one(changed(ctx, a.db, `UPDATE users SET carried_value = $1, carried_enabled = $2 WHERE id = $3`, value, number(enabled), subject))
}

// convert moves the carried factor into this system's store, so that the owner's app goes
// on working. The whole is one change: the value is still in force, the secret is imported,
// the value is consumed. An account that has enrolled or removed a factor since has consumed
// it, and a late run must not switch the old one on again.
func (a *app) convert(ctx context.Context, subject string) error {
	h, err := a.holdingsOf(ctx, subject)
	if err != nil {
		return err
	}
	if h.marker == nil {
		return errNothingCarried
	}
	return a.change(ctx, subject, h.state.Epoch, "", func(ctx context.Context, u *unit) error {
		if u.before.marker == nil {
			return errNothingCarried
		}
		// The last step the other system took is not known here, so a code it accepted in the
		// last seconds is accepted once more.
		if _, importErr := a.totps.Import(ctx, u.st.totp, subject, keyring.NewSecret(u.before.user.Carried.Value), 0, u.now); importErr != nil {
			return importErr
		}
		return consumeCarried(ctx, u.tx, &u.before.user)
	})
}

// recoverAccount is the operator's way back for an account of which no second factor can
// prove anything. The operator has verified the person out of band. The password goes too:
// whoever only knows it would gain from the gap until the owner has a factor again. The
// owner sets one through a mailed link and enrolls behind the mailbox proof.
func (a *app) recoverAccount(ctx context.Context, subject string) error {
	h, err := a.holdingsOf(ctx, subject)
	if err != nil {
		return err
	}
	return a.change(ctx, subject, h.state.Epoch, "", func(ctx context.Context, u *unit) error {
		b := &u.before
		if !b.secondFactor() {
			return errNothingCarried
		}
		if b.provable() {
			return errHasFactor
		}
		if err := consumeCarried(ctx, u.tx, &b.user); err != nil {
			return err
		}
		if err := a.totps.Remove(ctx, u.st.totp, subject, u.now); err != nil {
			return err
		}
		for i := range b.keys {
			if err := u.st.passkeys.Delete(ctx, subject, b.keys[i].ID); err != nil {
				return err
			}
		}
		if err := a.codes.Remove(ctx, u.st.recovery, subject, u.now); err != nil {
			return err
		}
		if b.user.Encoded != "" {
			if err := one(invalidatePassword(ctx, u.tx, subject, b.user.Version)); err != nil {
				return err
			}
		}
		if err := u.invalidateLinks(ctx); err != nil {
			return err
		}
		if err := u.discardChallenges(ctx); err != nil {
			return err
		}
		return u.notify(ctx, noticeRecovered)
	})
}

// oldSession is a live session of the other system.
type oldSession struct {
	Cookie    keyring.Secret // its cookie value: 22 to 128 base64url characters go on working
	Subject   string
	Methods   []amr.Method
	AuthTime  time.Time // of the original sign-in, never of the backfill
	CreatedAt time.Time
	ExpiresAt time.Time
}

// backfill moves a session, and reports false for one that is not moved: one whose proofs
// the account no longer holds, and one that is weaker than a sign-in must be now. Nothing
// asks later: Verify compares the stamp and never the strength, so a session from a password
// alone would go on beside a second factor.
func (a *app) backfill(ctx context.Context, old *oldSession) (bool, error) {
	// The stamp is read first, as at a sign-in: a factor enrolled after it refuses the session.
	stamp, err := a.sessions.Fingerprint(ctx, a, old.Subject)
	if err != nil {
		return false, err
	}
	h, err := a.holdingsOf(ctx, old.Subject)
	if err != nil {
		return false, err
	}
	held, ok := backing(&h, old.Methods)
	if !ok || !policy.Backed(old.Methods, held, h.state) || !policy.Satisfies(old.Methods, h.state.Floor()) {
		return false, nil
	}
	digest, err := a.sessions.Digest(old.Cookie)
	if err != nil {
		return false, err
	}
	now := a.now()
	family, err := store.NewFlowID()
	if err != nil {
		return false, err
	}
	// A new family begins pending, whoever writes it.
	err = a.sessionStore.Create(ctx, session.Record{
		Family: family, Subject: old.Subject, State: session.StatePending, Generation: 1,
		Methods: old.Methods, Proofs: held, Fingerprint: stamp,
		AuthTime: old.AuthTime, CreatedAt: old.CreatedAt, ActivateBy: now.Add(time.Minute), LastSeenAt: now, ExpiresAt: old.ExpiresAt,
	}, session.TokenRow{Digest: digest, Family: family, Generation: 1, State: session.TokenPending, CreatedAt: now}, now)
	if errors.Is(err, store.ErrDuplicate) || errors.Is(err, session.ErrPurged) {
		return false, nil // moved before, or an account that is gone
	}
	if err != nil {
		return false, err
	}
	return a.sessionStore.Activate(ctx, session.Activation{Family: family, Digest: digest}, now)
}

// backing names the credentials behind the methods of an old session. The other system did
// not record them, so only what is certain counts: the password, and the one authenticator.
// Which passkey was used is not known, and such a session is not moved.
func backing(h *holdings, methods []amr.Method) ([]amr.Proof, bool) {
	var out []amr.Proof
	for _, m := range methods {
		switch {
		case m == amr.PWD && h.user.Encoded != "" && !h.user.Invalidated:
			out = append(out, amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(h.user.Version)})
		case m == amr.OTP && h.code != nil && h.code.State != totp.StateUnset:
			out = append(out, amr.Proof{Kind: amr.TOTPInput, ID: []byte(h.code.ID)})
		default:
			return nil, false
		}
	}
	return out, !slices.Contains(methods, "") && len(out) > 0
}
