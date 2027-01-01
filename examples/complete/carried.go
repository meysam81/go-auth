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
// value, and is not written again; another value is in force.
func (a *app) carry(ctx context.Context, subject, value string, enabled bool) error {
	return one(changed(ctx, a.db, `UPDATE users SET carried_value = CASE WHEN carried_consumed = $1 THEN '' ELSE $2 END, carried_enabled = $3 WHERE id = $4`,
		carried{Value: value}.id(subject), value, number(enabled), subject))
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
// prove anything. The operator has verified the person out of band. The password and the
// linked identities go too: whoever only knows the one, or only holds an account at a provider,
// would gain from the gap until the owner has a factor again. The owner sets a password through
// a mailed link, and enrolls and links again behind the mailbox proof.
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
		if _, err := changed(ctx, u.tx, `DELETE FROM links WHERE subject = $1`, subject); err != nil {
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
	Methods   []amr.Method
	AuthTime  time.Time // of the original sign-in, never of the backfill
	CreatedAt time.Time
	ExpiresAt time.Time
}

// oldRow reads one session of the other system as it is at the moment of the call, and answers
// store.ErrNotFound for one that has ended there. What a list said earlier is no answer.
type oldRow func(ctx context.Context) (oldSession, error)

// backfill moves a session of a subject, and reports false for one that is not moved: one that
// has ended in the old system, one of an account that may not sign in now, one whose proofs the
// account no longer holds, and one that is weaker than a sign-in must be now. Nothing asks
// later: Verify compares the stamp and never the strength or the account check, so a session
// from a password alone would go on beside a second factor, and that of a blocked account too.
//
// It may run any number of times: one that was moved before is not moved again, also when it
// was signed out here in between. Until every session was moved, a sign-out, a block and a
// change of a credential end the session in the old system too: here nothing finds one that was
// not moved, and the next run would move it.
//
// One can end while it is moved, in both systems, and here there is nothing to end yet. So the
// stamp is read before the old row: a credential that changed since refuses the session. And
// the old row is read again after the move: a session that was signed out meanwhile ends.
// That holds while each of them ends in the old system first and here second: in the other
// order the second reading can still find the row.
func (a *app) backfill(ctx context.Context, subject string, row oldRow) (bool, error) {
	stamp, err := a.sessions.Fingerprint(ctx, a, subject)
	if err != nil {
		return false, err
	}
	old, err := row(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// After the stamp, as at a sign-in: a factor enrolled in between refuses the session.
	h, err := a.holdingsOf(ctx, subject)
	if err != nil {
		return false, err
	}
	held, ok := backing(&h, old.Methods)
	if !ok || h.user.refusedFor() != "" || !policy.Backed(old.Methods, held, h.state) || !policy.Satisfies(old.Methods, h.state.Floor()) {
		return false, nil
	}
	// It is moved once, whatever became of it since and whichever keys the ring holds by then.
	moved, err := a.sessions.Adopt(ctx, a.sessionStore, session.AdoptRequest{
		Token: old.Cookie, Subject: subject, Methods: old.Methods, Proofs: held, Since: stamp,
		AuthTime: old.AuthTime, CreatedAt: old.CreatedAt, ExpiresAt: old.ExpiresAt,
	}, a.now())
	if err == nil && !moved {
		return false, nil
	}
	// After an error it is not known whether it was moved, and a later run answers false.
	_, rowErr := row(ctx)
	if rowErr == nil {
		return moved, err
	}
	// A row that cannot be read may be gone, and no later run looks at a session that was moved.
	// So it ends too, and its person signs in again.
	ending, cancel := a.detached(ctx)
	defer cancel()
	endErr := a.sessions.End(ending, a.sessionStore, old.Cookie, a.now())
	if errors.Is(rowErr, store.ErrNotFound) {
		rowErr = nil
	}
	return false, errors.Join(err, rowErr, endErr)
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
