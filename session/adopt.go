package session

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// AdoptRequest is a live session of another system, one that this library did not make.
type AdoptRequest struct {
	// Token is required: the value its client holds, 22 to 128 base64url characters. It
	// was drawn from a cryptographic random source: the id of the family is a hash of it.
	Token    keyring.Secret
	Subject  string          // required: 1 to 255 bytes, opaque
	Methods  []amr.Method    // required
	Proofs   []amr.Proof     // required: the exact credentials behind Methods
	Since    amr.Fingerprint // required: read with Fingerprint before the old session and Proofs were read
	AuthTime time.Time       // required, not after now: of the sign-in, never of the move
	// CreatedAt is required and not after now.
	CreatedAt time.Time
	// ExpiresAt is required and absolute. Give the same one on every run: a store forgets
	// a session once this has passed, and that it was ended with it.
	ExpiresAt time.Time
}

func (r *AdoptRequest) check(now time.Time) error {
	switch {
	case !validToken(r.Token.Reveal()):
		return errors.New("session: adopt: Token is not 22 to 128 base64url characters")
	case !storable(r.Subject):
		return errors.New("session: adopt: Subject is not 1 to 255 bytes of UTF-8 without a NUL byte")
	case len(r.Methods) == 0:
		return errors.New("session: adopt: Methods is empty")
	case len(r.Proofs) == 0 || slices.ContainsFunc(r.Proofs, func(p amr.Proof) bool { return !named(&p) }):
		return errors.New("session: adopt: Proofs is empty, or one of them names no credential")
	case r.CreatedAt.IsZero() || r.CreatedAt.After(now):
		return errors.New("session: adopt: CreatedAt is zero or after now")
	case r.ExpiresAt.IsZero():
		return errors.New("session: adopt: ExpiresAt is zero")
	}
	return checkAuthTime(r.AuthTime, now)
}

// Adopt moves a session of another system into the store, once, so that its client goes
// on with the value it holds.
//
// It reports false, and changes nothing, for a session that was moved before, whatever
// became of it since: one that was signed out, revoked, erased or given a new token never
// comes back, however often a backfill runs and whichever keys the ring holds by then.
// False is also the answer for an expired one, for an erased subject, and for one that a
// revoke ended during the call. After an error it is not known whether the session was
// moved: a run after it answers false when it was begun, and a person whose session was
// left half-way signs in again.
//
// The id of the family is a hash of Token that needs no key, so the store refuses the
// second move also when the key of the first has left the ring, and when two instances
// with different rings run at once. A family that the application wrote itself, under an
// id of its own, is found only while the ring holds the key of its digest.
//
// Nothing here can end a session that was not moved yet: End answers nil for its cookie,
// Revoke and RevokeSubject do not reach it, and the next run of the backfill moves it. So
// until every session was moved, end one in the other system as well, on a sign-out, on a
// revoke and on every change of a credential, and move only what is live there.
//
// A session can also end in both systems while it is moved, when there is nothing here to
// end yet. So call Fingerprint before you read its row in the other system: a credential
// that changed since then refuses the session. After Adopt reported true or an error, read
// that row again, and call End with Token if it is gone. End every session in the other
// system first and here second: in the other order End can come before the move and find
// nothing, and the row is still there when it is read again.
//
// Adopt judges neither the credentials nor their strength, and asks no account check: move
// no session that a sign-in would refuse now. Every request compares Since and Proofs with
// what the subject holds. It records no event, because it signs nobody in. The store must
// commit each method by itself.
func (m *Manager) Adopt(ctx context.Context, st Store, req AdoptRequest, now time.Time) (bool, error) {
	ctx, c, cancel, err := m.begin(ctx, now)
	if err != nil {
		return false, err
	}
	defer cancel()
	if st == nil {
		return false, errNilStore
	}
	req.AuthTime, req.CreatedAt = req.AuthTime.Truncate(time.Microsecond), req.CreatedAt.Truncate(time.Microsecond)
	req.ExpiresAt = req.ExpiresAt.Truncate(time.Microsecond)
	err = req.check(c.now)
	if err != nil {
		return false, err
	}
	since := digestOf(req.Since)
	if _, ok := since.KeyID(); !ok {
		return false, errors.New("session: adopt: Since is not a value of Fingerprint")
	}
	err = m.judgeable("Since", since)
	if err != nil {
		return false, err
	}
	if !c.now.Before(req.ExpiresAt) {
		return false, nil
	}
	digests, err := m.cfg.Ring.Candidates(purposeToken, []byte(req.Token.Reveal()))
	if err != nil {
		return false, infra("digest the token", err)
	}
	_, _, err = st.Lookup(ctx, digests)
	if err == nil {
		return false, nil
	}
	if !verdicts.Is(err, store.ErrNotFound) {
		return false, infra("look up the token", err)
	}
	family, digest := adoptedFamily(req.Token), digests[0] // of the active key
	err = st.Create(ctx, Record{
		Family: family, Subject: req.Subject, State: StatePending, Generation: 1,
		Methods: slices.Clone(req.Methods), Proofs: cloneProofs(req.Proofs), Fingerprint: req.Since,
		AuthTime: req.AuthTime, CreatedAt: req.CreatedAt, LastSeenAt: c.now, ExpiresAt: req.ExpiresAt,
		ActivateBy: c.now.Add(c.limit).Truncate(time.Microsecond), AttrsRev: 1,
	}, TokenRow{Digest: digest, Family: family, Generation: 1, State: TokenPending, CreatedAt: c.now}, c.now)
	if verdicts.Is(err, store.ErrDuplicate) || verdicts.Is(err, ErrPurged) {
		return false, nil
	}
	if err != nil {
		return false, infra("create the family", err)
	}
	at, err := c.instant()
	if err != nil {
		return false, err
	}
	active, err := st.Activate(ctx, Activation{Family: family, Digest: digest}, at)
	if err != nil {
		return false, infra("activate the family", err)
	}
	return active, nil
}

// adoptedFamily is the id of the family a token of another system becomes. It is persisted
// and never changes: a second move is recognized by it alone. It has the length of every
// family id, and no key, because a key leaves the ring.
func adoptedFamily(token keyring.Secret) string {
	sum := sha256.Sum256(keyring.Frame([]byte("go-auth/session/adopted/v1"), []byte(token.Reveal())))
	return strict.EncodeToString(sum[:familyBytes])
}
