package session

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Verify checks the token of one request. A token is 22 to 128 base64url characters.
//
// Every refusal is [ErrInvalidSession] and writes nothing; the family stays for
// the application's revoke or for a re-authentication. Any other error is an
// infrastructure failure: answer it as a fault, never as a sign-out. A token
// that was rotated is refused here; only Refresh judges reuse.
func (m *Manager) Verify(ctx context.Context, st Store, cr CredentialReader, token keyring.Secret, now time.Time) (Session, error) {
	now, touch, err := m.request(st, cr, now)
	if err != nil {
		return Session{}, err
	}
	if !validToken(token.Reveal()) {
		return Session{}, m.invalid(ctx, "", audit.ReasonMalformed)
	}
	r, t, err := m.find(ctx, st, token.Reveal())
	if errors.Is(err, errNoMatch) {
		return Session{}, m.invalid(ctx, "", audit.ReasonUnknown)
	}
	if err != nil {
		return Session{}, err
	}
	if t.State != TokenCurrent {
		reason := audit.ReasonNotActive
		if t.State == TokenRotated {
			reason = audit.ReasonUsed
		}
		return Session{}, m.invalid(ctx, r.Family, reason)
	}
	return m.verify(ctx, cr, touch, &r, now)
}

// VerifyFamily is the per-request check for an access token carrying sid and sub.
//
// It answers as Verify does. A family that is unknown and one of another subject
// are one refusal.
func (m *Manager) VerifyFamily(ctx context.Context, st Store, cr CredentialReader, family, subject string, now time.Time) (Session, error) {
	now, touch, err := m.request(st, cr, now)
	if err != nil {
		return Session{}, err
	}
	r, err := m.family(ctx, st, family, subject)
	if errors.Is(err, errNoMatch) {
		return Session{}, m.invalid(ctx, "", audit.ReasonUnknown)
	}
	if err != nil {
		return Session{}, err
	}
	return m.verify(ctx, cr, touch, &r, now)
}

// request checks what every request needs and returns the store's capability to
// record a visit, nil when the configuration wants none. The configuration
// demands it, so a store without it is an error on every call, not only when a
// visit is due.
func (m *Manager) request(st Store, cr CredentialReader, now time.Time) (time.Time, Toucher, error) {
	now, err := m.enter(now)
	if err != nil {
		return time.Time{}, nil, err
	}
	if st == nil || cr == nil {
		return time.Time{}, nil, errNilDependency
	}
	if m.cfg.TouchEvery == NoTouch {
		return now, nil, nil
	}
	touch, ok := st.(Toucher)
	if !ok {
		return time.Time{}, nil, errors.New("session: TouchEvery is set and the store has no Touch; pass NoTouch to record no visit")
	}
	return now, touch, nil
}

// verify judges a well-formed record against the credentials held now.
func (m *Manager) verify(ctx context.Context, cr CredentialReader, touch Toucher, r *Record, now time.Time) (Session, error) {
	if reason := m.usable(r, now); reason != audit.NoReason {
		return Session{}, m.invalid(ctx, r.Family, reason)
	}
	if err := m.judgeable("the stored fingerprint", digestOf(r.Fingerprint)); err != nil {
		return Session{}, err
	}
	state, err := m.read(ctx, cr, r.Subject)
	if err != nil {
		return Session{}, err
	}
	if !m.matches(r.Subject, state, r.Fingerprint) || !held(state, r.Proofs) {
		return Session{}, m.invalid(ctx, r.Family, audit.ReasonCredentialChanged)
	}
	attrs, ok, err := m.openAttrs(r)
	if err != nil {
		return Session{}, err
	}
	if !ok {
		return Session{}, m.invalid(ctx, r.Family, audit.ReasonMalformed)
	}
	if touch != nil && now.Sub(r.LastSeenAt) >= m.cfg.TouchEvery {
		if err := touch.Touch(ctx, r.Family, now); err != nil {
			return Session{}, infra("record the visit", err)
		}
		r.LastSeenAt = now
	}
	return m.session(r, attrs), nil
}

// held reports whether every proof names a credential held and not suspended.
func held(s amr.CredentialState, proofs []amr.Proof) bool {
	return !slices.ContainsFunc(proofs, func(p amr.Proof) bool { return !s.Of(p.Kind).Contains(p.ID) })
}
