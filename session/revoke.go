package session

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

var (
	errNilStore = errors.New("session: the store is nil")
	errSubject  = errors.New("session: the subject is not 1 to 255 bytes of UTF-8 without a NUL byte")
)

// End revokes the family a token belongs to, whatever the token's state. It is
// the logout path. It returns nil for a token that names nothing.
//
// A token carries no key id. An instance whose ring lacks the key that a session was
// written under cannot find that session, so its End answers nil too, and the session
// lives until another instance ends it or it expires. The rule that prevents this: a key
// reaches every instance before any instance writes under it. End answers nil as well for
// a session of another system that [Manager.Adopt] has not moved yet.
//
// It applies no limit, fingerprint or account check, so a logout works with a
// stale cookie, beside a running refresh, and after somebody else rotated the
// token. An error that matches only [audit.ErrNotRecorded] means that the session
// has ended and its event was lost.
func (m *Manager) End(ctx context.Context, st Store, token keyring.Secret, now time.Time) error {
	now, err := m.enter(now)
	if err != nil {
		return err
	}
	if st == nil {
		return errNilStore
	}
	if !validToken(token.Reveal()) {
		return nil
	}
	// The ids are enough: a damaged session can still be logged out.
	r, _, err := m.lookup(ctx, st, token.Reveal())
	if errors.Is(err, errNoMatch) {
		return nil
	}
	if err != nil {
		return err
	}
	return m.endFamily(ctx, st, r.Subject, r.Family, now)
}

// Revoke ends one family of subject; the answer never tells whether another's family exists.
//
// Take the subject from the caller's verified session, never from the request.
func (m *Manager) Revoke(ctx context.Context, st Store, subject, family string, now time.Time) error {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return err
	case st == nil:
		return errNilStore
	case !storable(subject):
		return errSubject
	case !storable(family):
		return nil
	}
	return m.endFamily(ctx, st, subject, family, now)
}

// endFamily writes first and records after, and only what it ended.
func (m *Manager) endFamily(ctx context.Context, st Store, subject, family string, now time.Time) error {
	ended, err := st.Revoke(ctx, subject, family, now)
	if err != nil {
		return infra("revoke the family", err)
	}
	if !ended {
		return nil
	}
	return m.record(ctx, audit.SessionRevoked{Subject: subject, Family: family}, nil)
}

// RevokeSubject ends every family of subject but except ("" keeps none).
//
// Call it on every credential change, in the transaction of the change where
// both share a database. After an error that matches only [audit.ErrNotRecorded]
// the families have ended and the event was lost: commit, do not roll back.
func (m *Manager) RevokeSubject(ctx context.Context, st Store, subject, except string, now time.Time) (int, error) {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return 0, err
	case st == nil:
		return 0, errNilStore
	case !storable(subject):
		return 0, errSubject
	}
	if !storable(except) {
		except = "" // it names no family, so none is kept
	}
	ended, err := st.RevokeSubject(ctx, subject, except, now)
	if err != nil {
		return 0, infra("revoke the families of the subject", err)
	}
	if err := m.record(ctx, audit.SubjectSessionsRevoked{Subject: subject, Kept: except, Count: ended}, nil); err != nil {
		return 0, err
	}
	return ended, nil
}

// List returns the subject's active families that are inside both limits.
func (m *Manager) List(ctx context.Context, l Lister, subject string, now time.Time) ([]Info, error) {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return nil, err
	case l == nil:
		return nil, errNilStore
	case !storable(subject):
		return nil, errSubject
	}
	records, err := l.List(ctx, subject, now)
	if err != nil {
		return nil, infra("list the families", err)
	}
	infos := make([]Info, 0, len(records))
	for i := range records {
		r := &records[i]
		if r.Family == "" || r.Subject != subject {
			return nil, malformed("family", "Family or Subject")
		}
		if err := wellFormedRecord(r); err != nil {
			return nil, err
		}
		if m.usable(r, now) != audit.NoReason {
			continue
		}
		infos = append(infos, Info{
			Family: r.Family, Methods: slices.Clone(r.Methods), AuthTime: r.AuthTime, CreatedAt: r.CreatedAt,
			LastSeenAt: r.LastSeenAt, ExpiresAt: r.ExpiresAt, FederatedStandIn: r.FederatedStandIn,
		})
	}
	return infos, nil
}

// Purge erases the subject.
//
// It leaves a tombstone that holds the subject's id, so a later or racing Mint
// cannot bring a session back.
func (m *Manager) Purge(ctx context.Context, p Purger, subject string, now time.Time) error {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return err
	case p == nil:
		return errNilStore
	case !storable(subject):
		return errSubject
	}
	if err := p.Purge(ctx, subject, now); err != nil {
		return infra("purge the subject", err)
	}
	return m.record(ctx, audit.SubjectSessionsPurged{Subject: subject}, nil)
}

// Sweep erases sealed successors whose grace window has closed.
//
// Call it on a timer, at least once a minute: the interval bounds how long the
// live token of a family stays recoverable from the database and the ring. When its
// deadline cuts it off, what it erased stays erased, and the stores of this module go on
// from there in the next run. The bound is then the time until a run has come round to
// the family again.
func (m *Manager) Sweep(ctx context.Context, r Rotator, now time.Time) (int, error) {
	now, err := m.enter(now)
	switch {
	case err != nil:
		return 0, err
	case m.cfg.Rotation.mode != rotationOn:
		return 0, errNoRotation
	case r == nil:
		return 0, errNilStore
	}
	erased, err := r.EraseSuccessors(ctx, m.cfg.Rotation.closed(now))
	if err != nil {
		return 0, infra("erase the successors", err)
	}
	return erased, nil
}
