package token

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	randomBytes  = 32
	minPresented = 22 // the shortest base64url spelling of 128 bits
	maxPresented = 256
)

// IssueRequest names the owner of the token.
type IssueRequest struct {
	Subject string // required, 1 to 255 bytes of UTF-8 without NUL
	Binding []byte // optional, at most 1 KiB
}

// Issued carries the plaintext, once.
type Issued struct {
	Token     keyring.Secret
	ExpiresAt time.Time
}

// Grant is what a verified token proves.
type Grant struct {
	Subject  string
	Binding  []byte
	IssuedAt time.Time
}

// Issue mints a token and stores its digest before returning it.
//
// It returns the plaintext only if the store and the audit log both took it.
// When the event cannot be recorded, the error matches audit.ErrNotRecorded and
// the plaintext is discarded, so the stored token is unreachable; on a store
// that commits on its own, the links that RevokeOlder spent stay spent.
func (m *Manager) Issue(ctx context.Context, st Store, req IssueRequest, now time.Time) (Issued, error) {
	const op = "issue"
	if err := m.ready(op, st != nil, now); err != nil {
		return Issued{}, err
	}
	if err := checkOwner(op, req.Subject, req.Binding); err != nil {
		return Issued{}, err
	}
	raw := make([]byte, randomBytes)
	if _, err := rand.Read(raw); err != nil {
		return Issued{}, broken(op, err)
	}
	plain := m.prefix + base64.RawURLEncoding.EncodeToString(raw)
	digest, err := m.ring.Digest(m.digests, []byte(plain))
	if err != nil {
		return Issued{}, broken(op, err)
	}
	write := st.Insert
	if m.older == RevokeOlder {
		write = st.Replace
	}
	r := Record{
		Digest:    digest,
		Purpose:   m.purpose,
		Subject:   req.Subject,
		Binding:   req.Binding,
		IssuedAt:  now,
		ExpiresAt: now.Add(m.ttl),
	}
	if err := write(ctx, r, now); err != nil {
		return Issued{}, broken(op, err)
	}
	if err := audit.Record(ctx, m.audit, audit.TokenIssued{Purpose: string(m.purpose), Subject: req.Subject}); err != nil {
		return Issued{}, unlogged(op, err)
	}
	return Issued{Token: keyring.NewSecret(plain), ExpiresAt: r.ExpiresAt}, nil
}

// Consume spends the token. Of concurrent callers exactly one succeeds, and none
// when the store holds more than one live record of it.
//
// Every refusal matches [ErrInvalidToken]. When the event of a spend cannot be
// recorded, there is no Grant and the error matches audit.ErrNotRecorded only:
// on a store that commits on its own the token stays spent, and in a caller's
// transaction the spend rolls back with it.
func (m *Manager) Consume(ctx context.Context, st Store, t keyring.Secret, now time.Time) (Grant, error) {
	const op = "consume"
	if err := m.ready(op, st != nil, now); err != nil {
		return Grant{}, err
	}
	g, err := m.verify(ctx, op, st.Consume, t, now, false)
	if err != nil {
		return Grant{}, err
	}
	if err := audit.Record(ctx, m.audit, audit.TokenConsumed{Purpose: string(m.purpose), Subject: g.Subject}); err != nil {
		return Grant{}, unlogged(op, err)
	}
	return g, nil
}

// Check verifies without spending. It is for an action that grants nothing and
// may be repeated without harm, never for a sign-in, a session or a credential
// change: see the package documentation. It logs only a refusal.
func (m *Manager) Check(ctx context.Context, f Finder, t keyring.Secret, now time.Time) (Grant, error) {
	const op = "check"
	if err := m.ready(op, f != nil, now); err != nil {
		return Grant{}, err
	}
	return m.verify(ctx, op, f.Find, t, now, true)
}

// Invalidate spends every live token of the subject and returns how many there
// were. It logs nothing: the change that caused it is the event, and the
// application records it.
func (m *Manager) Invalidate(ctx context.Context, st Store, subject string, now time.Time) (int, error) {
	const op = "invalidate"
	if err := m.ready(op, st != nil, now); err != nil {
		return 0, err
	}
	if err := checkSubject(op, subject); err != nil {
		return 0, err
	}
	n, err := st.Invalidate(ctx, m.purpose, subject, now)
	if err != nil {
		return 0, broken(op, err)
	}
	return n, nil
}

type lookup func(ctx context.Context, p Purpose, digests []keyring.Digest, now time.Time) (Record, error)

// verify asks the store for the record of t and checks it again. Unknown, used
// and expired are one answer, because the difference tells a stranger that a
// link existed.
func (m *Manager) verify(ctx context.Context, op string, find lookup, t keyring.Secret, now time.Time, unused bool) (Grant, error) {
	digests, ok, err := m.presented(t)
	if err != nil {
		return Grant{}, broken(op, err)
	}
	if !ok {
		return Grant{}, m.refuse(ctx, audit.ReasonMalformed)
	}
	r, err := find(ctx, m.purpose, digests, now)
	if verdicts.Is(err, store.ErrNotFound) {
		return Grant{}, m.refuse(ctx, audit.ReasonUnknown)
	}
	if err != nil {
		return Grant{}, broken(op, err)
	}
	if fault := m.fault(&r, digests, now, unused); fault != "" {
		return Grant{}, broken(op, errors.New("the store answered with a record "+fault))
	}
	return Grant{Subject: r.Subject, Binding: r.Binding, IssuedAt: r.IssuedAt}, nil
}

// wellFormed reports whether s may be a token of this Manager. The length comes
// first, so an oversized string costs nothing.
func (m *Manager) wellFormed(s string) bool {
	if len(s) < minPresented || len(s) > maxPresented || !strings.HasPrefix(s, m.prefix) {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// presented returns the digest of t under every key of the ring, the active one
// first, because a token carries no key id. ok is false for a string that no
// token looks like.
func (m *Manager) presented(t keyring.Secret) (digests []keyring.Digest, ok bool, err error) {
	s := t.Reveal()
	if !m.wellFormed(s) {
		return nil, false, nil
	}
	digests, err = m.ring.Candidates(m.digests, []byte(s))
	return digests, err == nil, err
}

// fault says why a store must not have answered with r, or "" when it may.
func (m *Manager) fault(r *Record, digests []keyring.Digest, now time.Time, unused bool) string {
	switch {
	case !slices.ContainsFunc(digests, r.Digest.Equal):
		return "of another token"
	case r.Purpose != m.purpose:
		return "of another purpose"
	case r.Subject == "":
		return "without a subject"
	case r.IssuedAt.IsZero():
		return "without an issue time"
	case !r.ExpiresAt.After(now):
		return "that has expired"
	case unused && !r.UsedAt.IsZero():
		return "that is used"
	}
	return ""
}

// refuse answers a refused token. A refusal stays one when its event cannot be
// recorded; the error then matches audit.ErrNotRecorded too.
func (m *Manager) refuse(ctx context.Context, why audit.Reason) error {
	refusal := fail(string(why))
	if err := audit.Record(ctx, m.audit, audit.TokenRefused{Purpose: string(m.purpose), Reason: why}); err != nil {
		return errors.Join(refusal, err)
	}
	return refusal
}
