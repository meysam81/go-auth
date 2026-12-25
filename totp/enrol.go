package totp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	maxAccount = 256
	idBytes    = 16
)

// Enrol writes a pending secret of 160 random bits and leaves the current one
// in place. The account, 1 to 256 bytes without a colon, is what the app shows
// beside the issuer.
//
// It replaces an earlier pending secret. When the event cannot be recorded, the
// error matches audit.ErrNotRecorded, no secret comes back, and the pending one
// is never confirmed.
func (m *Manager) Enrol(ctx context.Context, st Store, subject, account string, now time.Time) (Enrolment, error) {
	const op = "enroll"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Enrolment{}, err
	}
	if account == "" || len(account) > maxAccount || strings.Contains(account, ":") {
		return Enrolment{}, fmt.Errorf("totp: %s: the account is not 1 to %d bytes without a colon", op, maxAccount)
	}
	secret, id := random(secretBytes), newID()
	sealed, err := m.seal(subject, id, Pending, secret)
	if err != nil {
		return Enrolment{}, broken(op, "seal the secret", err)
	}
	r := Record{
		Subject:   subject,
		ID:        id,
		Secret:    sealed,
		State:     Pending,
		CreatedAt: now,
		ExpiresAt: now.Add(m.ttl).Truncate(time.Microsecond),
	}
	if err := st.PutPending(ctx, r, now); err != nil {
		return Enrolment{}, broken(op, "store the pending secret", err)
	}
	if err := m.record(ctx, audit.TOTPEnrolled{Subject: subject}); err != nil {
		return Enrolment{}, broken(op, "log the event", err)
	}
	shown := encoding.EncodeToString(secret)
	return Enrolment{
		ID:        id,
		Secret:    keyring.NewSecret(shown),
		URI:       keyring.NewSecret(otpauth(m.issuer, account, shown)),
		ExpiresAt: r.ExpiresAt,
	}, nil
}

// newID names one enrolment.
func newID() string { return base64.RawURLEncoding.EncodeToString(random(idBytes)) }

// random never fails: crypto/rand ends the program when the system gives no
// random bytes.
func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// Confirm enables the pending secret on a valid code. It replaces the current
// one, and its fact proves the new one.
//
// It answers as Verify does, and the code that confirms cannot sign in. Failures
// here never touch the current secret; a pending one with no attempt left is
// [ErrLocked], and the subject enrolls again. Its count must be committed too:
// give it a store outside the caller's transaction, or commit that transaction
// when it answers ErrInvalidCode or ErrLocked. When the event cannot be
// recorded, no fact comes back and the enrolment stands.
func (m *Manager) Confirm(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error) {
	const op = "confirm"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Verified{}, err
	}
	a, err := m.attempt(ctx, op, st, subject, code, now, Pending)
	if err != nil {
		return Verified{}, err
	}
	sealed, err := m.seal(subject, a.record.ID, Enabled, a.secret)
	if err != nil {
		return Verified{}, broken(op, "seal the secret", err)
	}
	enabled, err := st.Enable(ctx, subject, a.record.ID, sealed, a.step, now)
	if err != nil {
		return Verified{}, m.failCounted(ctx, st, a, broken(op, "enable the secret", err))
	}
	if !enabled {
		return Verified{}, m.refuseCounted(ctx, st, a, ErrInvalidCode, audit.ReasonUnknown)
	}
	if err := m.record(ctx, audit.TOTPConfirmed{Subject: subject}); err != nil {
		return Verified{}, broken(op, "log the event", err)
	}
	return a.fact(now), nil
}
