package sqlstore

import (
	"context"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// ofSubject deletes what a subject has in each table, challenges before counters, as
// ChallengeStore takes them.
var ofSubject = []sqlkit.Query{
	sqlkit.Q(`DELETE FROM goauth_tokens WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_challenges WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_challenge_counters WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_totp WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_recovery_codes WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_recovery_sheets WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_webauthn_credentials WHERE subject = ?`),
	sqlkit.Q(`DELETE FROM goauth_webauthn_handles WHERE subject = ?`),
}

// DeleteSubject deletes the credentials, tokens and challenges of a subject, as one unit.
// It leaves the subject's sessions, which [SessionStore.Purge] deletes, and the
// subject's row in goauth_subjects, which after a Purge is the tombstone that keeps new
// sessions out.
//
// To erase an account, purge its sessions first: between the two calls a session would
// otherwise stand without a credential behind it. The package documentation has the
// whole order.
func DeleteSubject(ctx context.Context, h Handle, subject string) error {
	const method = "DeleteSubject"
	if _, err := h.ready(); err != nil {
		return failed(method, err)
	}
	if err := sqlkit.CheckSubject(subject); err != nil {
		return failed(method, err)
	}
	if err := h.locked(ctx, subject, func(ctx context.Context, q DBTX) error {
		for _, statement := range ofSubject {
			if _, err := h.changedRows(ctx, q, statement, subject); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return failed(method, err)
	}
	return nil
}
