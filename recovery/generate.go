package recovery

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

const purpose keyring.Purpose = "recovery.code"

const idBytes = 16

// Generate replaces the subject's sheet and returns the new codes, once. The
// codes of the sheet before it, spent or not, are void from then on.
//
// When the event cannot be recorded, the error matches audit.ErrNotRecorded and
// no code comes back. The old codes are void all the same and the subject holds a
// sheet that nobody has, so it generates again.
func (m *Manager) Generate(ctx context.Context, st Store, subject string, now time.Time) (Generated, error) {
	const op = "generate"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Generated{}, err
	}
	sheet := Sheet{Subject: subject, ID: newID(), Digests: make([]keyring.Digest, m.count), CreatedAt: now}
	codes := make([]keyring.Secret, m.count)
	for i := range codes {
		var raw [codeBytes]byte
		rand.Read(raw[:]) // never fails: crypto/rand ends the program instead
		code := encode(raw)
		if sheet.Digests[i], err = m.ring.Digest(purpose, message(subject, code)); err != nil {
			return Generated{}, broken(op, "digest a code", err)
		}
		codes[i] = keyring.NewSecret(display(code))
	}
	if err := st.Replace(ctx, sheet, now); err != nil {
		return Generated{}, broken(op, "store the sheet", err)
	}
	if err := audit.Record(ctx, m.audit, audit.RecoveryGenerated{Subject: subject, Count: m.count}); err != nil {
		return Generated{}, unlogged(op, err)
	}
	return Generated{SheetID: sheet.ID, Codes: codes}, nil
}

// Remove deletes the subject's sheet. A subject without one is no error.
//
// When the event cannot be recorded, the error matches audit.ErrNotRecorded and
// the removal stands: in the caller's own transaction, the caller commits it.
func (m *Manager) Remove(ctx context.Context, st Store, subject string, now time.Time) error {
	const op = "remove"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return err
	}
	if err := st.Delete(ctx, subject, now); err != nil {
		return broken(op, "delete the sheet", err)
	}
	if err := audit.Record(ctx, m.audit, audit.RecoveryRemoved{Subject: subject}); err != nil {
		return unlogged(op, err)
	}
	return nil
}

// newID names one sheet.
func newID() string {
	var id [idBytes]byte
	rand.Read(id[:])
	return base64.RawURLEncoding.EncodeToString(id[:])
}

// message is what a digest covers. The subject is part of it, so a digest copied
// to another subject matches nothing.
func message(subject, code string) []byte { return keyring.Frame([]byte(subject), []byte(code)) }
