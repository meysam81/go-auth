package totp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// Remove deletes the subject's secrets, pending and current. A subject with
// none is no error.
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
		return broken(op, "delete the records", err)
	}
	if err := m.record(ctx, audit.TOTPRemoved{Subject: subject}); err != nil {
		return unlogged(op, err)
	}
	return nil
}

// Reseal rewrites the subject's secrets, pending and current, under the ring's
// active key. Run it over every subject before a key leaves the ring. It logs
// nothing.
//
// A secret that changed while it ran is left alone and is an error that asks to
// run it again: nil means that no secret of the subject needs an older key.
//
// It stops at the first store call that fails or answers with a record that breaks
// the contract, since the caller's transaction may be over by then, and the error
// says which secret is left. A secret that does not open, or that changed, does not
// stop it: the other one is still rewritten.
func (m *Manager) Reseal(ctx context.Context, st Store, subject string, now time.Time) error {
	const op = "reseal"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return err
	}
	stopped, pending := m.resealSlot(ctx, op+" the pending secret", st, subject, now, Pending)
	if stopped {
		return fmt.Errorf("%w; the current secret was not tried", pending)
	}
	stopped, current := m.resealSlot(ctx, op+" the current secret", st, subject, now, Enabled)
	if stopped && pending == nil {
		return fmt.Errorf("%w; no pending secret needs an older key", current)
	}
	return errors.Join(pending, current)
}

// resealSlot rewrites the secret in the slot, Pending or Enabled. stopped reports that
// err is a failure of the store, after which no other call is made.
func (m *Manager) resealSlot(ctx context.Context, op string, st Store, subject string, now time.Time, in State) (stopped bool, err error) {
	r, err := read(ctx, st, subject, now, in)
	if verdicts.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return true, broken(op, "read the record", err)
	}
	secret, err := m.open(&r)
	if err != nil {
		return false, broken(op, "read the record", err)
	}
	sealed, err := m.seal(subject, r.ID, in, secret)
	if err != nil {
		return false, broken(op, "seal the secret", err)
	}
	replaced, err := st.Reseal(ctx, subject, r.ID, r.Secret, sealed, now)
	if err != nil {
		return true, broken(op, "store the secret", err)
	}
	if !replaced {
		return false, fmt.Errorf("totp: %s: it changed in the meantime; run Reseal again", op)
	}
	return false, nil
}

// Import seals a secret that another system enrolled and inserts it as the
// enabled record. The secret is base32, either case, padding optional, 16 to 64
// bytes once decoded. lastStep is the last step that system accepted, at most
// one past now's. A subject that has a current record is store.ErrDuplicate.
//
// The caller owes one unit around it: lock the subject, require the source value
// still unconsumed, Import, consume the value and raise the credential epoch, or
// a secret the subject has since replaced or removed comes back.
//
// It logs no event: it moves an enrolment that already exists, from a conversion
// run with no request behind it, and totp_confirmed would claim a proof that
// nobody gave.
func (m *Manager) Import(ctx context.Context, st Importer, subject string, secret keyring.Secret, lastStep uint64, now time.Time) (Record, error) {
	const op = "import"
	now, err := m.ready(op, st != nil, subject, now)
	if err != nil {
		return Record{}, err
	}
	raw, err := decodeSecret(secret.Reveal())
	if err != nil {
		return Record{}, broken(op, "read the secret", err)
	}
	if step, ok := stepAt(now); !ok || lastStep > step+skew {
		return Record{}, fmt.Errorf("totp: %s: the last step is more than %d past the step of now", op, skew)
	}
	id := newID()
	sealed, err := m.seal(subject, id, Enabled, raw)
	if err != nil {
		return Record{}, broken(op, "seal the secret", err)
	}
	r := Record{
		Subject:     subject,
		ID:          id,
		Secret:      sealed,
		State:       Enabled,
		LastStep:    lastStep,
		CreatedAt:   now,
		ConfirmedAt: now,
	}
	if err := st.Insert(ctx, r, now); verdicts.Is(err, store.ErrDuplicate) {
		return Record{}, fmt.Errorf("totp: %s: %w (store: %s)", op, store.ErrDuplicate, fmt.Sprint(err))
	} else if err != nil {
		return Record{}, broken(op, "store the secret", err)
	}
	return r, nil
}
