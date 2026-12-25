package totptest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// maxSubject is the longest subject a store holds, in bytes.
const maxSubject = 255

// MemoryStore is an in-memory [totp.Store] and [totp.Importer]. For tests and
// examples, never production: it forgets everything on exit, shares nothing
// between processes and never purges an expired record. It reads no clock: a
// method that depends on the time is given its now. It copies a sealed secret on
// the way in and on the way out. The zero value is ready to use.
type MemoryStore struct {
	records map[slot]totp.Record
	mu      sync.Mutex
}

// slot is the key of a record: a subject has two.
type slot struct {
	subject string
	pending bool
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// PutPending writes r as the pending record of its subject.
func (m *MemoryStore) PutPending(_ context.Context, r totp.Record, now time.Time) error {
	if err := refuse("put pending", r.Subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.write(slot{r.Subject, true}, r)
	return nil
}

// Pending returns the pending record unless it has expired at now.
func (m *MemoryStore) Pending(_ context.Context, subject string, now time.Time) (totp.Record, error) {
	if err := refuse("pending", subject, now); err != nil {
		return totp.Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[slot{subject, true}]
	if !ok || !r.ExpiresAt.After(now) {
		return totp.Record{}, store.ErrNotFound
	}
	return clone(r), nil
}

// Current returns the enabled or disabled record.
func (m *MemoryStore) Current(_ context.Context, subject string) (totp.Record, error) {
	if err := refuseSubject("current", subject); err != nil {
		return totp.Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[slot{subject, false}]
	if !ok {
		return totp.Record{}, store.ErrNotFound
	}
	return clone(r), nil
}

// CountAttempt counts a failure while there are fewer than limit, and disables
// an enabled record that reaches it.
func (m *MemoryStore) CountAttempt(_ context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	if err := refuse("count attempt", subject, now); err != nil {
		return 0, false, err
	}
	counted = m.change(subject, id, func(r *totp.Record) bool {
		live := r.State == totp.Enabled || r.State == totp.Pending && r.ExpiresAt.After(now)
		if !live || r.Failures >= limit {
			return false
		}
		r.Failures++
		failures = r.Failures
		if r.State == totp.Enabled && failures >= limit {
			r.State = totp.Disabled
		}
		return true
	})
	return failures, counted, nil
}

// AdvanceStep stores a step greater than the last one, enables the record and
// clears its failures.
func (m *MemoryStore) AdvanceStep(_ context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	if err := refuse("advance step", subject, now); err != nil {
		return false, err
	}
	return m.change(subject, id, func(r *totp.Record) bool {
		if r.State == totp.Pending || step <= r.LastStep {
			return false
		}
		r.LastStep, r.State, r.Failures = step, totp.Enabled, 0
		return true
	}), nil
}

// Enable promotes the pending record id to the current one.
func (m *MemoryStore) Enable(_ context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	if err := refuse("enable", subject, now); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.records[slot{subject, true}]
	if !ok || r.ID != id || !r.ExpiresAt.After(now) {
		return false, nil
	}
	delete(m.records, slot{subject, true})
	m.write(slot{subject, false}, promoted(r, secret, step, now))
	return true, nil
}

// promoted is the current record that the pending r becomes.
func promoted(r totp.Record, secret keyring.Sealed, step uint64, now time.Time) totp.Record {
	return totp.Record{
		Subject:     r.Subject,
		ID:          r.ID,
		Secret:      secret,
		State:       totp.Enabled,
		LastStep:    step,
		CreatedAt:   r.CreatedAt,
		ConfirmedAt: now,
	}
}

// Reseal replaces the sealed bytes of the record id while they equal old.
func (m *MemoryStore) Reseal(_ context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	if err := refuse("reseal", subject, now); err != nil {
		return false, err
	}
	return m.change(subject, id, func(r *totp.Record) bool {
		if !bytes.Equal(r.Secret, old) {
			return false
		}
		r.Secret = sealed
		return true
	}), nil
}

// Delete removes both records of the subject.
func (m *MemoryStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := refuse("delete", subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, slot{subject, true})
	delete(m.records, slot{subject, false})
	return nil
}

// Insert writes r as the current record unless the subject has one.
func (m *MemoryStore) Insert(_ context.Context, r totp.Record, now time.Time) error {
	if err := refuse("insert", r.Subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, held := m.records[slot{r.Subject, false}]; held {
		return store.ErrDuplicate
	}
	m.write(slot{r.Subject, false}, r)
	return nil
}

// change runs edit on the record id of the subject, in one step, and keeps what
// it did when it returns true.
func (m *MemoryStore) change(subject, id string, edit func(r *totp.Record) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, pending := range []bool{true, false} {
		key := slot{subject, pending}
		if r, ok := m.records[key]; ok && r.ID == id && edit(&r) {
			m.write(key, r)
			return true
		}
	}
	return false
}

// write stores a copy of r. The caller holds the lock.
func (m *MemoryStore) write(key slot, r totp.Record) {
	if m.records == nil {
		m.records = make(map[slot]totp.Record)
	}
	m.records[key] = clone(r)
}

func clone(r totp.Record) totp.Record {
	r.Secret = bytes.Clone(r.Secret)
	return r
}

// refuse returns why a method must not run with these arguments, or nil. No
// refusal matches a sentinel of the store package.
func refuse(op, subject string, now time.Time) error {
	if now.IsZero() {
		return fmt.Errorf("totptest: %s: zero now", op)
	}
	return refuseSubject(op, subject)
}

func refuseSubject(op, subject string) error {
	if subject == "" || len(subject) > maxSubject || !utf8.ValidString(subject) || strings.IndexByte(subject, 0) >= 0 {
		return errors.New("totptest: " + op + ": a subject is 1 to 255 bytes of UTF-8 without NUL")
	}
	return nil
}

var (
	_ totp.Store    = (*MemoryStore)(nil)
	_ totp.Importer = (*MemoryStore)(nil)
)
