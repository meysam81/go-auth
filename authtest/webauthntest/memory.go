package webauthntest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// MemoryStore is an in-memory [webauthn.CredentialStore] and
// [webauthn.HandleStore]. For tests and examples, never production. It
// deep-copies credentials on the way in and out. The zero value is ready to use.
type MemoryStore struct {
	handles  map[string][]byte // subject -> handle
	byHandle map[string]string // string(handle) -> subject
	creds    []webauthn.Credential
	mu       sync.Mutex
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{}
}

func cloneCredential(c webauthn.Credential) webauthn.Credential {
	c.ID = bytes.Clone(c.ID)
	c.PublicKey = bytes.Clone(c.PublicKey)
	c.Transports = slices.Clone(c.Transports)
	if c.Discoverable != nil {
		d := *c.Discoverable
		c.Discoverable = &d
	}
	return c
}

// Insert stores c, refusing an ID any subject already holds.
func (m *MemoryStore) Insert(_ context.Context, c webauthn.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.creds {
		if bytes.Equal(m.creds[i].ID, c.ID) {
			return store.ErrDuplicate
		}
	}
	m.creds = append(m.creds, cloneCredential(c))
	return nil
}

// List returns the subject's credentials for rpID, in insertion order.
func (m *MemoryStore) List(_ context.Context, subject, rpID string) ([]webauthn.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []webauthn.Credential
	for i := range m.creds {
		if m.creds[i].Subject == subject && m.creds[i].RPID == rpID {
			out = append(out, cloneCredential(m.creds[i]))
		}
	}
	return out, nil
}

// find returns the index of the subject's credential id, or -1. The caller
// holds the lock.
func (m *MemoryStore) find(subject string, id []byte) int {
	return slices.IndexFunc(m.creds, func(c webauthn.Credential) bool {
		return c.Subject == subject && bytes.Equal(c.ID, id)
	})
}

// RecordAssertion applies u only while the stored counter still equals
// u.PrevSignCount. It raises UVInitialized and never lowers it, and leaves the
// clone mark and the confirmation alone. It refuses a zero u.At.
func (m *MemoryStore) RecordAssertion(_ context.Context, u webauthn.AssertionUpdate) (bool, error) {
	if u.At.IsZero() {
		return false, errors.New("webauthntest: record assertion: zero time")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(u.Subject, u.CredentialID)
	if i < 0 || m.creds[i].SignCount != u.PrevSignCount {
		return false, nil
	}
	c := &m.creds[i]
	c.SignCount = u.SignCount
	c.BackupEligible = u.BackupEligible
	c.BackupState = u.BackupState
	c.Version = u.Version
	c.UVInitialized = c.UVInitialized || u.UVInitialized
	c.LastUsedAt = u.At
	return true, nil
}

// MarkCloneSuspected sets CloneSuspectedAt on the credential. It refuses a zero
// at.
func (m *MemoryStore) MarkCloneSuspected(_ context.Context, subject string, id []byte, at time.Time) error {
	if at.IsZero() {
		return errors.New("webauthntest: mark clone suspected: zero time")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(subject, id)
	if i < 0 {
		return store.ErrNotFound
	}
	m.creds[i].CloneSuspectedAt = at
	return nil
}

// Ensure returns the subject's handle, storing h first when it has none.
func (m *MemoryStore) Ensure(_ context.Context, subject string, h []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if have, ok := m.handles[subject]; ok {
		return bytes.Clone(have), nil
	}
	if _, taken := m.byHandle[string(h)]; taken {
		return nil, store.ErrDuplicate
	}
	if m.handles == nil {
		m.handles, m.byHandle = make(map[string][]byte), make(map[string]string)
	}
	m.handles[subject] = bytes.Clone(h)
	m.byHandle[string(h)] = subject
	return bytes.Clone(h), nil
}

// Subject resolves a handle, or returns [store.ErrNotFound].
func (m *MemoryStore) Subject(_ context.Context, handle []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byHandle[string(handle)]
	if !ok {
		return "", store.ErrNotFound
	}
	return s, nil
}

// Delete removes a credential. It is a test helper standing in for the
// application's own delete query; it does nothing when the credential is absent.
func (m *MemoryStore) Delete(subject string, id []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.find(subject, id); i >= 0 {
		m.creds = slices.Delete(m.creds, i, i+1)
	}
}

var (
	_ webauthn.CredentialStore = (*MemoryStore)(nil)
	_ webauthn.HandleStore     = (*MemoryStore)(nil)
)
