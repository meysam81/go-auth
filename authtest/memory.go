package authtest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// memoryFlowStore is the in-memory [store.FlowStore]. For tests and examples,
// never production: it forgets everything on exit and shares nothing between
// processes.
type memoryFlowStore struct {
	flows map[string]memoryFlow
	mu    sync.Mutex
}

// memoryFlow is a stored flow and whether it was taken. A taken entry stays,
// without its payload, so its id is held until the flow expires.
type memoryFlow struct {
	flow store.Flow
	used bool
}

// NewMemoryFlowStore returns an in-memory [store.FlowStore] for tests and
// examples, never production. It reads no clock: every call names its now. It
// copies a payload on the way in and hands it out once, so a caller that edits
// its own slice cannot change what is stored. It never purges an entry.
func NewMemoryFlowStore() store.FlowStore {
	return &memoryFlowStore{flows: make(map[string]memoryFlow)}
}

// Put stores f under id and returns [store.ErrDuplicate] while a flow stored
// there, taken or not, has not expired at now.
func (m *memoryFlowStore) Put(_ context.Context, id string, f store.Flow, now time.Time) error {
	if err := refusePut(id, f.Kind, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if held, ok := m.flows[id]; ok && held.flow.ExpiresAt.After(now) {
		return store.ErrDuplicate
	}
	f.Payload = bytes.Clone(f.Payload)
	m.flows[id] = memoryFlow{flow: f}
	return nil
}

// refusePut returns why Put must not store a flow with these arguments, or
// nil. No refusal matches a sentinel of the store package.
func refusePut(id, kind string, now time.Time) error {
	switch {
	case now.IsZero():
		return errors.New("authtest: put flow: zero now")
	case id == "":
		return errors.New("authtest: put flow: empty id")
	case len(id) > maxFlowID:
		return errors.New("authtest: put flow: id longer than 255 bytes")
	case !utf8.ValidString(id):
		return errors.New("authtest: put flow: id is not valid UTF-8")
	case strings.ContainsRune(id, 0):
		return errors.New("authtest: put flow: id holds a NUL byte")
	case kind == "":
		return errors.New("authtest: put flow: empty kind")
	}
	return nil
}

// Take consumes the flow atomically. A missing, expired or taken flow and one
// of another kind all return [store.ErrNotFound] and change nothing.
func (m *memoryFlowStore) Take(_ context.Context, id, kind string, now time.Time) (store.Flow, error) {
	if now.IsZero() {
		return store.Flow{}, errors.New("authtest: take flow: zero now")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held, ok := m.flows[id]
	if !ok || held.used || held.flow.Kind != kind || !held.flow.ExpiresAt.After(now) {
		return store.Flow{}, store.ErrNotFound
	}
	m.flows[id] = memoryFlow{flow: store.Flow{Kind: kind, ExpiresAt: held.flow.ExpiresAt}, used: true}
	return held.flow, nil // the stored payload is gone from the map, so it is not shared
}

// MemoryWebAuthnStore is an in-memory [webauthn.CredentialStore] and
// [webauthn.HandleStore]. For tests and examples, never production. It
// deep-copies credentials on the way in and out. The zero value is ready to use.
type MemoryWebAuthnStore struct {
	handles  map[string][]byte // subject -> handle
	byHandle map[string]string // string(handle) -> subject
	creds    []webauthn.Credential
	mu       sync.Mutex
}

// NewMemoryWebAuthnStore returns an empty [MemoryWebAuthnStore].
func NewMemoryWebAuthnStore() *MemoryWebAuthnStore {
	return &MemoryWebAuthnStore{}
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
func (m *MemoryWebAuthnStore) Insert(_ context.Context, c webauthn.Credential) error {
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
func (m *MemoryWebAuthnStore) List(_ context.Context, subject, rpID string) ([]webauthn.Credential, error) {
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
func (m *MemoryWebAuthnStore) find(subject string, id []byte) int {
	return slices.IndexFunc(m.creds, func(c webauthn.Credential) bool {
		return c.Subject == subject && bytes.Equal(c.ID, id)
	})
}

// RecordAssertion applies u only while the stored counter still equals
// u.PrevSignCount.
func (m *MemoryWebAuthnStore) RecordAssertion(_ context.Context, u webauthn.AssertionUpdate) (bool, error) {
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
	c.LastUsedAt = u.At
	return true, nil
}

// MarkCloneSuspected sets CloneSuspectedAt on the credential.
func (m *MemoryWebAuthnStore) MarkCloneSuspected(_ context.Context, subject string, id []byte, at time.Time) error {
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
func (m *MemoryWebAuthnStore) Ensure(_ context.Context, subject string, h []byte) ([]byte, error) {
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
func (m *MemoryWebAuthnStore) Subject(_ context.Context, handle []byte) (string, error) {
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
func (m *MemoryWebAuthnStore) Delete(subject string, id []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.find(subject, id); i >= 0 {
		m.creds = slices.Delete(m.creds, i, i+1)
	}
}

var (
	_ webauthn.CredentialStore = (*MemoryWebAuthnStore)(nil)
	_ webauthn.HandleStore     = (*MemoryWebAuthnStore)(nil)
)
