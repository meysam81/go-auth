package flowtest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/store"
)

// MemoryStore is an in-memory [store.FlowStore]. For tests and examples, never
// production: it forgets everything on exit, shares nothing between processes
// and never purges an entry. It reads no clock: every call names its now. It
// copies a payload on the way in and hands it out once, so a caller that edits
// its own slice cannot change what is stored. The zero value is ready to use.
type MemoryStore struct {
	flows map[string]memoryFlow
	mu    sync.Mutex
}

// memoryFlow is a stored flow and whether it was taken. A taken entry stays,
// without its payload, so its id is held until the flow expires.
type memoryFlow struct {
	flow store.Flow
	used bool
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Put stores f under id and returns [store.ErrDuplicate] while a flow stored
// there, taken or not, has not expired at now.
func (m *MemoryStore) Put(_ context.Context, id string, f store.Flow, now time.Time) error {
	if err := refusePut(id, f.Kind, now); err != nil {
		return err
	}
	return m.insert(id, f, now)
}

func (m *MemoryStore) insert(id string, f store.Flow, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if held, ok := m.flows[id]; ok && held.flow.ExpiresAt.After(now) {
		return store.ErrDuplicate
	}
	if m.flows == nil {
		m.flows = make(map[string]memoryFlow)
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
		return errors.New("flowtest: put flow: zero now")
	case id == "":
		return errors.New("flowtest: put flow: empty id")
	case len(id) > maxID:
		return errors.New("flowtest: put flow: id longer than 255 bytes")
	case !utf8.ValidString(id):
		return errors.New("flowtest: put flow: id is not valid UTF-8")
	case strings.ContainsRune(id, 0):
		return errors.New("flowtest: put flow: id holds a NUL byte")
	case kind == "":
		return errors.New("flowtest: put flow: empty kind")
	}
	return nil
}

// Take consumes the flow atomically. A missing, expired or taken flow and one
// of another kind all return [store.ErrNotFound] and change nothing.
func (m *MemoryStore) Take(_ context.Context, id, kind string, now time.Time) (store.Flow, error) {
	if now.IsZero() {
		return store.Flow{}, errors.New("flowtest: take flow: zero now")
	}
	return m.consume(id, kind, now)
}

func (m *MemoryStore) consume(id, kind string, now time.Time) (store.Flow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held, ok := m.flows[id]
	if !ok || held.used || held.flow.Kind != kind || !held.flow.ExpiresAt.After(now) {
		return store.Flow{}, store.ErrNotFound
	}
	m.flows[id] = memoryFlow{flow: store.Flow{Kind: kind, ExpiresAt: held.flow.ExpiresAt}, used: true}
	return held.flow, nil // the stored payload is gone from the map, so it is not shared
}

var _ store.FlowStore = (*MemoryStore)(nil)
