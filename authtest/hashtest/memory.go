package hashtest

import (
	"context"
	"errors"
	"sync"
)

// MemoryStore is an in-memory [Store]. For tests and examples, never production:
// it forgets everything on exit and shares nothing between processes. The zero
// value is ready to use.
type MemoryStore struct {
	rows map[string]memoryRow
	mu   sync.Mutex
}

// memoryRow is the password of one subject; encoded is "" when there is none.
type memoryRow struct {
	encoded string
	version uint64
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Add creates subject with no password, at version 0. A subject that is there
// already is an error.
func (m *MemoryStore) Add(_ context.Context, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rows[subject]; ok {
		return errors.New("hashtest: add subject: it exists")
	}
	if m.rows == nil {
		m.rows = make(map[string]memoryRow)
	}
	m.rows[subject] = memoryRow{}
	return nil
}

// Read returns the stored string and the version of subject. An unknown subject
// is an error.
func (m *MemoryStore) Read(_ context.Context, subject string) (encoded string, version uint64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[subject]
	if !ok {
		return "", 0, errors.New("hashtest: read password: unknown subject")
	}
	return row.encoded, row.version, nil
}

// Write sets the string of subject and raises the version by one, only while it
// is version.
func (m *MemoryStore) Write(_ context.Context, subject string, version uint64, encoded string) (bool, error) {
	return m.writeAt(subject, version, encoded), nil
}

func (m *MemoryStore) writeAt(subject string, version uint64, encoded string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[subject]
	if !ok || row.version != version {
		return false
	}
	m.rows[subject] = memoryRow{encoded: encoded, version: version + 1}
	return true
}

// Swap replaces the string of subject only while it is old, and leaves the
// version. An empty old changes nothing.
func (m *MemoryStore) Swap(_ context.Context, subject, old, encoded string) (bool, error) {
	return m.swapFrom(subject, old, encoded), nil
}

func (m *MemoryStore) swapFrom(subject, old, encoded string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[subject]
	if !ok || old == "" || row.encoded != old {
		return false
	}
	row.encoded = encoded
	m.rows[subject] = row
	return true
}

var _ Store = (*MemoryStore)(nil)
