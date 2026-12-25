package attempttest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

// MemoryStore is an in-memory [attempt.PeekingCounter], [attempt.Sweeper] and
// [attempt.Marks]. For tests and examples, never production: a count for each
// process multiplies every budget by the number of processes, and a restart
// forgets it. It reads no clock: every call names its now. The zero value is
// ready to use.
type MemoryStore struct {
	windows map[string]attempt.Count
	marks   map[string]time.Time
	mu      sync.Mutex
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

var errZeroNow = errors.New("attempttest: zero now")

// Hit counts one attempt under key. It opens a window that closes at now+window
// when none is open at now.
func (m *MemoryStore) Hit(_ context.Context, key string, window time.Duration, now time.Time) (attempt.Count, error) {
	if now.IsZero() {
		return attempt.Count{}, errZeroNow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.windows[key]
	if !held.ResetAt.After(now) {
		held = attempt.Count{ResetAt: now.Add(window)}
	}
	held.N++
	if m.windows == nil {
		m.windows = make(map[string]attempt.Count)
	}
	m.windows[key] = held
	return held, nil
}

// Reset forgets the window of key, and no mark.
func (m *MemoryStore) Reset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.windows, key)
	return nil
}

// Peek returns the window of key that is open at now, or the zero Count.
func (m *MemoryStore) Peek(_ context.Context, key string, now time.Time) (attempt.Count, error) {
	if now.IsZero() {
		return attempt.Count{}, errZeroNow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if held := m.windows[key]; held.ResetAt.After(now) {
		return held, nil
	}
	return attempt.Count{}, nil
}

// Sweep deletes at most limit windows that closed at or before the instant. A
// limit below one deletes nothing.
func (m *MemoryStore) Sweep(_ context.Context, before time.Time, limit int) (int, error) {
	if before.IsZero() {
		return 0, errZeroNow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	swept := 0
	for key, held := range m.windows {
		if swept >= limit {
			break
		}
		if !held.ResetAt.After(before) {
			delete(m.windows, key)
			swept++
		}
	}
	return swept, nil
}

// Mark records key, which may be marked already.
func (m *MemoryStore) Mark(_ context.Context, key string, now time.Time) error {
	if now.IsZero() {
		return errZeroNow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.marks[key]; ok {
		return nil
	}
	if m.marks == nil {
		m.marks = make(map[string]time.Time)
	}
	m.marks[key] = now
	return nil
}

// Marked reports whether any of keys is marked.
func (m *MemoryStore) Marked(_ context.Context, keys []string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(keys, func(key string) bool { _, ok := m.marks[key]; return ok }), nil
}

// Unmark forgets every one of keys.
func (m *MemoryStore) Unmark(_ context.Context, keys []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range keys {
		delete(m.marks, key)
	}
	return nil
}

var (
	_ attempt.PeekingCounter = (*MemoryStore)(nil)
	_ attempt.Sweeper        = (*MemoryStore)(nil)
	_ attempt.Marks          = (*MemoryStore)(nil)
)
