package recoverytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// maxSubject is the longest subject a store holds, in bytes.
const maxSubject = 255

// MemoryStore is an in-memory [recovery.Store]. For tests and examples, never
// production: it forgets everything on exit and shares nothing between processes.
// It reads no clock: a method that writes or finds a code is given its now. It
// copies digests on the way in. The zero value is ready to use.
type MemoryStore struct {
	sheets map[string]sheet
	mu     sync.Mutex
}

// sheet is what is stored for one subject.
type sheet struct {
	id        string
	createdAt time.Time
	codes     []code
}

// code is one digest; usedAt is zero while it is unused.
type code struct {
	digest keyring.Digest
	usedAt time.Time
}

func (s sheet) status() recovery.Status {
	remaining := 0
	for _, c := range s.codes {
		if c.usedAt.IsZero() {
			remaining++
		}
	}
	return recovery.Status{SheetID: s.id, Remaining: remaining, CreatedAt: s.createdAt}
}

// match returns the unused code that equals one of the digests, or nil.
func (s sheet) match(digests []keyring.Digest) *code {
	for i := range s.codes {
		for _, d := range digests {
			if c := &s.codes[i]; c.usedAt.IsZero() && c.digest.Equal(d) {
				return c
			}
		}
	}
	return nil
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

var (
	errTwice = errors.New("recoverytest: replace: a digest is on the sheet twice")
	errEmpty = errors.New("recoverytest: replace: a digest of the sheet is empty")
)

// misprinted returns why no sheet has these digests, or nil.
func misprinted(digests []keyring.Digest) error {
	switch {
	case slices.ContainsFunc(digests, empty):
		return errEmpty
	case namesTwice(digests):
		return errTwice
	}
	return nil
}

func empty(d keyring.Digest) bool { return len(d) == 0 }

// namesTwice reports whether two of the digests are the same bytes.
func namesTwice(digests []keyring.Digest) bool {
	seen := make(map[string]bool, len(digests))
	for _, d := range digests {
		if seen[string(d)] {
			return true
		}
		seen[string(d)] = true
	}
	return false
}

// Replace leaves the subject with exactly the sheet s, every code unused. It
// refuses a sheet that names a digest twice or holds an empty one.
func (m *MemoryStore) Replace(_ context.Context, s recovery.Sheet, now time.Time) error {
	if err := refuse("replace", s.Subject, now); err != nil {
		return err
	}
	if err := misprinted(s.Digests); err != nil {
		return err
	}
	held := sheet{id: s.ID, createdAt: s.CreatedAt, codes: make([]code, len(s.Digests))}
	for i, d := range s.Digests {
		held.codes[i].digest = bytes.Clone(d)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sheets == nil {
		m.sheets = make(map[string]sheet)
	}
	m.sheets[s.Subject] = held
	return nil
}

// Find returns the sheet's status when an unused code matches.
func (m *MemoryStore) Find(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := refuse("find", subject, now); err != nil {
		return recovery.Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.sheets[subject]
	if held.match(digests) == nil {
		return recovery.Status{}, store.ErrNotFound
	}
	return held.status(), nil
}

// Spend marks an unused code that matches as used at now.
func (m *MemoryStore) Spend(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := refuse("spend", subject, now); err != nil {
		return recovery.Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.sheets[subject]
	found := held.match(digests)
	if found == nil {
		return recovery.Status{}, store.ErrNotFound
	}
	found.usedAt = now
	return held.status(), nil
}

// Status returns the sheet, whatever remains on it.
func (m *MemoryStore) Status(_ context.Context, subject string) (recovery.Status, error) {
	if err := refuseSubject("status", subject); err != nil {
		return recovery.Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held, ok := m.sheets[subject]
	if !ok {
		return recovery.Status{}, store.ErrNotFound
	}
	return held.status(), nil
}

// Delete removes the subject's sheet and its codes.
func (m *MemoryStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := refuse("delete", subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sheets, subject)
	return nil
}

// refuse returns why a method must not run with these arguments, or nil. No
// refusal matches a sentinel of the store package.
func refuse(op, subject string, now time.Time) error {
	if now.IsZero() {
		return fmt.Errorf("recoverytest: %s: zero now", op)
	}
	return refuseSubject(op, subject)
}

func refuseSubject(op, subject string) error {
	if subject == "" || len(subject) > maxSubject || !utf8.ValidString(subject) || strings.IndexByte(subject, 0) >= 0 {
		return errors.New("recoverytest: " + op + ": a subject is 1 to 255 bytes of UTF-8 without NUL")
	}
	return nil
}

var _ recovery.Store = (*MemoryStore)(nil)
