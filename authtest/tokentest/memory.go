package tokentest

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// maxSubject is the longest subject a token store holds, in bytes.
const maxSubject = 255

// MemoryStore is an in-memory [token.Store], [token.Finder] and
// [token.Importer]. For tests and examples, never production: it forgets
// everything on exit, shares nothing between processes and never deletes a
// record. Each method commits on its own. It reads no clock: every call names
// its now. It copies a record on the way in and on the way out, so a caller that
// edits its own slices cannot change what is stored. The zero value is ready to
// use.
type MemoryStore struct {
	records map[string]token.Record // by the bytes of the digest
	mu      sync.Mutex
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Insert adds r beside any other token, and returns [store.ErrDuplicate] when
// its digest is held.
func (m *MemoryStore) Insert(_ context.Context, r token.Record, now time.Time) error {
	if err := refuse("insert", r.Subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.add(r)
}

// Replace marks every unused record of the purpose and subject of r used and
// adds r. It returns [store.ErrDuplicate], and changes nothing, when the digest
// is held.
func (m *MemoryStore) Replace(_ context.Context, r token.Record, now time.Time) error {
	if err := refuse("replace", r.Subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held(r.Digest) {
		return store.ErrDuplicate
	}
	m.spend(r.Purpose, r.Subject, now)
	return m.add(r)
}

// Consume marks every live record of p among digests used and returns it, or
// [store.ErrNotFound] when there was none or more than one. A digest that is
// listed twice is one digest, here and in Find.
func (m *MemoryStore) Consume(_ context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	if err := refuseNow("consume", now); err != nil {
		return token.Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	matches := m.live(p, digests, now)
	for i := range matches {
		m.mark(string(matches[i].Digest), now)
	}
	return theOne(matches)
}

// Invalidate marks every unused record of the purpose and subject used and
// returns how many of them were live.
func (m *MemoryStore) Invalidate(_ context.Context, p token.Purpose, subject string, now time.Time) (int, error) {
	if err := refuse("invalidate", subject, now); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spend(p, subject, now), nil
}

// Import adds r, and returns [store.ErrDuplicate] when any of digests or that of
// r is held.
func (m *MemoryStore) Import(_ context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	if err := refuse("import", r.Subject, now); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held(digests...) {
		return store.ErrDuplicate
	}
	return m.add(r)
}

// Find returns the live record of p among digests, or [store.ErrNotFound] when
// there is none or more than one, and writes nothing.
func (m *MemoryStore) Find(_ context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	if err := refuseNow("find", now); err != nil {
		return token.Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return theOne(m.live(p, digests, now))
}

// theOne returns the only one of matches. Two live records of one secret do not
// say whose it is, so neither is an answer.
func theOne(matches []token.Record) (token.Record, error) {
	if len(matches) != 1 {
		return token.Record{}, store.ErrNotFound
	}
	return clone(matches[0]), nil
}

// The caller of each function below holds the lock.

func (m *MemoryStore) held(digests ...keyring.Digest) bool {
	for _, d := range digests {
		if _, ok := m.records[string(d)]; ok {
			return true
		}
	}
	return false
}

func (m *MemoryStore) add(r token.Record) error {
	if m.held(r.Digest) {
		return store.ErrDuplicate
	}
	if m.records == nil {
		m.records = make(map[string]token.Record)
	}
	m.records[string(r.Digest)] = clone(r)
	return nil
}

// distinct returns each digest once, in the order in which it first comes.
func distinct(digests []keyring.Digest) []keyring.Digest {
	out := make([]keyring.Digest, 0, len(digests))
	seen := make(map[string]bool, len(digests))
	for _, d := range digests {
		if !seen[string(d)] {
			seen[string(d)] = true
			out = append(out, d)
		}
	}
	return out
}

// live returns the live records of p among digests, each once.
func (m *MemoryStore) live(p token.Purpose, digests []keyring.Digest, now time.Time) []token.Record {
	var matches []token.Record
	for _, d := range distinct(digests) {
		if r, ok := m.records[string(d)]; ok && r.Purpose == p && r.UsedAt.IsZero() && r.ExpiresAt.After(now) {
			matches = append(matches, r)
		}
	}
	return matches
}

// spend marks every unused record of p and subject used and returns how many of
// them were live.
func (m *MemoryStore) spend(p token.Purpose, subject string, now time.Time) int {
	live := 0
	for d := range m.records {
		r := m.records[d]
		if r.Purpose != p || r.Subject != subject || !r.UsedAt.IsZero() {
			continue
		}
		if r.ExpiresAt.After(now) {
			live++
		}
		m.mark(d, now)
	}
	return live
}

func (m *MemoryStore) mark(d string, now time.Time) {
	r := m.records[d]
	r.UsedAt = now
	m.records[d] = r
}

func clone(r token.Record) token.Record {
	r.Digest = bytes.Clone(r.Digest)
	r.Binding = bytes.Clone(r.Binding)
	return r
}

// refuseNow returns why no method may run at now, or nil. No refusal matches a
// sentinel of the store package.
func refuseNow(op string, now time.Time) error {
	if now.IsZero() {
		return fmt.Errorf("tokentest: %s: zero now", op)
	}
	return nil
}

// refuse returns why a method must not write for subject at now, or nil.
func refuse(op, subject string, now time.Time) error {
	switch {
	case now.IsZero():
		return refuseNow(op, now)
	case subject == "":
		return fmt.Errorf("tokentest: %s: empty subject", op)
	case len(subject) > maxSubject:
		return fmt.Errorf("tokentest: %s: subject longer than %d bytes", op, maxSubject)
	case !utf8.ValidString(subject):
		return fmt.Errorf("tokentest: %s: subject is not valid UTF-8", op)
	case strings.ContainsRune(subject, 0):
		return fmt.Errorf("tokentest: %s: subject holds a NUL byte", op)
	}
	return nil
}

var (
	_ token.Store    = (*MemoryStore)(nil)
	_ token.Finder   = (*MemoryStore)(nil)
	_ token.Importer = (*MemoryStore)(nil)
)
