package sessiontest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// maxID is the longest subject or family id a store holds, in bytes.
const maxID = 255

// MemoryStore is an in-memory [session.Store] with every capability of the
// contract. For tests and examples, never production: it forgets everything on
// exit, shares nothing between processes and never deletes an ended family. It
// reads no clock: every call names its now. It copies what it is given and what
// it returns. It has no transactions, so no handle of it is bound to one. The
// zero value is ready to use.
type MemoryStore struct {
	mu       sync.Mutex
	families map[string]session.Record
	tokens   map[string]session.TokenRow // by the bytes of the digest
	purged   map[string]bool             // by subject
}

// NewMemoryStore returns an empty [MemoryStore].
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

var _ interface {
	session.RotatingStore
	session.Toucher
	session.Lister
	session.Purger
	session.AttrsWriter
} = (*MemoryStore)(nil)

// refuse returns why a method must not run with these arguments, or nil. No
// refusal matches a sentinel.
func refuse(now time.Time, ids ...string) error {
	if now.IsZero() {
		return errors.New("sessiontest: the instant is zero")
	}
	for _, id := range ids {
		if id == "" || len(id) > maxID || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
			return errors.New("sessiontest: a subject or family id is not 1 to 255 bytes of UTF-8 without a NUL byte")
		}
	}
	return nil
}

func cloneRecord(r session.Record) session.Record {
	r.Methods = slices.Clone(r.Methods)
	r.Proofs = slices.Clone(r.Proofs)
	for i := range r.Proofs {
		r.Proofs[i].ID = bytes.Clone(r.Proofs[i].ID)
	}
	r.Attrs = bytes.Clone(r.Attrs)
	return r
}

func cloneRow(t session.TokenRow) session.TokenRow {
	t.Digest, t.Successor = bytes.Clone(t.Digest), bytes.Clone(t.Successor)
	return t
}

// Create inserts r and t, or neither.
func (m *MemoryStore) Create(_ context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if err := refuse(now, r.Subject, r.Family); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.create(r, t)
}

func (m *MemoryStore) create(r session.Record, t session.TokenRow) error {
	if m.purged[r.Subject] {
		return session.ErrPurged
	}
	_, family := m.families[r.Family]
	_, token := m.tokens[string(t.Digest)]
	if family || token {
		return store.ErrDuplicate
	}
	if m.families == nil {
		m.families, m.tokens = make(map[string]session.Record), make(map[string]session.TokenRow)
	}
	m.families[r.Family] = cloneRecord(r)
	m.tokens[string(t.Digest)] = cloneRow(t)
	return nil
}

// Activate commits a pending mint or a pending rotation.
func (m *MemoryStore) Activate(_ context.Context, a session.Activation, now time.Time) (bool, error) {
	if err := refuse(now); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activate(a, now), nil
}

func (m *MemoryStore) activate(a session.Activation, now time.Time) bool {
	f, next := m.families[a.Family], m.tokens[string(a.Digest)]
	if next.Family != a.Family || next.State != session.TokenPending {
		return false
	}
	switch {
	case f.State == session.StatePending && now.Before(f.ActivateBy):
		f.State = session.StateActive
	case f.State == session.StateActive && now.Before(f.ExpiresAt):
		m.each(a.Family, func(t *session.TokenRow) {
			switch t.State {
			case session.TokenCurrent:
				t.State, t.RotatedAt = session.TokenRotated, now // and keeps its successor
			case session.TokenRotated:
				t.Successor = nil
			default:
			}
		})
		f.Generation++
		f.LastSeenAt = now
		f.Fingerprint = a.Fingerprint
	default:
		return false
	}
	next.State = session.TokenCurrent
	m.families[a.Family], m.tokens[string(a.Digest)] = f, next
	return true
}

// each runs edit on every token row of the family.
func (m *MemoryStore) each(family string, edit func(*session.TokenRow)) {
	for key := range m.tokens {
		if t := m.tokens[key]; t.Family == family {
			edit(&t)
			m.tokens[key] = t
		}
	}
}

// drop deletes the token rows of the family that match.
func (m *MemoryStore) drop(family string, match func(session.TokenRow) bool) {
	for key := range m.tokens {
		if t := m.tokens[key]; t.Family == family && match(t) {
			delete(m.tokens, key)
		}
	}
}

// Get returns the family, or [store.ErrNotFound].
func (m *MemoryStore) Get(_ context.Context, family string) (session.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.families[family]
	if !ok {
		return session.Record{}, store.ErrNotFound
	}
	return cloneRecord(f), nil
}

// Lookup returns the token row that matches any digest and its family, or
// [store.ErrNotFound].
func (m *MemoryStore) Lookup(_ context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range digests {
		if t, ok := m.tokens[string(d)]; ok {
			return cloneRecord(m.families[t.Family]), cloneRow(t), nil
		}
	}
	return session.Record{}, session.TokenRow{}, store.ErrNotFound
}

// Rekey swaps the head token while the family is at k.Generation.
func (m *MemoryStore) Rekey(_ context.Context, k session.Rekey, now time.Time) (bool, error) {
	if err := refuse(now, k.Subject, k.Family); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rekey(k, now), nil
}

func (m *MemoryStore) rekey(k session.Rekey, now time.Time) bool {
	f := m.families[k.Family]
	if f.Subject != k.Subject || f.State != session.StateActive || f.Generation != k.Generation || !now.Before(f.ExpiresAt) {
		return false
	}
	m.drop(k.Family, func(t session.TokenRow) bool {
		return t.State != session.TokenRotated || !t.RotatedAt.Before(k.DropRotatedSince)
	})
	f.Generation++
	f.Methods, f.Proofs, f.Fingerprint, f.AuthTime, f.LastSeenAt = k.Methods, k.Proofs, k.Fingerprint, k.AuthTime, now
	m.families[k.Family] = cloneRecord(f)
	m.tokens[string(k.Next.Digest)] = cloneRow(k.Next)
	return true
}

// Revoke ends one pending or active family of subject.
func (m *MemoryStore) Revoke(_ context.Context, subject, family string, now time.Time) (bool, error) {
	if err := refuse(now, subject, family); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.families[family].Subject != subject {
		return false, nil
	}
	return m.revoke(family, now), nil
}

// revoke ends a pending or active family: one write of the family row, and the
// sealed values gone.
func (m *MemoryStore) revoke(family string, now time.Time) bool {
	f := m.families[family]
	if f.State != session.StatePending && f.State != session.StateActive {
		return false
	}
	f.State, f.RevokedAt, f.Attrs = session.StateRevoked, now, nil
	m.families[family] = f
	m.each(family, func(t *session.TokenRow) { t.Successor = nil })
	return true
}

// RevokeSubject ends every pending or active family of subject but except.
func (m *MemoryStore) RevokeSubject(_ context.Context, subject, except string, now time.Time) (int, error) {
	if err := refuse(now, subject); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ended := 0
	for id := range m.families {
		if m.families[id].Subject == subject && id != except && m.revoke(id, now) {
			ended++
		}
	}
	return ended, nil
}

// Rotate decides what a presented refresh token gets.
func (m *MemoryStore) Rotate(_ context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	if err := refuse(now); err != nil {
		return session.RotateResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rotate(r, now), nil
}

// rotate is the outcome table of [session.Rotator], one case for each line, in
// its order.
func (m *MemoryStore) rotate(r session.Rotation, now time.Time) session.RotateResult {
	f, presented := m.families[r.Family], m.tokens[string(r.Presented)]
	var pending, head session.TokenRow
	m.each(r.Family, func(t *session.TokenRow) {
		switch t.State {
		case session.TokenPending:
			pending = *t
		case session.TokenCurrent:
			head = *t
		default:
		}
	})
	inWindow := now.Before(presented.RotatedAt.Add(r.Grace+r.Skew)) && presented.Generation+1 == f.Generation
	outcome := func(o session.RotateOutcome) session.RotateResult { return session.RotateResult{Outcome: o} }
	switch {
	case f.State != session.StateActive || !now.Before(f.ExpiresAt):
		return outcome(session.RotateRefused)
	case presented.Family != r.Family:
		return outcome(session.RotateUnknown)
	case presented.State == session.TokenPending:
		return outcome(session.RotateRefused)
	case presented.State == session.TokenCurrent && pending.State == session.TokenPending && now.Before(pending.CreatedAt.Add(r.PendingFor)):
		return outcome(session.RotateRetry)
	case presented.State == session.TokenCurrent:
		m.drop(r.Family, func(t session.TokenRow) bool { return t.State == session.TokenPending })
		m.tokens[string(r.Next.Digest)] = cloneRow(r.Next)
		presented.Successor = bytes.Clone(r.Successor)
		m.tokens[string(r.Presented)] = presented
		return outcome(session.RotateRotated)
	case r.Grace == 0:
	case now.Before(presented.RotatedAt.Add(-r.PendingFor - r.Skew)):
		return outcome(session.RotateRefused)
	case inWindow && len(presented.Successor) > 0:
		return session.RotateResult{
			Outcome: session.RotateReplayed, Successor: bytes.Clone(presented.Successor),
			SuccessorDigest: bytes.Clone(head.Digest), Generation: f.Generation,
		}
	case inWindow:
		return outcome(session.RotateRefused)
	}
	m.revoke(r.Family, now)
	return outcome(session.RotateReuseDetected)
}

// EraseSuccessors drops the sealed successors of tokens rotated before the
// instant.
func (m *MemoryStore) EraseSuccessors(_ context.Context, rotatedBefore time.Time) (int, error) {
	if err := refuse(rotatedBefore); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	erased := 0
	for key := range m.tokens {
		if t := m.tokens[key]; t.State == session.TokenRotated && t.RotatedAt.Before(rotatedBefore) && len(t.Successor) > 0 {
			t.Successor = nil
			m.tokens[key] = t
			erased++
		}
	}
	return erased, nil
}

// Touch moves the last visit of an active family forward, never back.
func (m *MemoryStore) Touch(_ context.Context, family string, seen time.Time) error {
	if err := refuse(seen); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.families[family]; f.State == session.StateActive && f.LastSeenAt.Before(seen) {
		f.LastSeenAt = seen
		m.families[family] = f
	}
	return nil
}

// List returns the subject's active, unexpired families, the oldest first and
// without their attributes.
func (m *MemoryStore) List(_ context.Context, subject string, now time.Time) ([]session.Record, error) {
	if err := refuse(now, subject); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []session.Record
	for id := range m.families {
		if f := m.families[id]; f.Subject == subject && f.State == session.StateActive && now.Before(f.ExpiresAt) {
			f.Attrs = nil
			out = append(out, cloneRecord(f))
		}
	}
	slices.SortFunc(out, func(a, b session.Record) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// Purge deletes the subject's families and tokens and leaves a tombstone.
func (m *MemoryStore) Purge(_ context.Context, subject string, now time.Time) error {
	if err := refuse(now, subject); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.purged == nil {
		m.purged = make(map[string]bool)
	}
	m.purged[subject] = true
	for id := range m.families {
		if m.families[id].Subject == subject {
			m.drop(id, func(session.TokenRow) bool { return true })
			delete(m.families, id)
		}
	}
	return nil
}

// SetAttrs writes the attributes of an active, unexpired family still at rev.
func (m *MemoryStore) SetAttrs(_ context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	if err := refuse(now); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.setAttrs(family, rev, sealed, version, now), nil
}

func (m *MemoryStore) setAttrs(family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) bool {
	f := m.families[family]
	if f.State != session.StateActive || !now.Before(f.ExpiresAt) || f.AttrsRev != rev {
		return false
	}
	f.Attrs, f.AttrsVersion, f.AttrsRev = bytes.Clone(sealed), version, rev+1
	m.families[family] = f
	return true
}
