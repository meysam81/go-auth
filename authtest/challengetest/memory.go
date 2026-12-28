package challengetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// MemoryStore is a correct [challenge.Store] in memory, for tests and examples.
// It keeps every expired challenge and window. The zero value is ready to use,
// and it is safe for concurrent use.
type MemoryStore struct {
	mu       sync.Mutex
	records  map[slot]*challenge.Record // the key is what keeps one per slot; no record is written to
	counters map[challenge.Counter]counted
}

// slot is where a subject has one challenge at a time.
type slot struct {
	subject string
	class   challenge.Class
	session string
}

// counted is a counter: how many attempts were taken, and until when it counts.
type counted struct {
	used int
	ends time.Time
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Create implements [challenge.Store].
func (m *MemoryStore) Create(_ context.Context, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.put(r)
	return nil
}

// Find implements [challenge.Store].
func (m *MemoryStore) Find(_ context.Context, tokens []keyring.Digest, now time.Time) (challenge.Record, error) {
	if err := refuse(now); err != nil {
		return challenge.Record{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.records {
		if r.ExpiresAt.After(now) && slices.ContainsFunc(tokens, func(d keyring.Digest) bool { return bytes.Equal(d, r.Token) }) {
			return cloneRecord(r), nil
		}
	}
	return challenge.Record{}, store.ErrNotFound
}

// Spend implements [challenge.Store].
func (m *MemoryStore) Spend(_ context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	if err := refuse(now, chargedSubjects(r.Charges)...); err != nil {
		return challenge.SpendResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.live(r.ID, r.Token, now)
	if !ok {
		return challenge.SpendResult{Outcome: challenge.OutcomeRefused}, nil
	}
	if rec.Attempts >= r.PerChallenge {
		return challenge.SpendResult{Outcome: challenge.OutcomeExhausted}, nil
	}
	res := m.take(r.Charges, now)
	if res.Outcome == challenge.OutcomeSpent {
		rec.Attempts++
		m.put(rec)
		res.Record = cloneRecord(&rec)
	}
	return res, nil
}

// Advance implements [challenge.Store].
func (m *MemoryStore) Advance(_ context.Context, a challenge.Advance, now time.Time) (bool, error) {
	if err := refuse(now, append(refundedSubjects(a.Refund), a.Subject)...); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.live(a.ID, a.Token, now)
	if !ok || rec.Subject != a.Subject || rec.Session != a.Session || a.ExpiresAt.After(rec.HardExpiresAt) {
		return false, nil
	}
	delete(m.records, slotOf(&rec))
	m.put(stepped(rec, &a))
	m.giveBack(a.Refund)
	return true, nil
}

// Consume implements [challenge.Store].
func (m *MemoryStore) Consume(_ context.Context, id string, token keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	if err := refuse(now, refundedSubjects(refund)...); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.live(id, token, now)
	if !ok {
		return false, nil
	}
	delete(m.records, slotOf(&rec))
	m.giveBack(refund)
	return true, nil
}

// Charge implements [challenge.Store].
func (m *MemoryStore) Charge(_ context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	if err := refuse(now, chargedSubjects(charges)...); err != nil {
		return challenge.SpendResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.take(charges, now), nil
}

// Refund implements [challenge.Store].
func (m *MemoryStore) Refund(_ context.Context, receipts []challenge.Receipt, now time.Time) error {
	if err := refuse(now, refundedSubjects(receipts)...); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.giveBack(receipts)
	return nil
}

// Discard implements [challenge.Store].
func (m *MemoryStore) Discard(_ context.Context, subject string, now time.Time) error {
	if err := refuse(now, subject); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	maps.DeleteFunc(m.records, func(at slot, _ *challenge.Record) bool { return at.subject == subject })
	return nil
}

// The methods below need m.mu held.

// put writes r into its slot, whatever is there.
func (m *MemoryStore) put(r challenge.Record) {
	if m.records == nil {
		m.records = make(map[slot]*challenge.Record)
	}
	stored := cloneRecord(&r)
	m.records[slotOf(&r)] = &stored
}

// live returns the unexpired record with this id and digest.
func (m *MemoryStore) live(id string, token keyring.Digest, now time.Time) (challenge.Record, bool) {
	for _, r := range m.records {
		if r.ID == id {
			return *r, bytes.Equal(r.Token, token) && r.ExpiresAt.After(now)
		}
	}
	return challenge.Record{}, false
}

// take takes one attempt from every charge, or from none and says why.
func (m *MemoryStore) take(charges []challenge.Charge, now time.Time) challenge.SpendResult {
	after := make(map[challenge.Counter]counted, len(charges))
	receipts := make([]challenge.Receipt, 0, len(charges))
	for _, c := range charges {
		w, taken := after[c.Counter]
		if !taken {
			w = m.counters[c.Counter]
		}
		if !w.ends.After(now) {
			w = counted{ends: now.Add(c.Window)}
		}
		if w.used >= c.Limit {
			return m.locked(charges, now)
		}
		w.used++
		after[c.Counter] = w
		receipts = append(receipts, challenge.Receipt{Counter: c.Counter, WindowEnds: w.ends})
	}
	if m.counters == nil {
		m.counters = make(map[challenge.Counter]counted)
	}
	maps.Copy(m.counters, after)
	return challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: receipts}
}

// locked reads which counters are full; with none, nothing is locked.
func (m *MemoryStore) locked(charges []challenge.Charge, now time.Time) challenge.SpendResult {
	var res challenge.SpendResult
	for _, c := range charges {
		if w := m.counters[c.Counter]; w.ends.After(now) && w.used >= c.Limit {
			res.Outcome = challenge.OutcomeLocked
			if w.ends.After(res.RetryAt) {
				res.RetryAt = w.ends
			}
		}
	}
	return res
}

// giveBack returns one attempt per receipt whose window is still the counter's.
func (m *MemoryStore) giveBack(receipts []challenge.Receipt) {
	for _, r := range receipts {
		if w := m.counters[r.Counter]; w.used > 0 && w.ends.Equal(r.WindowEnds) {
			w.used--
			m.counters[r.Counter] = w
		}
	}
}

// stepped is r after a.
func stepped(r challenge.Record, a *challenge.Advance) challenge.Record {
	r.Class, r.Token, r.Stage = a.Class, a.Next, a.Stage
	r.Methods, r.Proofs, r.Facts = a.Methods, a.Proofs, a.Facts
	r.ExpiresAt = a.ExpiresAt
	if a.ResetAttempts {
		r.Attempts = 0
	}
	return r
}

func slotOf(r *challenge.Record) slot { return slot{r.Subject, r.Class, r.Session} }

func cloneRecord(r *challenge.Record) challenge.Record {
	out := *r
	out.Token = bytes.Clone(r.Token)
	out.Methods = slices.Clone(r.Methods)
	if r.Proofs != nil { // as it was given: the suite sends a store both forms of empty
		out.Proofs = make([]amr.Proof, len(r.Proofs))
	}
	for i, p := range r.Proofs {
		out.Proofs[i] = amr.Proof{Kind: p.Kind, ID: bytes.Clone(p.ID)}
	}
	out.Facts = bytes.Clone(r.Facts)
	return out
}

func chargedSubjects(charges []challenge.Charge) []string {
	out := make([]string, 0, len(charges)+1)
	for _, c := range charges {
		out = append(out, c.Counter.Subject)
	}
	return out
}

func refundedSubjects(receipts []challenge.Receipt) []string {
	out := make([]string, 0, len(receipts)+1)
	for _, r := range receipts {
		out = append(out, r.Counter.Subject)
	}
	return out
}

// refuse holds what a store refuses before it touches the data.
func refuse(now time.Time, subjects ...string) error {
	if now.IsZero() {
		return errors.New("challengetest: now is zero")
	}
	return refuseSubjects(subjects...)
}

const maxSubjectBytes = 255

func refuseSubjects(subjects ...string) error {
	for _, s := range subjects {
		if s == "" || len(s) > maxSubjectBytes || !utf8.ValidString(s) || strings.Contains(s, "\x00") {
			return fmt.Errorf("challengetest: a subject must be 1 to %d bytes of UTF-8 without NUL", maxSubjectBytes)
		}
	}
	return nil
}
