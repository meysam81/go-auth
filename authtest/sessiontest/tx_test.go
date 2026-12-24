package sessiontest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

// txStore is a memory store with the locks of a database: one for each subject
// and one for each family, taken in that order and held to the end of a
// transaction, which a bound handle shares with its caller.
type txStore struct {
	*MemoryStore
	fault txFault
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// txFault is what a broken txStore gets wrong.
type txFault struct {
	boundMintWrites bool // a bound handle runs Create
	noUndo          bool // a rollback undoes nothing
	noSubjectLock   bool // RevokeSubject does not lock the subject
}

func newTxStore(fault txFault) *txStore {
	return &txStore{MemoryStore: NewMemoryStore(), fault: fault, locks: make(map[string]*sync.Mutex)}
}

// transaction is what one transaction holds and how it is undone.
type transaction struct {
	store *txStore
	held  map[string]*sync.Mutex
	undo  []func()
}

func (s *txStore) begin() *transaction {
	return &transaction{store: s, held: make(map[string]*sync.Mutex)}
}

func (x *transaction) lock(key string) {
	if x.held[key] != nil {
		return
	}
	x.store.mu.Lock()
	l := x.store.locks[key]
	if l == nil {
		l = new(sync.Mutex)
		x.store.locks[key] = l
	}
	x.store.mu.Unlock()
	l.Lock()
	x.held[key] = l
}

func (x *transaction) end(rollback bool) {
	if rollback && !x.store.fault.noUndo {
		for _, undo := range slices.Backward(x.undo) {
			undo()
		}
	}
	for _, l := range x.held {
		l.Unlock()
	}
}

// family locks the family and records how to undo what follows.
func (x *transaction) family(id string) {
	x.lock("family " + id)
	restore := x.store.snapshot(id)
	x.undo = append(x.undo, func() { x.store.since(restore, func() {}) })
}

// snapshot returns a function that puts the family and its tokens back. It is
// for [MemoryStore.since].
func (m *MemoryStore) snapshot(id string) (restore func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, held := m.families[id]
	var rows []session.TokenRow
	m.each(id, func(t *session.TokenRow) { rows = append(rows, cloneRow(*t)) })
	return func() {
		m.drop(id, func(session.TokenRow) bool { return true })
		delete(m.families, id)
		if held {
			m.families[id] = cloneRecord(f)
		}
		for i := range rows {
			row := rows[i]
			m.tokens[string(row.Digest)] = row
		}
	}
}

// since puts back what was read before and runs do, in one step.
func (m *MemoryStore) since(restore, do func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	restore()
	do()
}

func (m *MemoryStore) familiesOf(subject string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for id := range m.families {
		f := m.families[id]
		if f.Subject == subject {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (s *txStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	x := s.begin()
	defer x.end(false)
	x.lock("subject " + r.Subject)
	return s.MemoryStore.Create(ctx, r, t, now)
}

func (s *txStore) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	x := s.begin()
	defer x.end(false)
	x.family(a.Family)
	return s.MemoryStore.Activate(ctx, a, now)
}

func (s *txStore) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	x := s.begin()
	defer x.end(false)
	x.family(k.Family)
	return s.MemoryStore.Rekey(ctx, k, now)
}

func (s *txStore) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	x := s.begin()
	defer x.end(false)
	x.family(r.Family)
	return s.MemoryStore.Rotate(ctx, r, now)
}

func (s *txStore) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	x := s.begin()
	defer x.end(false)
	return x.revoke(ctx, subject, family, now)
}

func (s *txStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	x := s.begin()
	defer x.end(false)
	return x.revokeSubject(ctx, subject, except, now)
}

func (s *txStore) Purge(ctx context.Context, subject string, now time.Time) error {
	x := s.begin()
	defer x.end(false)
	x.lock("subject " + subject)
	for _, id := range s.familiesOf(subject) {
		x.family(id)
	}
	return s.MemoryStore.Purge(ctx, subject, now)
}

func (x *transaction) revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	x.family(family)
	return x.store.MemoryStore.Revoke(ctx, subject, family, now)
}

func (x *transaction) revokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	if !x.store.fault.noSubjectLock {
		x.lock("subject " + subject)
	}
	for _, id := range x.store.familiesOf(subject) {
		x.family(id)
	}
	return x.store.MemoryStore.RevokeSubject(ctx, subject, except, now)
}

// boundStore is a txStore bound to one open transaction.
type boundStore struct {
	*txStore
	x *transaction
}

var errBound = errors.New("sessiontest: not inside a transaction of the caller")

func (b *boundStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if b.fault.boundMintWrites {
		return b.txStore.Create(ctx, r, t, now)
	}
	return errBound
}

func (b *boundStore) Activate(context.Context, session.Activation, time.Time) (bool, error) {
	return false, errBound
}

func (b *boundStore) Rekey(context.Context, session.Rekey, time.Time) (bool, error) {
	return false, errBound
}

func (b *boundStore) Rotate(context.Context, session.Rotation, time.Time) (session.RotateResult, error) {
	return session.RotateResult{}, errBound
}

func (b *boundStore) EraseSuccessors(context.Context, time.Time) (int, error) { return 0, errBound }

func (b *boundStore) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	return b.x.revoke(ctx, subject, family, now)
}

func (b *boundStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	return b.x.revokeSubject(ctx, subject, except, now)
}

func inTx(_ *testing.T, st session.Store, fn func(session.Store) error) error {
	s, ok := st.(*txStore)
	if !ok {
		return errors.New("not a txStore")
	}
	x := s.begin()
	err := fn(&boundStore{txStore: s, x: x})
	x.end(err != nil)
	return err
}

func txHarness(fault txFault) Harness {
	h := memoryHarness()
	h.New = func(*testing.T) session.Store { return newTxStore(fault) }
	h.Capabilities.SharedTransaction, h.Tx = true, inTx
	return *h
}

func TestSuite_TransactionalStore(t *testing.T) {
	t.Parallel()
	Suite(txHarness(txFault{}))(t)
}
