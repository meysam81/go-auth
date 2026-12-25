package tokentest

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// lockFaults are what a store with transactions can get wrong.
type lockFaults struct {
	without      string // the method that takes no lock
	perPurpose   bool   // the lock is of a subject and a purpose
	endsEarly    bool   // the lock ends with the method and not with the unit
	blind        bool   // a unit does not see what it wrote
	commitsAlone string // the method whose writes a unit cannot roll back

	failsAfterWait bool // a call that had to wait fails, as at a stricter isolation level
	keepsRefused   bool // a refused Replace in a unit leaves its marks
}

// unitDB is the committed data of a unitStore and its locks.
type unitDB struct {
	mu      sync.Mutex
	records map[string]token.Record
	locks   map[string]chan struct{}
	faults  lockFaults
}

func (db *unitDB) lock(key string) chan struct{} {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.locks[key] == nil {
		db.locks[key] = make(chan struct{}, 1)
	}
	return db.locks[key]
}

// unit is an open transaction: what it wrote, which nobody else sees before it
// commits, and the locks it holds.
type unit struct {
	own  map[string]token.Record
	held map[string]chan struct{}
}

func (db *unitDB) begin() *unit {
	return &unit{own: map[string]token.Record{}, held: map[string]chan struct{}{}}
}

func (db *unitDB) release(u *unit) {
	for key, lock := range u.held {
		<-lock
		delete(u.held, key)
	}
}

func (db *unitDB) end(u *unit, commit bool) {
	if commit {
		db.mu.Lock()
		maps.Copy(db.records, u.own)
		db.mu.Unlock()
	}
	db.release(u)
}

// view returns the committed records with those of u over them.
func (db *unitDB) view(u *unit) *MemoryStore {
	db.mu.Lock()
	defer db.mu.Unlock()
	m := &MemoryStore{records: maps.Clone(db.records)}
	if !db.faults.blind {
		maps.Copy(m.records, u.own)
	}
	return m
}

// acquire takes the locks of keys, and waits for each until ctx ends. A lock on
// a digest is what a unique index does: a second insert of it waits for the
// first one's transaction.
func (db *unitDB) acquire(ctx context.Context, u *unit, keys ...string) error {
	for _, key := range keys {
		if u.held[key] != nil {
			continue
		}
		lock := db.lock(key)
		if db.faults.failsAfterWait && len(lock) > 0 {
			lock <- struct{}{} // until the other transaction ends
			<-lock
			return errors.New("could not serialize access")
		}
		select {
		case lock <- struct{}{}:
			u.held[key] = lock
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// unitStore is a correct store with transactions, as a database is at READ
// COMMITTED: each writing method first takes the lock of the subject, and keeps
// it to the end of its transaction.
type unitStore struct {
	db      *unitDB
	bound   *unit // nil: every method is a transaction of its own
	between func()
}

func newUnitStore(faults lockFaults, between func()) *unitStore {
	return &unitStore{db: &unitDB{records: map[string]token.Record{}, locks: map[string]chan struct{}{}, faults: faults}, between: between}
}

// inUnit is the Unit of a harness over a unitStore.
func inUnit(_ *testing.T, st token.Store, fn func(token.Store) error) error {
	s, ok := st.(*unitStore)
	if !ok {
		return errors.New("not a unitStore")
	}
	u := s.db.begin()
	err := fn(&unitStore{db: s.db, bound: u, between: func() {}})
	s.db.end(u, err == nil)
	return err
}

func (s *unitStore) lockKey(p token.Purpose, subject string) string {
	if s.db.faults.perPurpose {
		return "subject " + subject + " " + string(p)
	}
	return "subject " + subject
}

// write runs call on what the transaction sees, behind the locks of subjects and
// of the digests to insert, and keeps what it changed unless it fails.
func (s *unitStore) write(ctx context.Context, method string, subjects []string, inserts []keyring.Digest, call func(m *MemoryStore) error) (err error) {
	u := s.bound
	if u == nil {
		u = s.db.begin()
		defer func() { s.db.end(u, err == nil) }()
	}
	keys := subjects
	if s.db.faults.without == method {
		keys = nil
	}
	if s.db.faults.endsEarly && s.bound != nil {
		defer s.db.release(u)
	}
	for _, d := range inserts {
		keys = append(keys, "digest "+string(d))
	}
	if failed := s.db.acquire(ctx, u, keys...); failed != nil {
		return failed
	}
	s.between()
	before := s.db.view(u)
	after := &MemoryStore{records: maps.Clone(before.records)}
	err = call(after)
	if err != nil && (!s.db.faults.keepsRefused || s.bound == nil) {
		return err
	}
	for d := range after.records {
		r := after.records[d]
		if old, ok := before.records[d]; !ok || !old.UsedAt.Equal(r.UsedAt) {
			u.own[d] = r
			s.escape(method, d, r)
		}
	}
	return err
}

// escape commits what method wrote, whatever becomes of its unit, when that is
// the fault of this store.
func (s *unitStore) escape(method, d string, r token.Record) {
	if s.db.faults.commitsAlone == method {
		s.db.mu.Lock()
		defer s.db.mu.Unlock()
		s.db.records[d] = r
	}
}

func (s *unitStore) Insert(ctx context.Context, r token.Record, now time.Time) error {
	if err := refuse("insert", r.Subject, now); err != nil {
		return err
	}
	return s.write(ctx, "Insert", []string{s.lockKey(r.Purpose, r.Subject)}, only(r), func(m *MemoryStore) error {
		return m.Insert(ctx, r, now)
	})
}

func (s *unitStore) Replace(ctx context.Context, r token.Record, now time.Time) error {
	if err := refuse("replace", r.Subject, now); err != nil {
		return err
	}
	return s.write(ctx, "Replace", []string{s.lockKey(r.Purpose, r.Subject)}, only(r), func(m *MemoryStore) error {
		m.spend(r.Purpose, r.Subject, now)
		return m.Insert(ctx, r, now) // a duplicate drops the marks with it
	})
}

func (s *unitStore) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (r token.Record, err error) {
	if refusal := refuseNow("consume", now); refusal != nil {
		return token.Record{}, refusal
	}
	u := s.bound
	if u == nil {
		u = &unit{}
	}
	var keys []string
	seen := s.db.view(u)
	for _, d := range digests {
		if held, ok := seen.records[string(d)]; ok && held.Purpose == p {
			keys = append(keys, s.lockKey(p, held.Subject))
		}
	}
	slices.Sort(keys)
	var answer error // no failure: the marks of a refused secret stay
	err = s.write(ctx, "Consume", keys, nil, func(m *MemoryStore) error {
		r, answer = m.Consume(ctx, p, digests, now)
		return nil
	})
	if err == nil {
		err = answer
	}
	return r, err
}

func (s *unitStore) Invalidate(ctx context.Context, p token.Purpose, subject string, now time.Time) (n int, err error) {
	if refusal := refuse("invalidate", subject, now); refusal != nil {
		return 0, refusal
	}
	err = s.write(ctx, "Invalidate", []string{s.lockKey(p, subject)}, nil, func(m *MemoryStore) (err error) {
		n, err = m.Invalidate(ctx, p, subject, now)
		return err
	})
	return n, err
}

func (s *unitStore) Import(ctx context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	if err := refuse("import", r.Subject, now); err != nil {
		return err
	}
	return s.write(ctx, "Import", []string{s.lockKey(r.Purpose, r.Subject)}, only(r), func(m *MemoryStore) error {
		return m.Import(ctx, r, digests, now)
	})
}

func (s *unitStore) Find(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	u := s.bound
	if u == nil {
		u = &unit{}
	}
	return s.db.view(u).Find(ctx, p, digests, now)
}

var (
	_ token.Store    = (*unitStore)(nil)
	_ token.Finder   = (*unitStore)(nil)
	_ token.Importer = (*unitStore)(nil)
)

// A store that waits for a lock gives up when its caller does.
func TestUnitStore_WaitEndsWithTheContext(t *testing.T) {
	t.Parallel()
	s := newUnitStore(lockFaults{}, func() {})
	r := memoryRecord(t, "s")
	err := inUnit(t, s, func(bound token.Store) error {
		if err := bound.Insert(t.Context(), r, future); err != nil {
			return err
		}
		if _, err := s.Find(t.Context(), r.Purpose, only(r), future); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("a record that is not committed is seen outside: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := s.Invalidate(ctx, r.Purpose, "s", future); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a call that waits for the lock answered %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(t.Context(), r.Purpose, only(r), future); err != nil {
		t.Errorf("after the commit: %v", err)
	}
}
