package challengetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// lockStore is a correct store of two accesses that holds a lock over both, as a
// transaction holds its rows: it reads, runs between, and writes.
type lockStore struct {
	MemoryStore
	unit    sync.Mutex
	between func()
}

func (s *lockStore) begin() (commit func()) {
	s.unit.Lock()
	s.mu.Lock() // the first access: a look at the data
	_ = len(s.records)
	s.mu.Unlock()
	s.between()
	return s.unit.Unlock
}

func (s *lockStore) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	defer s.begin()()
	return s.MemoryStore.Create(ctx, r, now)
}

func (s *lockStore) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	defer s.begin()()
	return s.MemoryStore.Spend(ctx, r, now)
}

func (s *lockStore) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	defer s.begin()()
	return s.MemoryStore.Advance(ctx, a, now)
}

func (s *lockStore) Consume(ctx context.Context, id string, handle keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	defer s.begin()()
	return s.MemoryStore.Consume(ctx, id, handle, refund, now)
}

func (s *lockStore) Charge(ctx context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	defer s.begin()()
	return s.MemoryStore.Charge(ctx, charges, now)
}

func (s *lockStore) Refund(ctx context.Context, receipts []challenge.Receipt, now time.Time) error {
	defer s.begin()()
	return s.MemoryStore.Refund(ctx, receipts, now)
}

func (s *lockStore) Discard(ctx context.Context, subject string, now time.Time) error {
	defer s.begin()()
	return s.MemoryStore.Discard(ctx, subject, now)
}

// The competitor waits for the lock of the first call: no deadlock, and no
// failure of a store that is right.
func TestSuite_LockingStorePasses(t *testing.T) {
	t.Parallel()
	Suite(Harness{New: newMemory, NewSubject: newSubject, Seam: func(_ *testing.T, between func()) challenge.Store {
		return &lockStore{between: between}
	}})(t)
}
