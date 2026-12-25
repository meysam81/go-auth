package totptest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// statementStore removes as a database at READ COMMITTED does: a statement picks
// the rows that are committed when it starts, then waits for the transaction
// that holds one of them, and never looks for rows that transaction added.
type statementStore struct {
	lockingStore
	oneStatement bool
	meeting      *meeting
}

func (s *statementStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	defer s.meeting.enter("Enable", subject, true)()
	return s.lockingStore.Enable(ctx, subject, id, secret, step, now)
}

func (s *statementStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := refuse("delete", subject, now); err != nil {
		return err
	}
	pending, current := slot{subject, true}, slot{subject, false}
	// Enable goes on once the first statement has picked its rows: the removal
	// waits for the lock that Enable holds, so it cannot run to its end.
	picked := s.meeting.enter("Delete", subject, true)
	if !s.oneStatement {
		s.deleteRows(subject, picked, pending)
		picked = func() {}
	}
	s.deleteRows(subject, picked, pending, current)
	return nil
}

// deleteRows is one DELETE statement. It runs picked when it has picked its rows.
func (s *statementStore) deleteRows(subject string, picked func(), where ...slot) {
	s.mu.Lock()
	seen := slices.DeleteFunc(where, func(key slot) bool {
		_, held := s.records[key]
		return !held
	})
	s.mu.Unlock()
	picked()
	if len(seen) == 0 {
		return
	}
	defer s.hold("Delete", subject)()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range seen {
		delete(s.records, key)
	}
}

// removals returns the suite over a store with a removal of one or two
// statements: with Enable run through the seam, and with Enable declared atomic.
// In both, every removal that races Enable picks its rows while Enable holds
// them.
func removals(oneStatement bool) (interleaved, concurrent func(*testing.T)) {
	open := func(t *testing.T, between func()) totp.Store {
		s := &statementStore{oneStatement: oneStatement}
		s.wired, s.between = "Enable", between
		if inSubtest(t, "InterleavedEnable/RemovalInside") || inSubtest(t, "ConcurrentEnable/RemovalInside") {
			s.meeting = newMeeting("Enable", 0, 1, between) // the store does not count PutPending
			s.between = s.meeting.between
		}
		return s
	}
	seam := harness()
	seam.New = func(t *testing.T) totp.Store { return open(t, func() {}) }
	declared := seam
	seam.Atomic = slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == "Enable" })
	seam.Seam = open
	return Suite(seam), Suite(declared)
}

// The attack: remove a factor while its confirmation commits, and sign in with
// it afterwards (CWE-362). One DELETE for the subject waits for Enable, misses
// the current record that Enable wrote and answers no error.
func TestRemoveDuringEnable_OneStatementFails(t *testing.T) {
	t.Parallel()
	interleaved, concurrent := removals(true)
	mutant.Run(t,
		mutant.Mutant{Name: "Interleaved", Fails: "InterleavedEnable/RemovalInside", Suite: interleaved},
		mutant.Mutant{Name: "Concurrent", Fails: "ConcurrentEnable/RemovalInside", Suite: concurrent},
	)
}

// The shape the contract states, the pending row first, passes the whole suite.
func TestRemoveDuringEnable_TwoStatementsPass(t *testing.T) {
	t.Parallel()
	interleaved, concurrent := removals(false)
	t.Run("Interleaved", func(t *testing.T) {
		t.Parallel()
		interleaved(t)
	})
	t.Run("Concurrent", func(t *testing.T) {
		t.Parallel()
		concurrent(t)
	})
}
