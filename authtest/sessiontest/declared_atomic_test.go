package sessiontest

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/session"
)

// Attack: a harness names Activate in Atomic although its second path, the one
// of a rotation, reads and then writes (CWE-367). Only callers that really race
// on that path show it.
func TestDeclaredAtomic_ActivateOfARotationIsRaced(t *testing.T) {
	t.Parallel()
	b := broken{activate: func(s *brokenStore, a session.Activation, now time.Time) (bool, error) {
		if s.held(a.Family).State == session.StatePending {
			return s.rightActivate(a, now)
		}
		restore := s.snapshot(a.Family)
		time.Sleep(20 * time.Millisecond)
		var ok bool
		s.since(restore, func() { ok = s.activate(a, now) })
		return ok, nil
	}}
	mutant.Run(t, mutant.Mutant{Name: "ActivateOfARotationDeclaredAtomic", Fails: "ConcurrentActivate_OneWinner/Rotation", Suite: b.suite()})
}
