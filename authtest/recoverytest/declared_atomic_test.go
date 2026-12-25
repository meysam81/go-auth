package recoverytest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Attack: a harness names a method in Atomic although it touches the data twice
// (CWE-367), and gives no seam that would show it. Only calls that really overlap
// do, so each store holds the first call between its accesses until the
// competing one has run.
func TestDeclaredAtomic_IsRaced(t *testing.T) {
	t.Parallel()
	mutants := make([]mutant.Mutant, 0, len(overlapFaults))
	for _, r := range overlapFaults {
		mutants = append(mutants, r.caught(r.fault, "Concurrent"+r.method+"/"+r.fails, undeclared(r.fault), r.broken))
	}
	mutant.Run(t, mutants...)
}
