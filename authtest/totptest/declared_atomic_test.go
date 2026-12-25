package totptest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Attack: a harness names a method in Atomic although it touches the data twice
// (CWE-367), and gives no seam that would show it. Only calls that really
// overlap do, so each store holds the first call between its accesses until the
// competing one has run.
func TestDeclaredAtomic_IsRaced(t *testing.T) {
	t.Parallel()
	mutants := make([]mutant.Mutant, 0, len(overlapFaults))
	for _, f := range overlapFaults {
		mutants = append(mutants, f.caught("Concurrent"+f.method+"/"+f.scenario, harness()))
	}
	mutant.Run(t, mutants...)
}
