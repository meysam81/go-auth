package recoverytest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// splitFaults are removals and reads in two accesses. No harness declares those
// methods, so the suite forces a new sheet into them whenever it has a seam.
var splitFaults = []race{
	{"DeleteTakesHalfANewSheet", "Delete", "RemovalWithReplaceInside", 1, 1},
	{"DeleteTakesHalfANewSheet", "Delete", "RemovalWithFirstReplaceInside", 0, 1},
	{"StatusReadsTwice", "Status", "StatusWithReplaceInside", 1, 1},
	{"FindReadsTwice", "Find", "FindWithReplaceInside", 1, 1},
}

// Attack: a removal or a read that is two accesses, overlapped by a new sheet
// (CWE-362). Started at the same moment, the two calls overlap only by chance:
// the suite has to force them.
func TestMutants_SplitStoresAreCaught(t *testing.T) {
	t.Parallel()
	mutants := make([]mutant.Mutant, 0, len(splitFaults))
	for _, r := range splitFaults {
		mutants = append(mutants, r.caught(r.fault+"_"+r.fails, r.fails, throughSeam(r.fault, ""), r.broken))
	}
	mutant.Run(t, mutants...)
}
