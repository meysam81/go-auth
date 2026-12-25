package hashtest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Attack: a harness names a method in Atomic although it reads and then writes
// (CWE-367). Only callers that really race show it.
func TestDeclaredAtomic_IsRaced(t *testing.T) {
	t.Parallel()
	declared := func(name, fails string, b *broken) mutant.Mutant {
		b.undeclared, b.fails = true, fails
		return mutant.Mutant{Name: name, Fails: fails, Suite: b.suite()}
	}
	mutant.Run(t,
		declared("SwapReadThenWrite", "ConcurrentSwap_OneWinner", &broken{swap: swapReadThenWrite}),
		declared("WriteReadThenWrite", "ConcurrentWrite_OneWinner", &broken{write: writeReadThenWrite}),
		declared("SwapExcludesSwapsOnly", "ConcurrentSwapAndWrite_NewPasswordStands", &broken{swap: swapLosesToSwapsOnly}),
	)
}
