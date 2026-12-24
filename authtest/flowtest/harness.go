package flowtest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/store"
)

// Harness connects [Suite] to an application's store.
//
// The raced methods are Put and Take. Each is proved to be one atomic step in
// one of two ways: named in Atomic, or run through Seam.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest.
	//
	// ConcurrentTake_OneWinner and ConcurrentPut_OneWinner prove their method
	// atomic only when their 32 callers reach the database on separate
	// connections at the same moment. A database/sql pool keeps two idle
	// connections by default, so each caller may open a fresh one, which takes
	// longer than a Take: the callers then run one after another, and a Take that
	// reads, then writes, can pass. Give each store a pool that already holds 32
	// open connections, as newDB in examples/sqlitestore does.
	New func(t *testing.T) store.FlowStore

	// Seam returns a store like New's on which every call of a method that
	// touches the data more than once runs between after its first access and
	// before its second. The suite runs a competing call there. A method with one
	// access never calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It may be nil only when Atomic names every raced method.
	Seam func(t *testing.T, between func()) store.FlowStore

	// Atomic names the raced methods, of "Put" and "Take", that touch the data
	// once: one statement, or one script. The suite fails when between runs inside
	// one of them, and when it runs inside none of the others.
	Atomic []string
}

func (h Harness) races() mutant.Races {
	methods := make([]string, 0, len(raced))
	for _, m := range raced {
		methods = append(methods, m.method)
	}
	return mutant.Races{Methods: methods, Atomic: h.Atomic, Seam: h.Seam != nil}
}

func (h Harness) problems(races mutant.Races) []string {
	problems := races.Problems()
	if h.New == nil {
		problems = append(problems, "New is nil: it is required")
	}
	return problems
}
