package recoverytest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/recovery"
)

// Harness connects [Suite] to an application's store.
//
// The raced methods are Replace and Spend. Each is proved to be one atomic step
// in one of two ways: named in Atomic, or run through Seam. Delete, Status and
// Find are no raced methods and Atomic does not take them. With a Seam the suite
// also forces a new sheet into each of them; without one it only starts the calls
// at the same moment, and a removal or a read in two accesses can pass.
//
// What the suite cannot see: a write that the caller's transaction rolls back
// afterwards, a read answered by a replica that lags, and the instant of use,
// which no method returns. Do not hand it a store bound to a transaction. Find and
// Status must read what was committed last.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or schema
	// is the usual way. It is required, and called once per subtest.
	//
	// The Concurrent subtests prove a method atomic only when their callers, at
	// most 32, reach the database on separate connections at the same moment. Give
	// each store a pool that already holds 32 open connections: a pool that opens
	// them on demand runs the callers one after another, and a read followed by a
	// write can pass.
	New func(t *testing.T) recovery.Store

	// NewSubject returns a subject the application's store accepts and that no
	// other call has returned, for example the key of a freshly inserted user row
	// when the table holds a foreign key to users. It is required. It gives at most
	// 254 bytes, with a letter in it where the application's subjects have one: the
	// suite asks for the same subject in the other case and with a space at its end.
	NewSubject func(t *testing.T) string

	// Seam returns a store like New's on which every call of a method that touches
	// the data more than once runs between after its first access and before its
	// second. The suite runs a competing call there. A method with one access never
	// calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It may be nil only when Atomic names every raced method. Give it all the same
	// when Delete, Status or Find touches the data more than once.
	Seam func(t *testing.T, between func()) recovery.Store

	// Atomic names the raced methods that touch the data once: one statement, or
	// one script. The suite fails when between runs inside one of them, and when it
	// runs inside none of the others.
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
	if h.NewSubject == nil {
		problems = append(problems, "NewSubject is nil: it is required")
	}
	return problems
}
