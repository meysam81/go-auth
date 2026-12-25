package challengetest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Harness connects [Suite] to an application's store.
//
// The raced methods are Create, Spend, Advance, Consume, Charge, Refund and
// Discard. Each is proved to be one atomic step in one of two ways: named in
// Atomic, or run through Seam.
//
// The suite cannot see a transaction of the caller nor a second server. That a
// store bound to a caller's transaction refuses Create, Spend, Charge and
// Refund, that a rollback of the caller undoes Advance and Consume, and that no
// read goes to a replica that lags, are for tests of your own.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest. What
	// Create, Spend, Charge and Refund write is committed when they return.
	//
	// The Concurrent subtests prove a method atomic only when their 32 callers
	// reach the database on separate connections at the same moment. A
	// database/sql pool keeps two idle connections by default, so the callers may
	// run one after another and a broken method can pass. Give each store a pool
	// that already holds 32 open connections.
	New func(t *testing.T) challenge.Store

	// NewSubject returns the id of a subject no other call has returned, of at
	// most 200 bytes. It is required.
	//
	// The suite also uses other spellings of it as subjects of their own: with a
	// letter added in either case, with a trailing space, and filled up to 255
	// bytes. Test the store on a schema that takes any subject of 1 to 255 bytes
	// of UTF-8 without a NUL byte: a foreign key to a table of users, or a column
	// of a narrower type, refuses them.
	NewSubject func(t *testing.T) string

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
	Seam func(t *testing.T, between func()) challenge.Store

	// Atomic names the raced methods that touch the data once: one statement, or
	// one script. The suite fails when between runs inside one of them, and when it
	// runs inside none of the others.
	//
	// Create belongs here only when its one statement cannot overlap an Advance
	// into the same slot. In SQL it takes the subject's lock first, and is then two
	// accesses: without the lock a move into a slot that is being created ends in a
	// unique violation.
	Atomic []string
}

// raced are the methods that must be one atomic step each.
var raced = []struct {
	method    string
	scenarios []scenario
}{
	{"Create", createScenarios}, {"Spend", spendScenarios}, {"Advance", advanceScenarios}, {"Consume", consumeScenarios},
	{"Charge", chargeScenarios}, {"Refund", refundScenarios}, {"Discard", discardScenarios},
}

func (h *Harness) races() mutant.Races {
	methods := make([]string, len(raced))
	for i := range raced {
		methods[i] = raced[i].method
	}
	return mutant.Races{Methods: methods, Atomic: h.Atomic, Seam: h.Seam != nil}
}

func (h *Harness) problems(t *testing.T, races mutant.Races) []string {
	t.Helper()
	problems := races.Problems()
	if h.NewSubject == nil {
		problems = append(problems, "NewSubject is nil: it is required")
	}
	if h.New == nil {
		return append(problems, "New is nil: it is required")
	}
	if h.New(t) == nil {
		return append(problems, "New returned a nil store")
	}
	return problems
}
