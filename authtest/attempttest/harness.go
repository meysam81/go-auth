package attempttest

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Capabilities are the interfaces a store implements beside
// [attempt.Counter]. The suite checks the declaration both ways: a capability
// the store has and does not declare would go untested.
type Capabilities struct {
	Peek  bool // attempt.Peeker
	Sweep bool // attempt.Sweeper
	Marks bool // attempt.Marks
}

// covers reports whether c declares all that needs asks for.
func (c Capabilities) covers(needs Capabilities) bool {
	return (c.Peek || !needs.Peek) && (c.Sweep || !needs.Sweep) && (c.Marks || !needs.Marks)
}

// problems returns in what the store that from returned differs from c.
func (c Capabilities) problems(from string, s attempt.Counter) []string {
	if s == nil {
		return []string{from + " returned a nil store"}
	}
	_, peeks := s.(attempt.Peeker)
	_, sweeps := s.(attempt.Sweeper)
	_, marks := s.(attempt.Marks)
	var problems []string
	for _, tc := range []struct {
		name, implements string
		declared, has    bool
	}{
		{"Peek", "attempt.Peeker", c.Peek, peeks},
		{"Sweep", "attempt.Sweeper", c.Sweep, sweeps},
		{"Marks", "attempt.Marks", c.Marks, marks},
	} {
		switch {
		case tc.declared && !tc.has:
			problems = append(problems, fmt.Sprintf("Capabilities declares %s, but the store of %s, a %T, does not implement %s", tc.name, from, s, tc.implements))
		case !tc.declared && tc.has:
			problems = append(problems, fmt.Sprintf("the store of %s, a %T, implements %s, but Capabilities does not declare %s: it would go untested", from, s, tc.implements, tc.name))
		}
	}
	return problems
}

// Harness connects [Suite] to an application's store.
//
// The raced methods are Hit and, when Capabilities declares it, Sweep. Each is
// proved to be one atomic step in one of two ways: named in Atomic, or run
// through Seam.
//
// The suite cannot see everything. A store bound to a transaction that the
// caller rolls back passes and then forgets every failed attempt, which is
// unlimited guessing: give the suite, and the application, a store that commits
// before it returns. A store that reads from a replica may pass here and miss a
// hit in production.
type Harness struct {
	// New returns an empty store: Sweep takes no key, so a window another
	// subtest left behind would be counted. A fresh table or schema is the usual
	// way. It is required, and called once for each subtest and once before them.
	//
	// The subtests named Concurrent... prove a method atomic only when their 32
	// callers reach the database on separate connections at the same moment, and
	// the ones named ...IsVisibleAtOnce read beside the connection that wrote. A
	// database/sql pool keeps two idle connections by default, so each caller may
	// open a fresh one, which takes longer than a Hit: the callers then run one
	// after another, and a Hit that reads, then writes, can pass. Give each store
	// a pool that already holds 32 open connections.
	New func(t *testing.T) attempt.Counter

	// Capabilities declares what the store implements beside attempt.Counter.
	Capabilities Capabilities

	// Seam returns a store like New's, empty as well, on which every call of a raced method that
	// touches the data more than once runs between after its first access and
	// before its second. The suite runs a competing call there. A method with one
	// access never calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It is called once for each interleaving and once before the subtests. It may
	// be nil only when Atomic names every raced method.
	Seam func(t *testing.T, between func()) attempt.Counter

	// Atomic names the raced methods, of "Hit" and "Sweep", that touch the data
	// once: one statement, or one script. The suite fails when between runs inside
	// one of them, and when it runs inside none of the others.
	Atomic []string
}

func (h Harness) races() mutant.Races {
	methods := make([]string, 0, len(raced))
	for _, m := range raced {
		if h.Capabilities.covers(m.needs) {
			methods = append(methods, m.method)
		}
	}
	return mutant.Races{Methods: methods, Atomic: h.Atomic, Seam: h.Seam != nil}
}

func (h Harness) problems(t *testing.T, races mutant.Races) []string {
	t.Helper()
	problems := races.Problems()
	if h.New == nil {
		problems = append(problems, "New is nil: it is required")
	} else {
		problems = append(problems, h.Capabilities.problems("New", h.New(t))...)
	}
	if h.Seam != nil {
		problems = append(problems, h.Capabilities.problems("Seam", h.Seam(t, func() {}))...)
	}
	return problems
}
