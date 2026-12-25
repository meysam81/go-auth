package tokentest

import (
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/token"
)

// Capabilities names what a store has beyond the core. It is checked in both
// directions: a store with a capability it does not declare fails, and so does
// one without a capability it declares.
type Capabilities struct {
	Find   bool // the store is a token.Finder
	Import bool // the store is a token.Importer
	Units  bool // the harness can bind the store to a transaction; see Harness.Unit
}

// Harness connects [Suite] to an application's store.
//
// The raced methods are Insert, Replace, Consume, Invalidate and, when the
// capability is declared, Import. Each is proved to be one atomic step in one of
// two ways: named in Atomic, or run through Seam.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest.
	//
	// The Concurrent subtests prove their method atomic only when their 32
	// callers reach the database on separate connections at the same moment. A
	// database/sql pool keeps two idle connections by default, so each caller may
	// open a fresh one, which takes longer than a Consume: the callers then run
	// one after another, and a Consume that reads, then writes, can pass. Give
	// each store a pool that already holds 32 open connections.
	New func(t *testing.T) token.Store

	// NewSubject returns a subject that no other call has returned and that the
	// store can hold. It is required: a database may demand an account row for
	// each.
	NewSubject func(t *testing.T) string

	// Capabilities names what the store has beyond token.Store.
	Capabilities Capabilities

	// Seam returns a store like New's on which every call of a method that
	// touches the data more than once runs between after its first access, the
	// lock of the subject, and before its second. The suite runs a competing call
	// there. A method with one access never calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It may be nil only when Atomic names every raced method.
	Seam func(t *testing.T, between func()) token.Store

	// Atomic names the raced methods, of "Insert", "Replace", "Consume",
	// "Invalidate" and "Import", that touch the data once: one statement, or one
	// script. The suite fails when between runs inside one of them, and when it
	// runs inside none of the others.
	Atomic []string

	// Unit runs fn with a store bound to one transaction over the data of st,
	// which came from New. It commits when fn returns nil, and otherwise rolls
	// back and returns the error of fn. The bound store has the same capabilities
	// as st.
	//
	// It is set exactly when Capabilities.Units is true. The suite then proves
	// that every writing method takes the lock of its subject and keeps it to the
	// end of the transaction. It calls st from other goroutines while the unit is
	// open; those calls wait for more than two seconds, so the lock timeout must
	// be well above that.
	Unit func(t *testing.T, st token.Store, fn func(bound token.Store) error) error
}

// methods returns the raced methods of the store that h describes.
func (h *Harness) methods() []string {
	methods := make([]string, 0, len(raced))
	for _, m := range raced {
		if m.method != "Import" || h.Capabilities.Import {
			methods = append(methods, m.method)
		}
	}
	return methods
}

func (h *Harness) races() mutant.Races {
	return mutant.Races{Methods: h.methods(), Atomic: h.Atomic, Seam: h.Seam != nil}
}

func (h *Harness) problems() []string {
	problems := h.races().Problems()
	for _, rule := range []struct {
		broken  bool
		problem string
	}{
		{h.New == nil, "New is nil: it is required"},
		{h.NewSubject == nil, "NewSubject is nil: it is required"},
		{h.Capabilities.Units && h.Unit == nil, "Capabilities.Units is declared and Unit is nil: give it, or do not declare it"},
		{!h.Capabilities.Units && h.Unit != nil, "Unit is given and Capabilities.Units is not declared: declare it"},
	} {
		if rule.broken {
			problems = append(problems, rule.problem)
		}
	}
	return problems
}

// problems returns where st and c disagree, one sentence each.
func (c Capabilities) problems(st token.Store) []string {
	if st == nil {
		return []string{"the harness returned a nil store"}
	}
	_, find := st.(token.Finder)
	_, imports := st.(token.Importer)
	var problems []string
	for _, capability := range []struct {
		name          string
		has, declared bool
	}{{"Find", find, c.Find}, {"Import", imports, c.Import}} {
		switch {
		case capability.has && !capability.declared:
			problems = append(problems, "the store has the method "+capability.name+" and Capabilities does not declare it")
		case !capability.has && capability.declared:
			problems = append(problems, "Capabilities declares "+capability.name+" and the store does not have the method")
		}
	}
	return problems
}

// has reports whether c holds everything need does.
func (c Capabilities) has(need Capabilities) bool {
	return !slices.Contains([]bool{c.Find || !need.Find, c.Import || !need.Import, c.Units || !need.Units}, false)
}
