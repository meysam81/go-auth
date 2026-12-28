package sessiontest

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/session"
)

// Capabilities declares which optional interfaces the store has. [Suite] checks
// it against the store both ways: one that is declared is tested, and one that
// the store has and the harness does not declare fails the suite.
type Capabilities struct {
	Rotate            bool // session.Rotator
	Touch             bool // session.Toucher
	List              bool // session.Lister
	Purge             bool // session.Purger
	Attrs             bool // session.AttrsWriter
	SharedTransaction bool // Harness.Tx is set
}

// Harness connects [Suite] to an application's store.
//
// The raced methods are Create, Activate, Rekey, Revoke, RevokeSubject and
// Lookup, and with their capability Rotate, EraseSuccessors, Touch, Purge and
// SetAttrs. Each is proved to be one atomic step in one of two ways: named in
// Atomic, or run through Seam. Lookup is among them because its token row and
// family are one snapshot.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest.
	//
	// The Concurrent subtests prove a method atomic only when their 32 callers
	// reach the database on separate connections at the same moment. A
	// database/sql pool keeps two idle connections by default, so the callers may
	// run one after another and a broken method can pass. Give each store a pool
	// that already holds 32 open connections.
	//
	// RevokeWinsAgainstARotationLoop needs no more than two. In it a holder rotates
	// without a pause until the family has ended, so on a database that does not let
	// waiting writers in one after another, as SQLite does not, luck decides how long
	// the revoke waits. Give that subtest, which t.Name() ends with, one connection
	// there: the pool hands it to the call that waits.
	New func(t *testing.T) session.Store

	// NewSubject returns the id of a subject no other call has returned. It is
	// required.
	//
	// The suite also uses other spellings of it as subjects of their own: another
	// letter case, a trailing space, and one filled up to 255 bytes. A store
	// takes any subject of 1 to 255 bytes of UTF-8 without a NUL byte, so test it
	// on a schema that does: a foreign key to a table of users, or a column of a
	// narrower type, refuses them.
	NewSubject func(t *testing.T) string

	// Capabilities names the optional interfaces the store has.
	Capabilities Capabilities

	// Tx runs fn on a store bound to one transaction over the data of st, and
	// commits when fn returns nil, else rolls back; it returns the error of fn or
	// of the commit. Set it exactly when Capabilities.SharedTransaction is.
	Tx func(t *testing.T, st session.Store, fn func(bound session.Store) error) error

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
	Seam func(t *testing.T, between func()) session.Store

	// Atomic names the raced methods that touch the data once: one statement, or
	// one script. The suite fails when between runs inside one of them, and when it
	// runs inside none of the others.
	Atomic []string
}

// races lists the raced methods the declared capabilities bring.
func (h *Harness) races() mutant.Races {
	var methods []string
	for _, m := range raced {
		if m.needs.within(h.Capabilities) {
			methods = append(methods, m.method)
		}
	}
	return mutant.Races{Methods: methods, Atomic: h.Atomic, Seam: h.Seam != nil}
}

func (h *Harness) problems(t *testing.T, races mutant.Races) []string {
	t.Helper()
	problems := races.Problems()
	if h.NewSubject == nil {
		problems = append(problems, "NewSubject is nil: it is required")
	}
	if h.Capabilities.SharedTransaction != (h.Tx != nil) {
		problems = append(problems, "Tx is set exactly when Capabilities.SharedTransaction is")
	}
	if h.New == nil {
		return append(problems, "New is nil: it is required")
	}
	s := h.New(t)
	if s == nil {
		return append(problems, "New returned a nil store")
	}
	return append(problems, h.Capabilities.differences(capabilitiesOf(s))...)
}

// capabilitiesOf returns what a type assertion can tell of s.
func capabilitiesOf(s session.Store) Capabilities {
	var c Capabilities
	_, c.Rotate = s.(session.Rotator)
	_, c.Touch = s.(session.Toucher)
	_, c.List = s.(session.Lister)
	_, c.Purge = s.(session.Purger)
	_, c.Attrs = s.(session.AttrsWriter)
	return c
}

// interfaces lists the capabilities that are interfaces of the store.
func (c Capabilities) interfaces() []capability {
	return []capability{
		{"Rotate", "session.Rotator", c.Rotate},
		{"Touch", "session.Toucher", c.Touch},
		{"List", "session.Lister", c.List},
		{"Purge", "session.Purger", c.Purge},
		{"Attrs", "session.AttrsWriter", c.Attrs},
	}
}

type capability struct {
	name, of string
	has      bool
}

// differences returns where the declaration c and what the store has differ,
// one sentence each.
func (c Capabilities) differences(has Capabilities) []string {
	var problems []string
	stored := has.interfaces()
	for i, declared := range c.interfaces() {
		switch {
		case declared.has && !stored[i].has:
			problems = append(problems, fmt.Sprintf("Capabilities.%s is declared and the store is no %s", declared.name, declared.of))
		case !declared.has && stored[i].has:
			problems = append(problems, fmt.Sprintf("the store is a %s and Capabilities.%s is not declared, so it would go untested", declared.of, declared.name))
		}
	}
	return problems
}

// within reports whether has holds every capability c names.
func (c Capabilities) within(has Capabilities) bool {
	return (!c.Rotate || has.Rotate) && (!c.Touch || has.Touch) && (!c.List || has.List) &&
		(!c.Purge || has.Purge) && (!c.Attrs || has.Attrs) && (!c.SharedTransaction || has.SharedTransaction)
}
