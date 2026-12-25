package totptest

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/totp"
)

// Capabilities are the interfaces a store implements beside [totp.Store]. The
// suite checks the declaration both ways: a capability the store has and does
// not declare would go untested.
type Capabilities struct {
	Import bool // totp.Importer
}

// Harness connects [Suite] to an application's store.
//
// The raced methods are CountAttempt, AdvanceStep, Enable, Reseal and, for a
// store that declares Import, Insert. Each is proved to be one atomic step in
// one of two ways: named in Atomic, or run through Seam.
//
// What the suite cannot see: a write that the caller's transaction rolls back
// afterwards, and a read answered by a replica that lags. Do not hand it a store
// bound to a transaction. CountAttempt and AdvanceStep must have committed when
// they return, and Pending and Current must read what was committed last.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest.
	//
	// The Concurrent subtests prove a method atomic only when their callers, at
	// most 32, reach the database on separate connections at the same moment.
	// Give each store a pool that already holds 32 open connections: a pool that
	// opens them on demand runs the callers one after another, and a read
	// followed by a write can pass.
	New func(t *testing.T) totp.Store

	// NewSubject returns a subject the application's store accepts and that no
	// other call has returned, for example the key of a freshly inserted user row
	// when the table holds a foreign key to users. It is required. It gives at
	// most 254 bytes, with a letter in it where the application's subjects have
	// one: the suite asks for the same subject in the other case and with a space
	// at its end.
	NewSubject func(t *testing.T) string

	// Capabilities declares what else the store implements.
	Capabilities Capabilities

	// Seam returns a store like New's on which every call of a method that touches
	// the data more than once runs between after its first access and before its
	// second. The suite runs a competing call there. A method with one access
	// never calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It may be nil only when Atomic names every raced method.
	Seam func(t *testing.T, between func()) totp.Store

	// Atomic names the raced methods that touch the data once: one statement, or
	// one script. The suite fails when between runs inside one of them, and when
	// it runs inside none of the others.
	Atomic []string
}

// races leaves out Insert unless the harness declares it.
func (h Harness) races() mutant.Races {
	methods := make([]string, 0, len(raced))
	for _, m := range raced {
		if h.Capabilities.Import || !m.imports {
			methods = append(methods, m.method)
		}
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

// check returns what is wrong with a store that the harness gave.
func (c Capabilities) check(s totp.Store) error {
	if s == nil {
		return fmt.Errorf("the harness returned a nil store")
	}
	switch _, imports := s.(totp.Importer); {
	case imports && !c.Import:
		return fmt.Errorf("the store, a %T, is a totp.Importer and Capabilities does not declare Import, so Insert would go untested", s)
	case !imports && c.Import:
		return fmt.Errorf("Capabilities declares Import and the store, a %T, is no totp.Importer", s)
	}
	return nil
}
