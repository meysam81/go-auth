package webauthntest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// Harness connects [Suite] to an application's stores.
//
// The raced methods are Insert, RecordAssertion, MarkCloneSuspected and Ensure.
// Each is proved to be one atomic step in one of two ways: named in Atomic, or
// run through Seam.
type Harness struct {
	// New returns stores no other subtest has written to; the suite calls it once
	// per subtest. It is required. The Concurrent subtests prove a write atomic
	// only when their callers, at most 32, reach the database on separate
	// connections at the same moment. With a database/sql pool, give each store
	// pair a pool that already holds 32 open connections, as newDB in
	// examples/sqlitestore does: otherwise each caller may open a fresh one, the
	// callers run one after another, and a read followed by a write can pass.
	New func(t *testing.T) (webauthn.CredentialStore, webauthn.HandleStore)

	// NewSubject returns a subject the application's store accepts, for example
	// the key of a freshly inserted user row when credentials hold a foreign key
	// to users. The suite draws every subject from it. It is required.
	NewSubject func(t *testing.T) string

	// Seam returns stores like New's on which every call of a method that touches
	// the data more than once runs between after its first access and before its
	// second. The suite runs a competing call there. A method with one access
	// never calls it.
	//
	// between returns when the competing call has finished, or after two seconds
	// when it waits for a lock the first call holds. Let a blocked call wait well
	// beyond that: on SQLite, a busy timeout of at least five seconds.
	//
	// It may be nil only when Atomic names every raced method.
	Seam func(t *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore)

	// Atomic names the raced methods, of "Insert", "RecordAssertion",
	// "MarkCloneSuspected" and "Ensure", that touch the data once: one statement,
	// or one script. The suite fails when between runs inside one of them, and when
	// it runs inside none of the others.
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
