package hashtest

import (
	"context"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// Store is a password column as the suite drives it: the stored string and the
// password version, both on the subject's own row. An application writes a small
// adapter over its own statements.
//
// Each write is one atomic step, judged by its affected-row count. With
// illustrative names:
//
//	Write  UPDATE subjects SET password = :new, password_version = password_version + 1 WHERE id = :id AND password_version = :v
//	Swap   UPDATE subjects SET password = :new WHERE id = :id AND password = :old
//
// No method takes an instant, because neither write depends on one. What the
// suite cannot see stays with the application: the credential epoch, which rises
// in the same unit as each Write and never with a Swap, and a write that the
// caller's transaction rolls back.
type Store interface {
	// Add creates a subject with no password, at version 0.
	Add(ctx context.Context, subject string) error
	// Read returns "" for no password.
	Read(ctx context.Context, subject string) (encoded string, version uint64, err error)
	// Write sets encoded ("" removes) and raises the version, only while the version is version.
	Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error)
	// Swap replaces old with new and changes nothing else; "" is never old.
	Swap(ctx context.Context, subject, old, new string) (bool, error) //nolint:revive // old and new, as in a compare-and-swap
}

// Harness connects [Suite] to an application's store.
//
// The raced methods are Write and Swap. Each is proved to be one atomic step in
// one of two ways: named in Atomic, or run through Seam.
type Harness struct {
	// New returns a store no other subtest has written to; a fresh table or
	// schema is the usual way. It is required, and called once per subtest.
	//
	// The subtests named Concurrent prove their method atomic only when their 32
	// callers reach the database on separate connections at the same moment. A
	// database/sql pool keeps two idle connections by default, so the callers may
	// run one after another, and a write that reads first can pass. Give each
	// store a pool that already holds 32 open connections.
	New func(t *testing.T) Store

	// NewSubject returns the name of a subject no other call has returned. It is
	// required.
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
	Seam func(t *testing.T, between func()) Store

	// Atomic names the raced methods, of "Write" and "Swap", that touch the data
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
	if h.NewSubject == nil {
		problems = append(problems, "NewSubject is nil: it is required")
	}
	return problems
}
