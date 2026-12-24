package webauthntest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/webauthn"
)

// Harness connects [Suite] to an application's stores.
type Harness struct {
	// New returns stores no other subtest has written to; the suite calls it once
	// per subtest. It is required. The Concurrent subtests prove a write atomic
	// only when their 16 callers reach the database on separate connections at the
	// same moment. With a database/sql pool, give each store pair a pool that
	// already holds 16 open connections, as newDB in examples/sqlitestore does:
	// otherwise each caller may open a fresh one, the callers run one after
	// another, and a read followed by a write can pass.
	New func(t *testing.T) (webauthn.CredentialStore, webauthn.HandleStore)

	// NewSubject returns a subject the application's store accepts, for example
	// the key of a freshly inserted user row when credentials hold a foreign key
	// to users. The suite draws every subject from it. It is required.
	NewSubject func(t *testing.T) string
}

func (h Harness) problems() []string {
	var problems []string
	if h.New == nil {
		problems = append(problems, "New is nil: it is required")
	}
	if h.NewSubject == nil {
		problems = append(problems, "NewSubject is nil: it is required")
	}
	return problems
}
