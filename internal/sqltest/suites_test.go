package sqltest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/webauthnstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// stores is every store of the package on one handle.
type stores struct {
	flows *sqlstore.FlowStore

	sessions   *sqlstore.SessionStore
	challenges *sqlstore.ChallengeStore
	on         func() sqlstore.Handle // for a function that takes the handle itself

	creds   *webauthnstore.CredentialStore
	handles *webauthnstore.HandleStore

	tokens   *sqlstore.TokenStore
	attempts *sqlstore.Counter
	totps    *sqlstore.TOTPStore
	sheets   *sqlstore.RecoveryStore
}

func newStores(tb testing.TB, h sqlstore.Handle) stores {
	tb.Helper()
	flows, err := sqlstore.NewFlowStore(h)
	if err != nil {
		tb.Fatal(err)
	}
	sessions, err := sqlstore.NewSessionStore(h)
	if err != nil {
		tb.Fatal(err)
	}
	challenges, err := sqlstore.NewChallengeStore(h)
	if err != nil {
		tb.Fatal(err)
	}
	creds, err := webauthnstore.NewCredentialStore(h)
	if err != nil {
		tb.Fatal(err)
	}
	handles, err := webauthnstore.NewHandleStore(h)
	if err != nil {
		tb.Fatal(err)
	}
	s := stores{
		flows: flows, sessions: sessions, challenges: challenges, on: func() sqlstore.Handle { return h },
		creds: creds, handles: handles,
	}
	addCredentialStores(tb, h, &s)
	return s
}

// opener makes the stores of one subtest of a suite. Their 32 callers find their
// connections open.
func opener(d db, rules ...*rule) (plain func(t *testing.T) stores, seamed func(t *testing.T, between func()) stores) {
	open := func(t *testing.T) *pool { return d.migrated(t, options{conns: suitePool, rules: rules}) }
	return func(t *testing.T) stores { return newStores(t, open(t).handle(t)) },
		func(t *testing.T, between func()) stores {
			p := open(t)
			p.w.seam(between)
			return newStores(t, p.handle(t))
		}
}

// flowSuite runs the flow suite. atomic names the methods that are one statement: a
// variant that makes two of one leaves it out, since the seam then runs inside it.
func flowSuite(d db, atomic []string, rules ...*rule) func(t *testing.T) {
	plain, seamed := opener(d, rules...)
	return flowtest.Suite(flowtest.Harness{
		New:    func(t *testing.T) store.FlowStore { return plain(t).flows },
		Seam:   func(t *testing.T, between func()) store.FlowStore { return seamed(t, between).flows },
		Atomic: atomic,
	})
}

func webauthnSuite(d db, atomic []string, rules ...*rule) func(t *testing.T) {
	plain, seamed := opener(d, rules...)
	return webauthntest.Suite(webauthntest.Harness{
		New: func(t *testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
			s := plain(t)
			return s.creds, s.handles
		},
		NewSubject: func(t *testing.T) string { return roundtrip.ID(t, "subject-") },
		Seam: func(t *testing.T, between func()) (webauthn.CredentialStore, webauthn.HandleStore) {
			s := seamed(t, between)
			return s.creds, s.handles
		},
		Atomic: atomic,
	})
}

var (
	atomicFlow     = []string{"Put", "Take"}
	atomicWebAuthn = []string{"RecordAssertion", "MarkCloneSuspected"}
)

func TestFlowStore_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { flowSuite(d, atomicFlow)(t) })
}

func TestWebAuthnStores_PassSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { webauthnSuite(d, atomicWebAuthn)(t) })
}
