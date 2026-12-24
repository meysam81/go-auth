package session_test

import (
	"context"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// plainReader answers one state and journals nothing.
type plainReader struct{ state amr.CredentialState }

func (r plainReader) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return r.state, nil
}

// bench is a manager over a memory store without a journal, so the numbers are
// those of the package and of the smallest store.
type bench struct {
	m      *session.Manager
	st     *sessiontest.MemoryStore
	reader plainReader
	req    session.MintRequest
	i      session.Issued
}

func newBench(b *testing.B, edits ...func(*session.Config)) *bench {
	b.Helper()
	w := newWorld(b, append([]func(*session.Config){func(c *session.Config) {
		c.Audit = audit.Discard()
		c.Rotation = session.Rotating(grace, skew, 1_000_000)
	}}, edits...)...)
	out := &bench{m: w.m, st: sessiontest.NewMemoryStore(), reader: plainReader{w.creds.of(w.subject)}, req: w.signIn()}
	var err error
	if out.i, err = w.m.Mint(b.Context(), out.st, out.reader, session.AdmitAll(), out.req, base); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	return out
}

func BenchmarkMint(b *testing.B) {
	x := newBench(b)
	for b.Loop() {
		if _, err := x.m.Mint(b.Context(), x.st, x.reader, session.AdmitAll(), x.req, base); err != nil {
			b.Fatal(err)
		}
		// One session at a time, or the store grows with b.N.
		b.StopTimer()
		x.st = sessiontest.NewMemoryStore()
		b.StartTimer()
	}
}

func (x *bench) verify(b *testing.B) {
	b.Helper()
	for b.Loop() {
		if _, err := x.m.Verify(b.Context(), x.st, x.reader, x.i.Token, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) { newBench(b).verify(b) }

// Four keys are the most a ring holds: the digest of the token is computed under
// each.
func BenchmarkVerify_FourKeys(b *testing.B) {
	newBench(b, func(c *session.Config) {
		c.Ring = newRing(b, newKey(b, "k1", keyring.Active), newKey(b, "k2", keyring.VerifyOnly), newKey(b, "k3", keyring.VerifyOnly), newKey(b, "k4", keyring.VerifyOnly))
	}).verify(b)
}

func BenchmarkVerify_Malformed(b *testing.B) {
	x := newBench(b)
	bad := keyring.NewSecret("not a token of any session, by its spaces")
	for b.Loop() {
		if _, err := x.m.Verify(b.Context(), x.st, x.reader, bad, base); err == nil {
			b.Fatal("accepted")
		}
	}
}

func BenchmarkVerifyFamily(b *testing.B) {
	x := newBench(b)
	s := x.i.Session
	for b.Loop() {
		if _, err := x.m.VerifyFamily(b.Context(), x.st, x.reader, s.Family, s.Subject, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRefresh(b *testing.B) {
	x := newBench(b)
	for b.Loop() {
		if _, err := x.m.Refresh(b.Context(), x.st, x.reader, session.AdmitAll(), x.i.Token, base); err != nil {
			b.Fatal(err)
		}
		// A family keeps every rotated row, so each round starts with a new one.
		b.StopTimer()
		x.st = sessiontest.NewMemoryStore()
		var err error
		if x.i, err = x.m.Mint(b.Context(), x.st, x.reader, session.AdmitAll(), x.req, base); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}

func BenchmarkReplay(b *testing.B) {
	x := newBench(b)
	if _, err := x.m.Refresh(b.Context(), x.st, x.reader, session.AdmitAll(), x.i.Token, base); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := x.m.Refresh(b.Context(), x.st, x.reader, session.AdmitAll(), x.i.Token, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFingerprint(b *testing.B) {
	x := newBench(b)
	for b.Loop() {
		if _, err := x.m.Fingerprint(b.Context(), x.reader, x.req.Subject); err != nil {
			b.Fatal(err)
		}
	}
}
