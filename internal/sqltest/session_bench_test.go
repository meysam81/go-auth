package sqltest

import (
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// benchFamily stores an active family of the subject "s" and returns its arg.
func benchFamily(b *testing.B, s stores, n int) arg {
	b.Helper()
	a := arg{subject: "s", flow: fmt.Sprintf("bench-%d", n), id: append(numbered(n), 0), handle: numbered(n), at: t0}
	r := a.session()
	r.State = session.StateActive
	if err := s.sessions.Create(b.Context(), r, a.row(a.head(), 1, session.TokenCurrent), t0); err != nil {
		b.Fatal(err)
	}
	return a
}

// must ends a benchmark whose call did not apply.
func must(b *testing.B, ok bool, err error) {
	b.Helper()
	if err = applied(ok, err); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkSessionLookup(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchFamily(b, s, 0)
		digests := []keyring.Digest{a.head(), {1}}
		for b.Loop() {
			if _, _, err := s.sessions.Lookup(b.Context(), digests); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSessionCreateActivate(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for n := 0; b.Loop(); n++ {
			a := arg{subject: "s", flow: fmt.Sprintf("bench-%d", n), id: append(numbered(n), 0)}
			if err := s.sessions.Create(b.Context(), a.session(), a.row(a.head(), 1, session.TokenPending), t0); err != nil {
				b.Fatal(err)
			}
			ok, err := s.sessions.Activate(b.Context(), session.Activation{Family: a.family(), Digest: a.head()}, t0)
			must(b, ok, err)
		}
	})
}

// rotateOnce makes the nth rotation of a family, whose tokens are numbered.
func rotateOnce(b *testing.B, s stores, a arg, n int) {
	b.Helper()
	digestOf := func(n int) keyring.Digest { return append(keyring.Digest{0xbb}, numbered(n)...) }
	from := a.head()
	if n > 0 {
		from = digestOf(n)
	}
	r := a.rotation(from)
	r.Next = session.TokenRow{Digest: digestOf(n + 1), Family: a.family(), Generation: uint64(n) + 2, State: session.TokenPending, CreatedAt: t0} //nolint:gosec // G115: from 0
	got, err := s.sessions.Rotate(b.Context(), r, t0)
	must(b, got.Outcome == session.RotateRotated, err)
	ok, err := s.sessions.Activate(b.Context(), session.Activation{Family: a.family(), Digest: r.Next.Digest}, t0)
	must(b, ok, err)
}

// The family grows with every turn, as one does that lives for weeks.
func BenchmarkSessionRotateActivate(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchFamily(b, s, 0)
		for n := 0; b.Loop(); n++ {
			rotateOnce(b, s, a, n)
		}
	})
}

func BenchmarkSessionReplay(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchFamily(b, s, 0)
		rotateOnce(b, s, a, 0)
		r := a.rotation(a.head())
		for b.Loop() {
			got, err := s.sessions.Rotate(b.Context(), r, t0)
			must(b, got.Outcome == session.RotateReplayed, err)
		}
	})
}

func BenchmarkSessionTouch(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchFamily(b, s, 0)
		for n := 0; b.Loop(); n++ {
			if err := s.sessions.Touch(b.Context(), a.family(), t0.Add(time.Duration(n)*time.Microsecond)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// One family is live each time, beside as many ended ones as there were turns before.
func BenchmarkSessionRevokeSubject(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for n := 0; b.Loop(); n++ {
			b.StopTimer()
			benchFamily(b, s, n)
			b.StartTimer()
			ended, err := s.sessions.RevokeSubject(b.Context(), "s", "", t0)
			must(b, ended == 1, err)
		}
	})
}

var benchChallenge = arg{subject: "s", flow: "bench", id: []byte{1}, handle: []byte{1}, at: t0}

func BenchmarkChallengeCreate(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for n := 0; b.Loop(); n++ {
			r := benchChallenge.challenge()
			r.ID, r.Token = fmt.Sprintf("bench-%d", n), numbered(n)
			if err := s.challenges.Create(b.Context(), r, t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkChallengeSpend(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		r := benchChallenge.challenge()
		if err := s.challenges.Create(b.Context(), r, t0); err != nil {
			b.Fatal(err)
		}
		const plenty = 1 << 30
		charges := benchChallenge.charges()
		charges = append(charges, charges[0])
		charges[1].Counter.Session = r.Session
		charges[0].Limit, charges[1].Limit = plenty, plenty
		for b.Loop() {
			got, err := s.challenges.Spend(b.Context(), challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: plenty, Charges: charges}, t0)
			must(b, got.Outcome == challenge.OutcomeSpent, err)
		}
	})
}

func BenchmarkChallengeAdvance(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		r := benchChallenge.challenge()
		if err := s.challenges.Create(b.Context(), r, t0); err != nil {
			b.Fatal(err)
		}
		a := benchChallenge.advance()
		a.Refund = nil
		for n := 0; b.Loop(); n++ {
			a.Next = numbered(n)
			ok, err := s.challenges.Advance(b.Context(), a, t0)
			must(b, ok, err)
			a.Token = a.Next
		}
	})
}

// Each turn looks for every kind, and finds one row.
func BenchmarkSweep(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		h := s.on()
		for b.Loop() {
			b.StopTimer()
			mustExec(b, h.Querier(), `INSERT INTO goauth_attempts (k, n, reset_at) VALUES ('k', 1, 1)`)
			b.StartTimer()
			swept, err := sqlstore.Sweep(b.Context(), h, t0, 1000)
			must(b, swept.Attempts == 1, err)
		}
	})
}
