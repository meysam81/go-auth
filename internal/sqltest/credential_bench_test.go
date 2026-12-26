package sqltest

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/totp"
)

func BenchmarkTokenInsertConsume(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		a := benchArg
		for n := 0; b.Loop(); n++ {
			a.id = numbered(n)
			if err := s.tokens.Insert(b.Context(), a.token(), t0); err != nil {
				b.Fatal(err)
			}
			if _, err := s.tokens.Consume(b.Context(), resetPurpose, a.digests(), t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkTokenFind(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		if err := s.tokens.Insert(b.Context(), benchArg.token(), t0); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, err := s.tokens.Find(b.Context(), resetPurpose, benchArg.digests(), t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkHit(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		for b.Loop() {
			if _, err := s.attempts.Hit(b.Context(), benchArg.key(), time.Hour, t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPeek(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		if _, err := s.attempts.Hit(b.Context(), benchArg.key(), time.Hour, t0); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if got, err := s.attempts.Peek(b.Context(), benchArg.key(), t0); err != nil || got.N != 1 {
				b.Fatal(got, err)
			}
		}
	})
}

func BenchmarkCountAttempt(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		current := benchArg.current(totp.Enabled)
		if err := s.totps.Insert(b.Context(), current, t0); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, ok, err := s.totps.CountAttempt(b.Context(), current.Subject, current.ID, 1<<40, t0); err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})
}

func BenchmarkAdvanceStep(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		current := benchArg.current(totp.Enabled)
		if err := s.totps.Insert(b.Context(), current, t0); err != nil {
			b.Fatal(err)
		}
		for step := current.LastStep + 1; b.Loop(); step++ {
			if ok, err := s.totps.AdvanceStep(b.Context(), current.Subject, current.ID, step, t0); err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})
}

func BenchmarkRecoveryReplace(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		sheet := firstSheet()
		for b.Loop() {
			if err := s.sheets.Replace(b.Context(), sheet, t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRecoverySpend(b *testing.B) {
	bench(b, func(b *testing.B, s stores) {
		sheet := firstSheet()
		for n := 0; b.Loop(); n++ {
			if n%len(sheet.Digests) == 0 {
				b.StopTimer()
				if err := s.sheets.Replace(b.Context(), sheet, t0); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
			}
			if _, err := s.sheets.Spend(b.Context(), sheet.Subject, sheet.Digests[n%len(sheet.Digests):][:1], t0); err != nil {
				b.Fatal(err)
			}
		}
	})
}
