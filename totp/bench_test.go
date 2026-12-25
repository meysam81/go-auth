package totp_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// constant is a store that answers the same whatever it is given and keeps
// nothing, so a benchmark measures the package.
type constant struct {
	totp.Store
	record   totp.Record
	accepted bool
}

func (c *constant) PutPending(context.Context, totp.Record, time.Time) error { return nil }

func (c *constant) Pending(context.Context, string, time.Time) (totp.Record, error) {
	return c.record, nil
}

func (c *constant) Current(context.Context, string) (totp.Record, error) { return c.record, nil }

func (c *constant) CountAttempt(context.Context, string, string, int, time.Time) (failures int, counted bool, err error) {
	return 1, true, nil
}

func (c *constant) AdvanceStep(context.Context, string, string, uint64, time.Time) (bool, error) {
	return c.accepted, nil
}

func (c *constant) Enable(context.Context, string, string, keyring.Sealed, uint64, time.Time) (bool, error) {
	return true, nil
}

func BenchmarkVerify(b *testing.B) {
	cfg := config(b) // without the recorder of the scene
	s := newScene(b)
	secret := s.enrolled(b, subject, now)
	record, m := s.currentOf(b, subject), newManager(b, cfg)
	record.Secret = sealFor(b, cfg.Ring, &record, totp.Enabled, unbase32(secret.Reveal()))
	for _, bench := range []struct {
		name, code string
		accepted   bool
		ok         bool
	}{
		{"accepted", codeAt(b, secret, now), true, true},
		{"wrong", wrongCode(b, secret, now), true, false},
		{"replayed", codeAt(b, secret, now), false, false},
		{"malformed", "12345", true, false},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.ReportAllocs()
			st := &constant{record: record, accepted: bench.accepted}
			for b.Loop() {
				if _, err := m.Verify(b.Context(), st, subject, bench.code, now); (err == nil) != bench.ok {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkConfirm(b *testing.B) {
	cfg := config(b)
	s := newScene(b)
	e := s.enroll(b, subject, now)
	record := s.pendingOf(b, subject)
	record.Secret = sealFor(b, cfg.Ring, &record, totp.Pending, unbase32(e.Secret.Reveal()))
	m, st, code := newManager(b, cfg), &constant{record: record}, codeAt(b, e.Secret, now)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Confirm(b.Context(), st, subject, code, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEnrol(b *testing.B) {
	m, st := newManager(b, config(b)), &constant{}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Enrol(b.Context(), st, subject, account, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMatch(b *testing.B) {
	key := labelKey("totp benchmark")
	b.ReportAllocs()
	for b.Loop() {
		totp.Match(key, "123456", now)
	}
}

func BenchmarkClean(b *testing.B) {
	for name, code := range map[string]string{"six digits": "123 456", "8 MiB": strings.Repeat("1", 8<<20)} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				totp.Clean(code)
			}
		})
	}
}
