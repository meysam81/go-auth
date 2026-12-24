package audit_test

import (
	"io"
	"log/slog"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
)

func BenchmarkRecord(b *testing.B) {
	b.ReportAllocs()
	l := audit.Discard()
	e := audit.SessionRevoked{Subject: "sub-1", Family: "fam-1"}
	for b.Loop() {
		if err := audit.Record(b.Context(), l, e); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSlog_Log(b *testing.B) {
	e := audit.SessionMinted{Subject: "sub-1", Family: "fam-1", Methods: []amr.Method{amr.PWD, amr.OTP}}
	for name, after := range map[string]slog.Level{"enabled": slog.LevelInfo, "dropped": slog.LevelWarn} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			level := new(slog.LevelVar)
			s, err := audit.NewSlog(slog.New(slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: level})))
			if err != nil {
				b.Fatal(err)
			}
			level.Set(after)
			for b.Loop() {
				if err := s.Log(b.Context(), e); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCredentialRef(b *testing.B) {
	b.ReportAllocs()
	id := make([]byte, 32)
	for b.Loop() {
		if audit.CredentialRef(id) == "" {
			b.Fatal("empty reference")
		}
	}
}
