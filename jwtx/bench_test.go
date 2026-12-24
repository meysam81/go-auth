package jwtx_test

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

func BenchmarkIssue(b *testing.B) {
	for _, s := range suites() {
		b.Run(s.name, func(b *testing.B) {
			i, c := mustIssuer[custom](b, config(s.keys)), fullClaims()
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := i.Issue(c, t0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, s := range suites() {
		b.Run(s.name, func(b *testing.B) {
			raw, _ := issue(b, mustIssuer[custom](b, config(s.keys)), fullClaims(), t0)
			v, token := mustVerifier[custom](b, config(s.keys)), keyring.NewSecret(raw)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := v.Verify(token, t0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchmarkRefused(b *testing.B, raw string) {
	b.Helper()
	v, token := mustVerifier[custom](b, config(suites()[0].keys)), keyring.NewSecret(raw)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := v.Verify(token, t0); err == nil {
			b.Fatal("accepted")
		}
	}
}

// The cost of a refusal does not grow with the token.
func BenchmarkVerify_Oversized(b *testing.B) { benchmarkRefused(b, strings.Repeat("a", 64<<20)) }

func BenchmarkVerify_BadSignature(b *testing.B) {
	s := suites()[0]
	benchmarkRefused(b, forge(s.other, goodHeader(s.name).String(), goodPayload().String()))
}
