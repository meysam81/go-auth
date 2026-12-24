//nolint:misspell // Equalise is the published name of a method
package hash_test

import (
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

// benchPolicy has the recommended cost and imports bcrypt at cost 10.
func benchPolicy(b *testing.B) *hash.Policy {
	b.Helper()
	return realPolicy(b, func(c *hash.Config) {
		c.Bcrypt = hash.ImportBcrypt(10)
		c.Other = hash.StoredAlso(set(256, 2, 1))
	})
}

func BenchmarkVerify(b *testing.B) {
	for _, bc := range []struct {
		name, encoded string
		match         bool
	}{
		{"Current", hash.GoldenRecommended, true},
		{"Listed", hash.GoldenListed1, true},
		{"Bcrypt10", hash.GoldenBcrypt10, true},
		{"Unreadable", "unreadable", false},
	} {
		b.Run(bc.name, func(b *testing.B) {
			p := benchPolicy(b)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := p.Verify(b.Context(), []byte("password"), bc.encoded); (err == nil) != bc.match {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkEqualise(b *testing.B) {
	p := benchPolicy(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := p.Equalise(b.Context(), []byte("password")); !errors.Is(err, hash.ErrMismatch) {
			b.Fatal(err)
		}
	}
}

func BenchmarkHash(b *testing.B) {
	p := benchPolicy(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.Hash(b.Context(), newPassword("a fine password", 15)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	p := benchPolicy(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := p.Check(b.Context(), newPassword("a fine password", 15)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateImported(b *testing.B) {
	p := benchPolicy(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := p.ValidateImported(hash.GoldenRecommended); err != nil {
			b.Fatal(err)
		}
	}
}
