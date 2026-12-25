package token_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/token"
)

// constant is a store that answers every look-up with one record and keeps
// nothing, so a benchmark measures the package.
type constant struct {
	token.Store
	record token.Record
}

func (c *constant) Replace(_ context.Context, r token.Record, _ time.Time) error {
	c.record = r
	return nil
}

func (c *constant) Consume(context.Context, token.Purpose, []keyring.Digest, time.Time) (token.Record, error) {
	return c.record, nil
}

func (c *constant) Find(context.Context, token.Purpose, []keyring.Digest, time.Time) (token.Record, error) {
	return c.record, nil
}

func benchManager(b *testing.B, keys int) *token.Manager {
	b.Helper()
	ring := make([]keyring.Key, 0, keys)
	for i := range keys {
		ring = append(ring, keyOf(b, "k"+strconv.Itoa(i)))
	}
	return managerOver(b, ring...)
}

func BenchmarkIssue(b *testing.B) {
	m, st := benchManager(b, 1), &constant{}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Issue(b.Context(), st, token.IssueRequest{Subject: subject, Binding: binding}, now); err != nil {
			b.Fatal(err)
		}
	}
}

// eachRing runs call against a ring of one key and of four, the most there are.
func eachRing(b *testing.B, call func(m *token.Manager, st *constant, t keyring.Secret) error) {
	b.Helper()
	for _, keys := range []int{1, 4} {
		b.Run(strconv.Itoa(keys)+"_keys", func(b *testing.B) {
			m, st := benchManager(b, keys), &constant{}
			tok := issue(b, m, st, subject)
			b.ReportAllocs()
			for b.Loop() {
				if err := call(m, st, tok); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkConsume(b *testing.B) {
	eachRing(b, func(m *token.Manager, st *constant, t keyring.Secret) error {
		_, err := m.Consume(b.Context(), st, t, now)
		return err
	})
}

func BenchmarkCheck(b *testing.B) {
	eachRing(b, func(m *token.Manager, st *constant, t keyring.Secret) error {
		_, err := m.Check(b.Context(), st, t, now)
		return err
	})
}

// The size of a malformed token must not show in the time or the memory.
func BenchmarkCheck_Malformed(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{{"257_bytes", 257}, {"8_MiB", 8 << 20}} {
		b.Run(tc.name, func(b *testing.B) {
			m, st, tok := benchManager(b, 4), &constant{}, keyring.NewSecret(strings.Repeat("a", tc.size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.Check(b.Context(), st, tok, now); !errors.Is(err, token.ErrInvalidToken) {
					b.Fatal(err)
				}
			}
		})
	}
}
