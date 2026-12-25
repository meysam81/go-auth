package attempt_test

import (
	"context"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// cannedStore answers at once and always the same, so a benchmark measures the
// package and not a store.
type cannedStore struct {
	hit, peek attempt.Count
	marked    bool
}

func (s *cannedStore) Hit(context.Context, string, time.Duration, time.Time) (attempt.Count, error) {
	return s.hit, nil
}

func (s *cannedStore) Peek(context.Context, string, time.Time) (attempt.Count, error) {
	return s.peek, nil
}
func (s *cannedStore) Reset(context.Context, string) error            { return nil }
func (s *cannedStore) Mark(context.Context, string, time.Time) error  { return nil }
func (s *cannedStore) Marked(context.Context, []string) (bool, error) { return s.marked, nil }
func (s *cannedStore) Unmark(context.Context, []string) error         { return nil }

func openWindow(n int) attempt.Count { return attempt.Count{N: n, ResetAt: future.Add(time.Hour)} }

func benchLimiter(b *testing.B) (*attempt.Limiter, attempt.Key) {
	b.Helper()
	l := newLimiter(b, attempt.Config{Ring: newRings(b).phase1, Audit: audit.Discard(), Name: "mail", Limit: attempt.Limit{Max: 5, Window: time.Hour}})
	return l, keyOf(b, l, who)
}

func BenchmarkLimiter_Key(b *testing.B) {
	l, _ := benchLimiter(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := l.Key(who, "192.0.2.1/32"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLimiter_Hit(b *testing.B) {
	l, k := benchLimiter(b)
	s := &cannedStore{hit: openWindow(1)}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := l.Hit(b.Context(), s, k, future); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLimiter_Peek(b *testing.B) {
	l, k := benchLimiter(b)
	s := &cannedStore{peek: openWindow(1)}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := l.Peek(b.Context(), s, k, future); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBegin(b *testing.B) {
	const v = keyring.VerifyOnly
	key := func(id string, state keyring.State) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(randomSecret(b)), State: state}
	}
	one := ringOf(b, key("k1", keyring.Active))
	four4 := ringOf(b, key("k1", keyring.Active), key("k2", v), key("k3", v), key("k4", v))
	for _, bc := range []struct {
		name  string
		ring  *keyring.Ring
		store cannedStore
		want  attempt.Decision
	}{
		{"Proceed", one, cannedStore{hit: openWindow(1)}, attempt.Proceed},
		{"Ceiling", one, cannedStore{hit: openWindow(1), marked: true}, attempt.Ceiling},
		{"Blocked", one, cannedStore{peek: openWindow(8)}, attempt.Blocked},
		{"FourKeys", four4, cannedStore{hit: openWindow(1)}, attempt.Proceed},
	} {
		b.Run(bc.name, func(b *testing.B) {
			g := newGuard(b, passwordConfig(bc.ring, audit.Discard()))
			b.ReportAllocs()
			for b.Loop() {
				if gate, err := g.Begin(b.Context(), &bc.store, &bc.store, who, four, future); err != nil || gate.Decision != bc.want {
					b.Fatal(gate, err)
				}
			}
		})
	}
}

func BenchmarkChargeSources(b *testing.B) {
	g := newGuard(b, passwordConfig(newRings(b).old, audit.Discard()))
	s := &cannedStore{hit: openWindow(1)}
	b.ReportAllocs()
	for b.Loop() {
		if err := g.ChargeSources(b.Context(), s, six, attempt.Proceed, false, future); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSucceeded(b *testing.B) {
	g := newGuard(b, passwordConfig(newRings(b).old, audit.Discard()))
	s := &cannedStore{}
	b.ReportAllocs()
	for b.Loop() {
		if err := g.Succeeded(b.Context(), s, who, four); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNetwork(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if narrow, wide := attempt.Network(six).Strings(); narrow == "" || wide == "" {
			b.Fatal("no network")
		}
	}
}
