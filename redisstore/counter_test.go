package redisstore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

func TestHit_KeyBounds(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	ctx := t.Context()
	longest := strings.Repeat("k", 256)
	if c, err := s.counts.Hit(ctx, longest, time.Hour, at); err != nil || c.N != 1 {
		t.Errorf("a key of 256 bytes: %v, %v", c, err)
	}
	for why, key := range map[string]string{"empty": "", "of 257 bytes": longest + "k"} {
		w := &watch{}
		_, err := s.counts.Hit(w.in(ctx), key, time.Hour, at)
		infrastructure(t, "Hit of a key "+why, err)
		_, err = s.counts.Peek(w.in(ctx), key, at)
		infrastructure(t, "Peek of a key "+why, err)
		infrastructure(t, "Reset of a key "+why, s.counts.Reset(w.in(ctx), key))
		if w.count() != 0 {
			t.Errorf("a key %s sent %v", why, w.names())
		}
	}
}

// The shortest window is a microsecond, the unit in which a close is kept.
func TestHit_ShortestWindow(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	if c, err := s.counts.Hit(t.Context(), "k", tick, at); err != nil || c.N != 1 || !c.ResetAt.Equal(at.Add(tick)) {
		t.Errorf("a hit in a window of a microsecond: %v, %v", c, err)
	}
	if c, err := s.counts.Hit(t.Context(), "k", tick, at); err != nil || c.N != 2 {
		t.Errorf("a second one at the same instant: %v, %v", c, err)
	}
}

// A hit that moved the lifetime of its key would keep a window for ever, and one that
// shortened it would forget the count.
func TestHit_LaterHitKeepsTheLifetime(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	if _, err := s.counts.Hit(t.Context(), "k", time.Hour, at); err != nil {
		t.Fatal(err)
	}
	before := s.expiry(t, s.counts.attemptKey("k"))
	for _, window := range []time.Duration{time.Minute, 24 * time.Hour} {
		if c, err := s.counts.Hit(t.Context(), "k", window, at.Add(time.Minute)); err != nil || !c.ResetAt.Equal(at.Add(time.Hour)) {
			t.Fatalf("a later hit: %v, %v", c, err)
		}
	}
	if after := s.expiry(t, s.counts.attemptKey("k")); after != before || after <= 0 {
		t.Errorf("the key expires at %v after later hits, and at %v before", after, before)
	}
}

// The answer to a hit is lost. The caller gets an error, which is no pass and no
// "budget exceeded", and the attempt counts once (CWE-307).
func TestLimiter_LostReplyIsNotAPass(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	s.load(t)
	b, p := s.broken(t)
	l, err := attempt.New(attempt.Config{
		Ring: ring(t), Audit: audit.Discard(), Name: "sign-in", Limit: attempt.Limit{Max: 2, Window: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	k, err := l.Key("someone")
	if err != nil {
		t.Fatal(err)
	}
	p.drop(true, 0)
	c, err := l.Hit(t.Context(), b.counts, k, at)
	if err == nil || errors.Is(err, attempt.ErrExceeded) || !nothing(c) || !p.spent() {
		t.Errorf("a hit whose answer is lost: %v, %v", c, err)
	}
	if c, err = l.Hit(t.Context(), b.counts, k, at); err != nil || c.N != 2 {
		t.Errorf("the hit after it: %v, %v, want a count of 2", c, err)
	}
	if _, err = l.Hit(t.Context(), b.counts, k, at); !errors.Is(err, attempt.ErrExceeded) {
		t.Errorf("the hit above the limit: %v", err)
	}
}

// ring is a keyring of one key made for this test.
func ring(t testing.TB) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(random(t, 32))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A count with one of its two fields is a fault of the store for Peek too, never
// the answer "no attempt".
func TestPeek_HalfACountIsAFault(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	for field, value := range map[string]string{"n": "7", "reset_at": "4200000000000000"} {
		key := name(t, "key-")
		if err := s.admin.HSet(t.Context(), s.counts.attemptKey(key), field, value).Err(); err != nil {
			t.Fatal(err)
		}
		if got, err := s.counts.Peek(t.Context(), key, at); err == nil {
			t.Errorf("Peek of a count with only %s = %+v, want an error", field, got)
		}
	}
}
