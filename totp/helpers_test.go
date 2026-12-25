package totp_test

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// now is the instant most tests pass: far from the wall clock, with a remainder
// below the microsecond.
var now = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)

const (
	period      = 30 * time.Second
	ttl         = 10 * time.Minute
	maxFailures = 5
	issuer      = "Example"
	account     = "ann@example.com"
	subject     = "account-1"
)

func random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

// inBase32 is base32 without padding, as an authenticator app shows it.
func inBase32(b []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func keyOf(tb testing.TB, id string) keyring.Key {
	tb.Helper()
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(random(tb, 32)))}
}

// ringOf returns a ring whose first key is the active one.
func ringOf(tb testing.TB, keys ...keyring.Key) *keyring.Ring {
	tb.Helper()
	keys = append([]keyring.Key(nil), keys...)
	for i := range keys {
		keys[i].State = keyring.VerifyOnly
	}
	keys[0].State = keyring.Active
	r, err := keyring.New(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

// config is a complete configuration, for a test to change one field of.
func config(tb testing.TB) totp.Config {
	tb.Helper()
	return totp.Config{
		Ring:        ringOf(tb, keyOf(tb, "k1")),
		Audit:       audit.Discard(),
		Issuer:      issuer,
		PendingTTL:  ttl,
		MaxFailures: maxFailures,
	}
}

func newManager(tb testing.TB, cfg totp.Config) *totp.Manager {
	tb.Helper()
	m, err := totp.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

// fullStore is a store with every capability.
type fullStore interface {
	totp.Store
	totp.Importer
}

// untouchable is a store whose every method panics.
type untouchable struct {
	totp.Store
	totp.Importer
}

// methods are the calls of a Manager with arguments that are right but for the
// ones a test gives. A method without a result answers nil.
var methods = []struct {
	name string
	call func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (got any, err error)
}{
	{"Enrol", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return m.Enrol(tb.Context(), st, subject, account, now)
	}},
	{"Confirm", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return m.Confirm(tb.Context(), st, subject, "123456", now)
	}},
	{"Verify", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return m.Verify(tb.Context(), st, subject, "123456", now)
	}},
	{"Remove", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return nil, m.Remove(tb.Context(), st, subject, now)
	}},
	{"Reseal", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return nil, m.Reseal(tb.Context(), st, subject, now)
	}},
	{"Import", func(tb testing.TB, m *totp.Manager, st fullStore, subject string, now time.Time) (any, error) {
		return m.Import(tb.Context(), st, subject, keyring.NewSecret(inBase32(random(tb, 20))), 0, now)
	}},
}

func wantZero(tb testing.TB, what string, got any) {
	tb.Helper()
	if got != nil && !reflect.ValueOf(got).IsZero() {
		tb.Fatalf("%s: the error came with a result: %+v", what, got)
	}
}

// wantPlain checks an error that says nothing about a code: a fault or a bad
// request.
func wantPlain(tb testing.TB, what string, err error) {
	tb.Helper()
	if err == nil || errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrLocked) || errors.Is(err, audit.ErrNotRecorded) {
		tb.Fatalf("%s: error = %v, want one that matches no sentinel", what, err)
	}
	if !strings.HasPrefix(err.Error(), "totp: ") {
		tb.Fatalf("%s: error = %q, want one that names the package first", what, err)
	}
}

// wantRefused checks an answer about a code: one sentinel and nothing else.
func wantRefused(tb testing.TB, what string, err, sentinel error) {
	tb.Helper()
	if !errors.Is(err, sentinel) {
		tb.Fatalf("%s: error = %v, want %v", what, err, sentinel)
	}
	for _, other := range []error{totp.ErrInvalidCode, totp.ErrLocked, store.ErrNotFound, store.ErrDuplicate, keyring.ErrOpen, audit.ErrNotRecorded} {
		if !errors.Is(sentinel, other) && errors.Is(err, other) {
			tb.Fatalf("%s: error = %v, which also matches %v", what, err, other)
		}
	}
}

// recorder is a Logger that keeps each event with its context and fails where
// it is told to.
type recorder struct {
	fails  func(n int) error // of event number n, from 0; nil never fails
	during func(e audit.Event)
	mu     sync.Mutex
	events []audit.Event
	ctxs   []context.Context
}

func (l *recorder) Log(ctx context.Context, e audit.Event) error {
	l.mu.Lock()
	n := len(l.events)
	l.events = append(l.events, e)
	l.ctxs = append(l.ctxs, ctx)
	fails, during := l.fails, l.during
	l.mu.Unlock()
	if during != nil {
		during(e)
	}
	if fails != nil {
		return fails(n)
	}
	return nil
}

func (l *recorder) logged() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.Event(nil), l.events...)
}

// forget drops the events recorded so far, those of a fixture.
func (l *recorder) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events, l.ctxs = nil, nil
}
