package recovery_test

import (
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// now is the instant most tests pass: far from the wall clock, with a remainder
// below the microsecond.
var now = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)

const (
	subject = "account-1"
	other   = "account-2"
	count   = 8

	// written is the name the application of these tests gives to a spent code.
	written amr.Method = "written-code"
)

func random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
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
func config(tb testing.TB) recovery.Config {
	tb.Helper()
	return recovery.Config{Ring: ringOf(tb, keyOf(tb, "k1")), Audit: audit.Discard(), Count: count, Method: written}
}

func newManager(tb testing.TB, cfg recovery.Config) *recovery.Manager {
	tb.Helper()
	m, err := recovery.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

// wrongCode is well-formed and, but for a chance of 2^-77, on no sheet.
func wrongCode(tb testing.TB) string {
	tb.Helper()
	return recovery.Display(recovery.Encode([10]byte(random(tb, 10))))
}

// untouchable is a store whose every method panics.
type untouchable struct{ recovery.Store }

// methods are the calls of a Manager with arguments that are right but for the
// ones a test gives. A method without a result answers nil.
var methods = []struct {
	name string
	call func(tb testing.TB, m *recovery.Manager, st recovery.Store, subject string, now time.Time) (got any, err error)
}{
	{"Generate", func(tb testing.TB, m *recovery.Manager, st recovery.Store, subject string, now time.Time) (any, error) {
		return m.Generate(tb.Context(), st, subject, now)
	}},
	{"Check", func(tb testing.TB, m *recovery.Manager, st recovery.Store, subject string, now time.Time) (any, error) {
		return nil, m.Check(tb.Context(), st, subject, wrongCode(tb), now)
	}},
	{"Spend", func(tb testing.TB, m *recovery.Manager, st recovery.Store, subject string, now time.Time) (any, error) {
		return m.Spend(tb.Context(), st, subject, wrongCode(tb), now)
	}},
	{"Remove", func(tb testing.TB, m *recovery.Manager, st recovery.Store, subject string, now time.Time) (any, error) {
		return nil, m.Remove(tb.Context(), st, subject, now)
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
	if err == nil || errors.Is(err, recovery.ErrInvalidCode) || errors.Is(err, audit.ErrNotRecorded) {
		tb.Fatalf("%s: error = %v, want one that matches no sentinel", what, err)
	}
	if !strings.HasPrefix(err.Error(), "recovery: ") {
		tb.Fatalf("%s: error = %q, want one that names the package first", what, err)
	}
}

// recorder is a Logger that keeps each event with its context and fails when it
// is told to.
type recorder struct {
	down   error // answered to every event; nil never fails
	during func(e audit.Event)
	mu     sync.Mutex
	events []audit.Event
	ctxs   []context.Context
}

func (l *recorder) Log(ctx context.Context, e audit.Event) error {
	l.mu.Lock()
	l.events = append(l.events, e)
	l.ctxs = append(l.ctxs, ctx)
	down, during := l.down, l.during
	l.mu.Unlock()
	if during != nil {
		during(e)
	}
	return down
}

func (l *recorder) logged() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.Event(nil), l.events...)
}

// wantRefused checks an answer about a code: ErrInvalidCode and nothing else.
func wantRefused(tb testing.TB, what string, err error) {
	tb.Helper()
	if !errors.Is(err, recovery.ErrInvalidCode) {
		tb.Fatalf("%s: error = %v, want ErrInvalidCode", what, err)
	}
	for _, also := range []error{store.ErrNotFound, store.ErrDuplicate, keyring.ErrOpen, audit.ErrNotRecorded} {
		if errors.Is(err, also) {
			tb.Fatalf("%s: error = %v, which also matches %v", what, err, also)
		}
	}
}

// forget drops the events recorded so far, those of a fixture.
func (l *recorder) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events, l.ctxs = nil, nil
}
