package token_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/tokentest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// now is the instant most tests pass, far from the wall clock.
var now = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)

const (
	ttl     = time.Hour
	subject = "account-1"
)

var binding = []byte{0x00, 0xff, 'b', 'o', 'u', 'n', 'd'}

func random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

// printable returns n random characters of the base64url alphabet.
func printable(tb testing.TB, n int) string {
	tb.Helper()
	return base64.RawURLEncoding.EncodeToString(random(tb, n))[:n]
}

// keyOf returns a key with a random secret.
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
func config(tb testing.TB) token.Config {
	tb.Helper()
	return token.Config{
		Ring:    ringOf(tb, keyOf(tb, "k1")),
		Audit:   audit.Discard(),
		Purpose: "reset",
		TTL:     ttl,
		Older:   token.RevokeOlder,
		Prefix:  "rst_",
	}
}

func newManager(tb testing.TB, cfg token.Config) *token.Manager {
	tb.Helper()
	m, err := token.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

func issue(tb testing.TB, m *token.Manager, st token.Store, who string) keyring.Secret {
	tb.Helper()
	got, err := m.Issue(tb.Context(), st, token.IssueRequest{Subject: who, Binding: binding}, now)
	if err != nil {
		tb.Fatalf("Issue: %v", err)
	}
	return got.Token
}

// verifiers are the two methods that judge a presented token.
var verifiers = []struct {
	name string
	call func(ctx context.Context, m *token.Manager, st fullStore, t keyring.Secret, now time.Time) (token.Grant, error)
}{
	{"Check", func(ctx context.Context, m *token.Manager, st fullStore, t keyring.Secret, now time.Time) (token.Grant, error) {
		return m.Check(ctx, st, t, now)
	}},
	{"Consume", func(ctx context.Context, m *token.Manager, st fullStore, t keyring.Secret, now time.Time) (token.Grant, error) {
		return m.Consume(ctx, st, t, now)
	}},
}

// wantGrant checks a good answer of a verifier for a token of who.
func wantGrant(tb testing.TB, what, who string, g token.Grant, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatalf("%s: %v", what, err)
	}
	if g.Subject != who || !bytes.Equal(g.Binding, binding) || !g.IssuedAt.Equal(now) {
		tb.Fatalf("%s: grant = %+v, want subject %q, binding %x, issued at %v", what, g, who, binding, now)
	}
}

func isZeroGrant(g token.Grant) bool {
	return g.Subject == "" && g.Binding == nil && g.IssuedAt.IsZero()
}

// wantRefused checks an answer that says the token is no good: one sentinel,
// and nothing granted.
func wantRefused(tb testing.TB, what string, g token.Grant, err error) {
	tb.Helper()
	if !errors.Is(err, token.ErrInvalidToken) || errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		tb.Fatalf("%s: error = %v, want token.ErrInvalidToken alone", what, err)
	}
	if !isZeroGrant(g) {
		tb.Fatalf("%s: a refusal came with the grant %+v", what, g)
	}
}

// plainError checks an error that says nothing about a token.
func plainError(tb testing.TB, what string, err error) {
	tb.Helper()
	if err == nil || errors.Is(err, token.ErrInvalidToken) || errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		tb.Fatalf("%s: error = %v, want one that matches no sentinel", what, err)
	}
	if !strings.HasPrefix(err.Error(), "token: ") {
		tb.Fatalf("%s: error = %q, want one that names the package first", what, err)
	}
}

// fullStore is a store with every capability.
type fullStore interface {
	token.Store
	token.Finder
	token.Importer
}

// call is what a store method received.
type call struct {
	method  string
	record  token.Record
	purpose token.Purpose
	subject string
	digests []keyring.Digest
	now     time.Time
}

// answer replaces what the wrapped store says: before it runs, or after.
type answer struct {
	record *token.Record // answered in place of the stored one, with a nil error
	err    error
	after  bool // the wrapped store runs first
}

// spyStore records every call and passes it to a memory store, unless an answer
// is set for the method.
type spyStore struct {
	*tokentest.MemoryStore
	answers map[string]answer
	during  func(method string) // runs inside every call, before the wrapped store
	between func()              // runs after a read of the wrapped store, before the Manager sees it
	mu      sync.Mutex
	calls   []call
}

func newSpy() *spyStore {
	return &spyStore{MemoryStore: tokentest.NewMemoryStore(), answers: map[string]answer{}}
}

func (s *spyStore) enter(c *call) answer {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, *c)
	if s.during != nil {
		s.during(c.method)
	}
	return s.answers[c.method]
}

func (s *spyStore) made() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.calls...)
}

func (s *spyStore) methods() string {
	calls := s.made()
	names := make([]string, 0, len(calls))
	for i := range calls {
		names = append(names, calls[i].method)
	}
	return strings.Join(names, " ")
}

// do runs the wrapped call as a says.
func (a answer) do(run func() error) error {
	if a.err != nil && !a.after {
		return a.err
	}
	if err := run(); err != nil {
		return err
	}
	return a.err
}

func (s *spyStore) Insert(ctx context.Context, r token.Record, at time.Time) error {
	return s.enter(&call{method: "Insert", record: r, now: at}).do(func() error { return s.MemoryStore.Insert(ctx, r, at) })
}

func (s *spyStore) Replace(ctx context.Context, r token.Record, at time.Time) error {
	return s.enter(&call{method: "Replace", record: r, now: at}).do(func() error { return s.MemoryStore.Replace(ctx, r, at) })
}

func (s *spyStore) Import(ctx context.Context, r token.Record, digests []keyring.Digest, at time.Time) error {
	return s.enter(&call{method: "Import", record: r, digests: digests, now: at}).do(func() error { return s.MemoryStore.Import(ctx, r, digests, at) })
}

func (s *spyStore) Invalidate(ctx context.Context, p token.Purpose, who string, at time.Time) (int, error) {
	n := 7 // beside an error, a caller must not see it
	err := s.enter(&call{method: "Invalidate", purpose: p, subject: who, now: at}).do(func() (err error) {
		n, err = s.MemoryStore.Invalidate(ctx, p, who, at)
		return err
	})
	return n, err
}

func (s *spyStore) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, at time.Time) (token.Record, error) {
	return s.read(&call{method: "Consume", purpose: p, digests: digests, now: at}, func() (token.Record, error) {
		return s.MemoryStore.Consume(ctx, p, digests, at)
	})
}

func (s *spyStore) Find(ctx context.Context, p token.Purpose, digests []keyring.Digest, at time.Time) (token.Record, error) {
	return s.read(&call{method: "Find", purpose: p, digests: digests, now: at}, func() (token.Record, error) {
		return s.MemoryStore.Find(ctx, p, digests, at)
	})
}

func (s *spyStore) read(c *call, run func() (token.Record, error)) (token.Record, error) {
	a := s.enter(c)
	if a.record != nil {
		return *a.record, a.err
	}
	var r token.Record
	err := a.do(func() (err error) { r, err = run(); return err })
	if s.between != nil {
		s.between()
	}
	return r, err
}

// spyLog records every event with its context, and fails with err when set.
type spyLog struct {
	err    error
	mu     sync.Mutex
	events []audit.Event
	ctxs   []context.Context
}

func (l *spyLog) Log(ctx context.Context, e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
	l.ctxs = append(l.ctxs, ctx)
	return l.err
}

func (l *spyLog) logged() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.Event(nil), l.events...)
}

func (l *spyLog) failWith(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.err = err
}

// importRequest is a complete request to move t in.
func importRequest(t string) token.ImportRequest {
	return token.ImportRequest{
		Token:     keyring.NewSecret(t),
		Subject:   subject,
		Binding:   binding,
		IssuedAt:  now.Add(-time.Hour),
		ExpiresAt: now.Add(ttl),
	}
}

// badSubjects are the subjects no method takes.
func badSubjects() map[string]string {
	return map[string]string{
		"empty":                       "",
		"256 bytes":                   strings.Repeat("s", 256),
		"128 characters in 256 bytes": strings.Repeat("é", 128),
		"invalid UTF-8":               "a\xffb",
		"a NUL first":                 "\x00ab",
		"a NUL in the middle":         "a\x00b",
		"a NUL last":                  "ab\x00",
	}
}
