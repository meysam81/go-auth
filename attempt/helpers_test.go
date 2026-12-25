package attempt_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/keyring"
)

const day = 24 * time.Hour

// The instants of these tests lie far from the wall clock, so code that read a
// clock of its own would answer otherwise. The remainder below the microsecond
// is one a store may drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

var errStore = errors.New("store: connection refused")

// call is one call of a store.
type call struct {
	method string
	keys   []string
	now    time.Time
}

// probeStore is the memory store with a record of its calls and hooks around
// them. Set the hooks before the store is used.
type probeStore struct {
	attempttest.MemoryStore
	mu    sync.Mutex
	calls []call
	// fail returns the error of a call, which then does not reach the store.
	fail func(i int, c call) error
	// answer replaces the count of a Hit or a Peek.
	answer func(i int, c call, got attempt.Count) attempt.Count
	// after runs when a call was made and before it returns.
	after func(c call)
}

// enter records a call and returns its index, from 0, and its error.
func (s *probeStore) enter(c call) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := len(s.calls)
	s.calls = append(s.calls, c)
	if s.fail == nil {
		return i, nil
	}
	return i, s.fail(i, c)
}

func (s *probeStore) made() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// forget clears the record of calls and every hook.
func (s *probeStore) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls, s.fail, s.answer, s.after = nil, nil, nil, nil
}

func (s *probeStore) count(c call, count func() (attempt.Count, error)) (attempt.Count, error) {
	i, err := s.enter(c)
	if err != nil {
		return attempt.Count{N: 1, ResetAt: c.now.Add(time.Hour)}, err // a store may answer beside its error
	}
	got, err := count()
	if s.after != nil {
		s.after(c)
	}
	if s.answer != nil && err == nil {
		got = s.answer(i, c, got)
	}
	return got, err
}

func (s *probeStore) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (attempt.Count, error) {
	return s.count(call{"Hit", []string{key}, now}, func() (attempt.Count, error) {
		return s.MemoryStore.Hit(ctx, key, window, now)
	})
}

func (s *probeStore) Peek(ctx context.Context, key string, now time.Time) (attempt.Count, error) {
	return s.count(call{"Peek", []string{key}, now}, func() (attempt.Count, error) {
		return s.MemoryStore.Peek(ctx, key, now)
	})
}

func (s *probeStore) Reset(ctx context.Context, key string) error {
	if _, err := s.enter(call{"Reset", []string{key}, time.Time{}}); err != nil {
		return err
	}
	return s.MemoryStore.Reset(ctx, key)
}

func (s *probeStore) Mark(ctx context.Context, key string, now time.Time) error {
	if _, err := s.enter(call{"Mark", []string{key}, now}); err != nil {
		return err
	}
	return s.MemoryStore.Mark(ctx, key, now)
}

func (s *probeStore) Marked(ctx context.Context, keys []string) (bool, error) {
	if _, err := s.enter(call{"Marked", slices.Clone(keys), time.Time{}}); err != nil {
		return true, err // a store may answer beside its error
	}
	return s.MemoryStore.Marked(ctx, keys)
}

func (s *probeStore) Unmark(ctx context.Context, keys []string) error {
	if _, err := s.enter(call{"Unmark", slices.Clone(keys), time.Time{}}); err != nil {
		return err
	}
	return s.MemoryStore.Unmark(ctx, keys)
}

// failCall returns a hook that fails the call at index i with err.
func failCall(i int, err error) func(int, call) error {
	return func(at int, _ call) error {
		if at == i {
			return err
		}
		return nil
	}
}

// entry is an event and what was true when it was recorded.
type entry struct {
	event  audit.Event
	calls  int // of the store, before it
	ctxErr error
	value  any // of ctxKey in its context
}

type ctxKey struct{}

// recorder is a logger that keeps what it records. While fail is set it records
// nothing, or nothing of the kind failOn when that is set too.
type recorder struct {
	mu      sync.Mutex
	store   *probeStore
	fail    error
	failOn  audit.Kind
	entries []entry
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	calls := 0
	if r.store != nil {
		calls = len(r.store.made())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil && (r.failOn == "" || r.failOn == e.Kind()) {
		return r.fail
	}
	r.entries = append(r.entries, entry{event: e, calls: calls, ctxErr: ctx.Err(), value: ctx.Value(ctxKey{})})
	return nil
}

func (r *recorder) setFail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = err
}

func (r *recorder) taken() []entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.entries)
}

// events returns the recorded events and forgets them.
func (r *recorder) events() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	events := make([]audit.Event, 0, len(r.entries))
	for _, e := range r.entries {
		events = append(events, e.event)
	}
	r.entries = nil
	return events
}

func (r *recorder) want(t *testing.T, why string, want ...audit.Event) {
	t.Helper()
	if got := r.events(); !slices.Equal(got, want) {
		t.Errorf("%s: events = %+v, want %+v", why, got, want)
	}
}

func randomSecret(tb testing.TB) string {
	tb.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return string(b)
}

func ringOf(tb testing.TB, keys ...keyring.Key) *keyring.Ring {
	tb.Helper()
	r, err := keyring.New(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

// rings are the rings of one rotation, in the order they are deployed, and the
// secrets behind them.
type rings struct {
	old, phase1, phase2, after *keyring.Ring
	k1, k2                     string
}

func newRings(tb testing.TB) rings {
	tb.Helper()
	const a, v = keyring.Active, keyring.VerifyOnly
	r := rings{k1: randomSecret(tb), k2: randomSecret(tb)}
	key := func(id, secret string, state keyring.State) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(secret), State: state}
	}
	r.old = ringOf(tb, key("k1", r.k1, a))
	r.phase1 = ringOf(tb, key("k1", r.k1, a), key("k2", r.k2, v))
	r.phase2 = ringOf(tb, key("k1", r.k1, v), key("k2", r.k2, a))
	r.after = ringOf(tb, key("k2", r.k2, a))
	return r
}

// refKey is the store key of parts, written out from the format: it shares no
// code with the package or the keyring.
func refKey(secret, id, purpose string, parts ...string) string {
	mac := func(key, msg []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(msg)
		return h.Sum(nil)
	}
	// HKDF-SHA-256 (RFC 5869) without a salt, for one block of output.
	prk := mac(make([]byte, sha256.Size), []byte(secret))
	subkey := mac(prk, append([]byte("go-auth/keyring/v1/mac/"+purpose), 0x01))
	var framed []byte
	for _, part := range parts {
		framed = binary.BigEndian.AppendUint32(framed, uint32(len(part)))
		framed = append(framed, part...)
	}
	digest := append([]byte{0x01, byte(len(id))}, id...)
	digest = append(digest, mac(subkey, framed)...)
	return "v1." + base64.RawURLEncoding.EncodeToString(digest)
}

// requirePlain fails unless err is an error that no caller can take for a
// refusal or for a lost event.
func requirePlain(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, attempt.ErrExceeded) || errors.Is(err, audit.ErrNotRecorded) {
		t.Errorf("%s: error = %v, want one that matches no sentinel", what, err)
	}
}

// requireNames fails unless the text of err says what is missing.
func requireNames(t *testing.T, err error, missing string) {
	t.Helper()
	if err != nil && !strings.Contains(err.Error(), missing) {
		t.Errorf("error %q does not name what is missing: %s", err, missing)
	}
}
