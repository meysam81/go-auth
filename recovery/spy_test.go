package recovery_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/recoverytest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
)

// call is what a store method received.
type call struct {
	method  string
	subject string
	sheet   recovery.Sheet
	digests []keyring.Digest
	now     time.Time
}

// probeStore is the memory store with every call recorded. A test can make a call
// fail, answer for it, or run a function around it.
type probeStore struct {
	*recoverytest.MemoryStore
	mu    sync.Mutex
	calls []call

	before func(method string) // runs before the call
	after  func(method string) // runs after it wrote
	fails  error               // answered instead of the call
	loses  error               // answered after the call wrote
	status func(recovery.Status) recovery.Status
}

func newProbe() *probeStore { return &probeStore{MemoryStore: recoverytest.NewMemoryStore()} }

// run records c and makes the call as the test wants it.
func (s *probeStore) run(c *call, do func() error) error {
	s.mu.Lock()
	s.calls = append(s.calls, *c)
	s.mu.Unlock()
	if s.before != nil {
		s.before(c.method)
	}
	if s.fails != nil {
		return s.fails
	}
	err := do()
	if s.after != nil {
		s.after(c.method)
	}
	if err == nil {
		err = s.loses
	}
	return err
}

func (s *probeStore) made() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.calls...)
}

// forget drops the calls recorded so far, those of a fixture.
func (s *probeStore) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

// trace is the names of the calls made, in order.
func (s *probeStore) trace() string {
	calls := s.made()
	names := make([]string, 0, len(calls))
	for i := range calls {
		names = append(names, calls[i].method)
	}
	return strings.Join(names, " ")
}

func (s *probeStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	c := call{method: "Replace", subject: sheet.Subject, sheet: sheet, digests: sheet.Digests, now: now}
	return s.run(&c, func() error { return s.MemoryStore.Replace(ctx, sheet, now) })
}

func (s *probeStore) lookup(c *call, do func() (recovery.Status, error)) (got recovery.Status, err error) {
	err = s.run(c, func() (err error) { got, err = do(); return err })
	if s.status != nil {
		got = s.status(got)
	}
	return got, err
}

func (s *probeStore) Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	c := call{method: "Find", subject: subject, digests: digests, now: now}
	return s.lookup(&c, func() (recovery.Status, error) { return s.MemoryStore.Find(ctx, subject, digests, now) })
}

func (s *probeStore) Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	c := call{method: "Spend", subject: subject, digests: digests, now: now}
	return s.lookup(&c, func() (recovery.Status, error) { return s.MemoryStore.Spend(ctx, subject, digests, now) })
}

func (s *probeStore) Status(ctx context.Context, subject string) (recovery.Status, error) {
	c := call{method: "Status", subject: subject}
	return s.lookup(&c, func() (recovery.Status, error) { return s.MemoryStore.Status(ctx, subject) })
}

func (s *probeStore) Delete(ctx context.Context, subject string, now time.Time) error {
	c := call{method: "Delete", subject: subject, now: now}
	return s.run(&c, func() error { return s.MemoryStore.Delete(ctx, subject, now) })
}

// scene is a manager with a store and a logger that both remember.
type scene struct {
	m   *recovery.Manager
	st  *probeStore
	log *recorder
	cfg recovery.Config
}

func newScene(tb testing.TB) *scene {
	tb.Helper()
	s := &scene{st: newProbe(), log: &recorder{}, cfg: config(tb)}
	s.cfg.Audit = s.log
	s.m = newManager(tb, s.cfg)
	return s
}

// forget drops the calls and events of a fixture.
func (s *scene) forget() {
	s.st.forget()
	s.log.forget()
}

// generated gives the subject a sheet and returns its codes as they are shown.
func (s *scene) generated(tb testing.TB, subject string) recovery.Generated {
	tb.Helper()
	g, err := s.m.Generate(tb.Context(), s.st, subject, now)
	if err != nil {
		tb.Fatal(err)
	}
	return g
}

// held is the subject's status as the store has it, without a recorded call.
func (s *scene) held(tb testing.TB, subject string) recovery.Status {
	tb.Helper()
	got, err := s.st.MemoryStore.Status(tb.Context(), subject)
	if err != nil {
		tb.Fatal(err)
	}
	return got
}

// spend requires the code to be accepted and returns its fact.
func (s *scene) spend(tb testing.TB, what, subject, code string) recovery.Verified {
	tb.Helper()
	got, err := s.m.Spend(tb.Context(), s.st, subject, code, now)
	if err != nil {
		tb.Fatalf("%s: %v", what, err)
	}
	return got
}

// refused requires that Check and Spend refuse the code, with these events.
func (s *scene) refused(tb testing.TB, what, subject, code string, why audit.Reason) {
	tb.Helper()
	s.forget()
	wantRefused(tb, what+": Check", s.m.Check(tb.Context(), s.st, subject, code, now))
	got, err := s.m.Spend(tb.Context(), s.st, subject, code, now)
	wantRefused(tb, what+": Spend", err)
	wantZero(tb, what+": Spend", got)
	event := audit.RecoveryRefused{Subject: subject, Reason: why}
	s.wantEvents(tb, what, event, event)
}

func (s *scene) wantEvents(tb testing.TB, what string, want ...audit.Event) {
	tb.Helper()
	got := s.log.logged()
	if len(got) != len(want) {
		tb.Fatalf("%s: events %+v, want %+v", what, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			tb.Fatalf("%s: event %d is %+v, want %+v", what, i, got[i], want[i])
		}
	}
}

// policy is that of an application that takes a spent code for a possession
// factor.
func policy() amr.Policy {
	return amr.Standard().With(written, amr.Factor{Class: amr.Possession, Input: amr.RecoveryInput})
}

// wantUnrecorded checks an error that says only that an event was lost.
func wantUnrecorded(tb testing.TB, what string, err error) {
	tb.Helper()
	if !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, recovery.ErrInvalidCode) {
		tb.Fatalf("%s: error = %v, want audit.ErrNotRecorded alone", what, err)
	}
}
