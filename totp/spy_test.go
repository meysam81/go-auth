package totp_test

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// call is what a store method received.
type call struct {
	method  string
	record  totp.Record
	subject string
	id      string
	limit   int
	step    uint64
	sealed  []keyring.Sealed
	now     time.Time
}

// probeStore is the memory store with every call recorded. A test can make a
// call fail, answer for it, or run a function around it.
type probeStore struct {
	*totptest.MemoryStore
	mu    sync.Mutex
	calls []call

	before func(n int, method string)       // runs before call number n, from 0
	after  func(n int, method string)       // runs after it wrote
	fails  func(n int, method string) error // answered instead of the call
	loses  func(n int, method string) error // answered after the call wrote
	record func(method string, r *totp.Record)
	count  func(failures int, counted bool) (int, bool)
	accept func(method string, ok bool) bool // what AdvanceStep, Enable and Reseal answer
}

func newProbe() *probeStore { return &probeStore{MemoryStore: totptest.NewMemoryStore()} }

// run records c and makes the call as the test wants it.
func (s *probeStore) run(c *call, do func() error) error {
	s.mu.Lock()
	n := len(s.calls)
	s.calls = append(s.calls, *c)
	s.mu.Unlock()
	if s.before != nil {
		s.before(n, c.method)
	}
	if s.fails != nil {
		if err := s.fails(n, c.method); err != nil {
			return err
		}
	}
	err := do()
	if s.after != nil {
		s.after(n, c.method)
	}
	if err == nil && s.loses != nil {
		err = s.loses(n, c.method)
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

func (s *probeStore) PutPending(ctx context.Context, r totp.Record, now time.Time) error {
	c := call{method: "PutPending", record: r, subject: r.Subject, id: r.ID, sealed: []keyring.Sealed{r.Secret}, now: now}
	return s.run(&c, func() error { return s.MemoryStore.PutPending(ctx, r, now) })
}

func (s *probeStore) Insert(ctx context.Context, r totp.Record, now time.Time) error {
	c := call{method: "Insert", record: r, subject: r.Subject, id: r.ID, sealed: []keyring.Sealed{r.Secret}, now: now}
	return s.run(&c, func() error { return s.MemoryStore.Insert(ctx, r, now) })
}

func (s *probeStore) read(c *call, do func() (totp.Record, error)) (r totp.Record, err error) {
	err = s.run(c, func() (err error) { r, err = do(); return err })
	if s.record != nil {
		s.record(c.method, &r)
	}
	return r, err
}

func (s *probeStore) Pending(ctx context.Context, subject string, now time.Time) (totp.Record, error) {
	return s.read(&call{method: "Pending", subject: subject, now: now}, func() (totp.Record, error) {
		return s.MemoryStore.Pending(ctx, subject, now)
	})
}

func (s *probeStore) Current(ctx context.Context, subject string) (totp.Record, error) {
	return s.read(&call{method: "Current", subject: subject}, func() (totp.Record, error) {
		return s.MemoryStore.Current(ctx, subject)
	})
}

func (s *probeStore) CountAttempt(ctx context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	c := call{method: "CountAttempt", subject: subject, id: id, limit: limit, now: now}
	err = s.run(&c, func() (err error) {
		failures, counted, err = s.MemoryStore.CountAttempt(ctx, subject, id, limit, now)
		return err
	})
	if s.count != nil {
		failures, counted = s.count(failures, counted)
	}
	return failures, counted, err
}

func (s *probeStore) decide(c *call, do func() (bool, error)) (ok bool, err error) {
	err = s.run(c, func() (err error) { ok, err = do(); return err })
	if s.accept != nil {
		ok = s.accept(c.method, ok)
	}
	return ok, err
}

func (s *probeStore) AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	c := call{method: "AdvanceStep", subject: subject, id: id, step: step, now: now}
	return s.decide(&c, func() (bool, error) { return s.MemoryStore.AdvanceStep(ctx, subject, id, step, now) })
}

func (s *probeStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	c := call{method: "Enable", subject: subject, id: id, step: step, sealed: []keyring.Sealed{secret}, now: now}
	return s.decide(&c, func() (bool, error) { return s.MemoryStore.Enable(ctx, subject, id, secret, step, now) })
}

func (s *probeStore) Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	c := call{method: "Reseal", subject: subject, id: id, sealed: []keyring.Sealed{old, sealed}, now: now}
	return s.decide(&c, func() (bool, error) { return s.MemoryStore.Reseal(ctx, subject, id, old, sealed, now) })
}

func (s *probeStore) Delete(ctx context.Context, subject string, now time.Time) error {
	c := call{method: "Delete", subject: subject, now: now}
	return s.run(&c, func() error { return s.MemoryStore.Delete(ctx, subject, now) })
}
