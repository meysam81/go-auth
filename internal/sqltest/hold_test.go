package sqltest

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

// overlapLimit is how long a test waits for two calls to overlap before it fails. It
// ends a test that hangs; a disk that stands still for half a minute must not reach it.
const overlapLimit = 2 * time.Minute

const noOverlap = "the overlap did not happen"

// held is one unit that stops before an event, which is its commit unless holdAt was
// told another, with everything it wrote and every lock it took.
type held struct {
	reached  chan struct{}
	resume   chan struct{}
	once     sync.Once
	pid      uint32       // of the server process, once reached
	released atomic.Int64 // where the release stands among the events
}

// hold stops the next unit of the pool before its commit until release is called.
func (w *wrapper) hold(tb testing.TB) *held { return w.holdFor(tb, overlapLimit) }

func (w *wrapper) holdFor(tb testing.TB, limit time.Duration) *held {
	tb.Helper()
	return w.holdAt(tb, limit, func(e event) bool { return e.kind == commit })
}

// holdAt stops the first unit that comes to an event at, before it runs.
func (w *wrapper) holdAt(tb testing.TB, limit time.Duration, at func(e event) bool) *held {
	tb.Helper()
	h := &held{reached: make(chan struct{}), resume: make(chan struct{})}
	var first sync.Once
	w.on(func(_ context.Context, e event) error {
		if e.phase != before || !at(e) {
			return nil
		}
		first.Do(func() {
			h.pid = e.pid
			close(h.reached)
			select {
			case <-h.resume:
				h.released.Store(eventSeq.Add(1))
			case <-time.After(limit):
				tb.Errorf("%s: a unit was held for %v and nobody released it", noOverlap, limit)
			}
		})
		return nil
	})
	tb.Cleanup(h.release)
	return h
}

// wait returns when the unit stands before its commit.
func (h *held) wait(tb testing.TB) { h.waitFor(tb, overlapLimit) }

func (h *held) waitFor(tb testing.TB, limit time.Duration) {
	tb.Helper()
	select {
	case <-h.reached:
	case <-time.After(limit):
		tb.Fatalf("%s: no unit came to where it is held within %v", noOverlap, limit)
	}
}

func (h *held) release() { h.once.Do(func() { close(h.resume) }) }

// running is a call on a goroutine of its own.
type running struct{ done chan error }

func started(call func() error) *running {
	r := &running{done: make(chan error, 1)}
	go func() { r.done <- call() }()
	return r
}

// wait returns the error of the call.
func (r *running) wait(tb testing.TB) error {
	tb.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(2 * overlapLimit):
		tb.Fatal("a call never returned")
		return nil
	}
}

// blockedBy returns when a call of waiter waits for a lock that the held unit holds,
// and what kind of lock it is on PostgreSQL. admin is a pool of the same database
// that neither uses. The test fails when the call ends first. SQLite cannot be asked: there the call has begun, and the test
// fails at its end unless the log shows that it got no further before the release.
func blockedBy(tb testing.TB, admin, waiter *pool, call *running, h *held) string {
	tb.Helper()
	deadline := time.Now().Add(overlapLimit)
	for {
		if waiter.d.dialect == sqlstore.SQLite {
			if e, ok := waiter.w.unfinished(); ok {
				tb.Cleanup(func() { requireAfterRelease(tb, waiter.w, e, h) })
				return ""
			}
		} else if lock := lockHeldBy(tb, admin, waiter.w, h); lock != "" {
			return lock
		}
		select {
		case err := <-call.done:
			tb.Fatalf("%s: the call ended with %v while the unit it had to wait for was held", noOverlap, err)
		default:
		}
		pause(tb, deadline, "no call of the waiter was blocked by the held unit")
	}
}

// lockHeldBy asks PostgreSQL what a connection of waiter waits for, "" when that is
// nothing, or nothing of the held unit's.
func lockHeldBy(tb testing.TB, admin *pool, waiter *wrapper, h *held) string {
	tb.Helper()
	for _, pid := range waiter.pids() {
		var lock string
		var blocked bool
		err := admin.QueryRowContext(tb.Context(), `SELECT coalesce(max(wait_event), ''), $2::int = ANY (pg_blocking_pids($1::int))
FROM pg_stat_activity WHERE pid = $1::int AND wait_event_type = 'Lock'`, int64(pid), int64(h.pid)).Scan(&lock, &blocked)
		if err != nil {
			tb.Fatalf("ask who blocks: %v", err)
		}
		if blocked && lock != "" {
			return lock
		}
	}
	return ""
}

// pause gives others a moment. What the caller waits for is a state, not a time.
func pause(tb testing.TB, deadline time.Time, what string) {
	tb.Helper()
	if time.Now().After(deadline) {
		tb.Fatalf("%s: %s within %v", noOverlap, what, overlapLimit)
	}
	time.Sleep(time.Millisecond)
}

// pids lists the server processes the pool has sent a statement to.
func (w *wrapper) pids() []uint32 {
	var out []uint32
	for _, e := range w.events() {
		if !slices.Contains(out, e.pid) {
			out = append(out, e.pid)
		}
	}
	return out
}

// unfinished returns the event that a connection of the pool has begun and not ended. What
// takes no lock on SQLite is left out, as it waits for nobody: the start of a deferred
// transaction and a savepoint in it.
func (w *wrapper) unfinished() (event, bool) {
	open := map[int64]event{}
	for _, e := range w.events() {
		switch {
		case e.phase == after:
			delete(open, e.conn)
		case e.kind != savepoint && (e.kind != begin || e.text == "BEGIN IMMEDIATE"):
			open[e.conn] = e
		}
	}
	for _, e := range open {
		return e, true
	}
	return event{}, false
}

// requireAfterRelease fails unless the event that began as e ended after the held unit
// was released.
func requireAfterRelease(tb testing.TB, waiter *wrapper, e event, h *held) {
	tb.Helper()
	released := h.released.Load()
	for _, x := range waiter.events() {
		if x.conn == e.conn && x.phase == after && x.seq > e.seq {
			if released == 0 || x.seq < released {
				tb.Errorf("%s: %s of the waiter ended before the held unit was released", noOverlap, describe(e))
			}
			return
		}
	}
	tb.Errorf("%s of the waiter never ended", describe(e))
}

func describe(e event) string {
	if e.text == "" {
		return string(e.kind)
	}
	return fmt.Sprintf("%s (%.40s)", e.kind, e.text)
}
