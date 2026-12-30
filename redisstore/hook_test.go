package redisstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// watch follows one call of a store through its context. It knows no method: what
// it counts are the commands that ran.
type watch struct {
	before map[int]func(redis.Cmder)    // run once each, before the command of that number is sent
	each   func(n int, cmd redis.Cmder) // run before every command
	stop   int                          // when above zero, every command from this number on fails unsent

	fail   func(cmd redis.Cmder) bool                 // when it answers true the command fails unsent
	refuse func(cmd redis.Cmder) error                // when it answers an error, that is the server's
	say    func(cmd redis.Cmder) (reply any, ok bool) // answers in place of the server

	mu   sync.Mutex
	ran  int
	sent []redis.Cmder // every command sent, one answered NOSCRIPT too
}

var errStopped = errors.New("the test stopped the call here")

type watchKey struct{}

func (w *watch) in(ctx context.Context) context.Context { return context.WithValue(ctx, watchKey{}, w) }

func (w *watch) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ran
}

func (w *watch) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.sent))
	for i, c := range w.sent {
		out[i] = c.Name()
	}
	return out
}

// next runs what the test asked for before the coming command.
func (w *watch) next(cmd redis.Cmder) error {
	w.mu.Lock()
	n := w.ran
	run := w.before[n]
	delete(w.before, n)
	w.mu.Unlock()
	if w.stop > 0 && n >= w.stop || w.fail != nil && w.fail(cmd) {
		return errStopped
	}
	if w.refuse != nil {
		if err := w.refuse(cmd); err != nil {
			return err
		}
	}
	if run != nil {
		run(cmd)
	}
	if w.each != nil {
		w.each(n, cmd)
	}
	w.mu.Lock()
	w.sent = append(w.sent, cmd)
	w.mu.Unlock()
	return nil
}

func (w *watch) done(err error) {
	if err != nil && strings.HasPrefix(err.Error(), "NOSCRIPT") {
		return // the server ran nothing: no access
	}
	w.mu.Lock()
	w.ran++
	w.mu.Unlock()
}

// keysOf returns the KEYS of a script call, and nil for another command.
func keysOf(cmd redis.Cmder) []string {
	args := cmd.Args()
	if n := cmd.Name(); n != "evalsha" && n != "eval" {
		return nil
	}
	count, ok := args[2].(int)
	if !ok {
		return nil
	}
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprint(args[3+i])
	}
	return out
}

// scriptOf returns the script a command runs, or nil.
func scriptOf(cmd redis.Cmder) *script {
	args := cmd.Args()
	if len(args) < 2 {
		return nil
	}
	for _, s := range scripts() {
		if args[1] == s.sha || args[1] == s.src {
			return s
		}
	}
	return nil
}

// ofClient are the commands a client sends for itself: the greeting of a new
// connection, and what a cluster client asks about the cluster.
var ofClient = []string{"hello", "client", "cluster", "command"}

// hook watches the calls whose context asks for it. It is on every node.
type hook struct{}

func (hook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (hook) ProcessHook(server redis.ProcessHook) redis.ProcessHook {
	next := func(ctx context.Context, cmd redis.Cmder) error { return lose(ctx, cmd, server) }
	return func(ctx context.Context, cmd redis.Cmder) error {
		w, ok := ctx.Value(watchKey{}).(*watch)
		if !ok || slices.Contains(ofClient, cmd.Name()) {
			return next(ctx, cmd)
		}
		if err := w.next(cmd); err != nil {
			cmd.SetErr(err)
			return err
		}
		if w.say != nil {
			if v, ok := w.say(cmd); ok {
				sent, isScript := cmd.(command)
				if !isScript {
					return fmt.Errorf("the reply of %s cannot be replaced", cmd.Name())
				}
				sent.SetVal(v)
				w.done(nil)
				return nil
			}
		}
		err := next(ctx, cmd)
		w.done(err)
		return err
	}
}

func (hook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// Every store below runs between before the second command of each of its calls.

func seam(ctx context.Context, between func()) context.Context {
	return (&watch{before: map[int]func(redis.Cmder){1: func(redis.Cmder) { between() }}}).in(ctx)
}

type seamFlows struct {
	store.FlowStore
	between func()
}

func (s seamFlows) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	return s.FlowStore.Put(seam(ctx, s.between), id, f, now)
}

func (s seamFlows) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	return s.FlowStore.Take(seam(ctx, s.between), id, kind, now)
}

type seamSessions struct {
	*SessionStore
	between func()
}

func (s seamSessions) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	return s.SessionStore.Create(seam(ctx, s.between), r, t, now)
}

func (s seamSessions) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	return s.SessionStore.Activate(seam(ctx, s.between), a, now)
}

func (s seamSessions) Lookup(ctx context.Context, d []keyring.Digest) (session.Record, session.TokenRow, error) {
	return s.SessionStore.Lookup(seam(ctx, s.between), d)
}

func (s seamSessions) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	return s.SessionStore.Rekey(seam(ctx, s.between), k, now)
}

func (s seamSessions) Revoke(ctx context.Context, subject, id string, now time.Time) (bool, error) {
	return s.SessionStore.Revoke(seam(ctx, s.between), subject, id, now)
}

func (s seamSessions) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	return s.SessionStore.RevokeSubject(seam(ctx, s.between), subject, except, now)
}

func (s seamSessions) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	return s.SessionStore.Rotate(seam(ctx, s.between), r, now)
}

func (s seamSessions) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	return s.SessionStore.EraseSuccessors(seam(ctx, s.between), before)
}

func (s seamSessions) Touch(ctx context.Context, id string, seen time.Time) error {
	return s.SessionStore.Touch(seam(ctx, s.between), id, seen)
}

func (s seamSessions) Purge(ctx context.Context, subject string, now time.Time) error {
	return s.SessionStore.Purge(seam(ctx, s.between), subject, now)
}

func (s seamSessions) SetAttrs(ctx context.Context, id string, rev uint64, v keyring.Sealed, version uint16, now time.Time) (bool, error) {
	return s.SessionStore.SetAttrs(seam(ctx, s.between), id, rev, v, version, now)
}

type seamCounts struct {
	*Counter
	between func()
}

func (s seamCounts) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (c attemptCount, err error) {
	return s.Counter.Hit(seam(ctx, s.between), key, window, now)
}

// A seam that never ran would let a store of two steps pass as atomic.
func TestSeam_CountsEveryAccess(t *testing.T) { //nolint:paralleltest // it empties the script cache of the server
	s := newStores(t)
	ctx, subject := t.Context(), name(t, "sub-")
	f := s.active(t, subject, at)
	s.active(t, subject, at)

	calls := []struct {
		name string
		want int // commands that ran
		call func(ctx context.Context) error
	}{
		{"one script", 1, func(ctx context.Context) error {
			_, err := s.counts.Hit(ctx, "k", time.Hour, at)
			return err
		}},
		{"a lookup", 2, func(ctx context.Context) error {
			_, _, err := s.sessions.Lookup(ctx, f.digests)
			return err
		}},
		{"a scan and a script for each of two families", 3, func(ctx context.Context) error {
			_, err := s.sessions.EraseSuccessors(ctx, at)
			return err
		}},
	}
	for _, cached := range []bool{true, false} {
		for _, c := range calls {
			if cached {
				s.load(t)
			} else if err := s.admin.ScriptFlush(ctx).Err(); err != nil {
				t.Fatal(err)
			}
			ran := 0
			w := &watch{before: map[int]func(redis.Cmder){1: func(redis.Cmder) { ran++ }}}
			if err := c.call(w.in(ctx)); err != nil {
				t.Fatal(err)
			}
			want := 0
			if c.want > 1 {
				want = 1
			}
			// The keyspace of a shared server may make a scan take another page.
			if w.count() != c.want && (c.want != 3 || w.count() < 3) {
				t.Errorf("%s, scripts cached %v: %d accesses, want %d", c.name, cached, w.count(), c.want)
			}
			if ran != want {
				t.Errorf("%s, scripts cached %v: the seam ran %d times, want %d", c.name, cached, ran, want)
			}
			if again := slices.Contains(w.names(), "eval"); again == cached {
				t.Errorf("%s, scripts cached %v: the call sent %v", c.name, cached, w.names())
			}
		}
	}
	s.load(t)
}

// Fewer connections than racers run the calls of a race one after another, and a
// broken store passes.
func TestPool_HoldsAConnectionPerRacer(t *testing.T) {
	t.Parallel()
	s := open(t)
	hold(t, s.shared)
	if got := s.shared.PoolStats().TotalConns; got < racers {
		t.Fatalf("the client holds %d connections, want %d", got, racers)
	}
}

// hold waits until the client has a connection for each racer: that many calls that
// block on the server at the same moment.
func hold(t testing.TB, c redis.UniversalClient) {
	t.Helper()
	key := name(t, "redisstore-test.wait.")
	errs := make(chan error, racers)
	for range racers {
		go func() { errs <- c.BLPop(t.Context(), time.Second, key).Err() }()
	}
	for range racers {
		if err := <-errs; err != nil && !errors.Is(err, redis.Nil) {
			t.Fatal(fmt.Errorf("opening the connections: %w", err))
		}
	}
}

// losing loses the answer of the first call of one script, before the server has it
// or after it ran it, whatever else the manager sends.
type losing struct {
	script *script
	after  bool
	lost   bool
}

type losingKey struct{}

func (l *losing) in(ctx context.Context) context.Context {
	return context.WithValue(ctx, losingKey{}, l)
}

var errLost = errors.New("the connection dropped")

// lose runs a command and drops its answer when the test asked for it.
func lose(ctx context.Context, cmd redis.Cmder, next redis.ProcessHook) error {
	l, ok := ctx.Value(losingKey{}).(*losing)
	if !ok || l.lost || scriptOf(cmd) != l.script {
		return next(ctx, cmd)
	}
	l.lost = true
	if l.after {
		if err := next(ctx, cmd); err != nil {
			return err
		}
	}
	cmd.SetErr(errLost)
	return errLost
}
