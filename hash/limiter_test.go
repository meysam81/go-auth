//nolint:misspell // Equalise is the published name of a method
package hash

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The tests of the limiter run in a bubble of synctest: a call is parked in the
// hook on a channel, and Wait returns when every goroutine is blocked. No test
// sleeps or reads the wall clock.

func eightRunes() NewPassword {
	given := []byte("password")
	return NewPassword{Password: given, MinRunes: 8}
}

// requireInfrastructure fails unless err is cause and matches no sentinel.
func requireInfrastructure(t *testing.T, what string, err, cause error) {
	t.Helper()
	if !errors.Is(err, cause) || errors.Is(err, ErrMismatch) || errors.Is(err, ErrRejected) || errors.Is(err, ErrUnsupported) {
		t.Errorf("%s: error = %v, want %v and no sentinel", what, err, cause)
	}
}

// methods are the calls that run a KDF, each of a kind that succeeds.
func methods(p *Policy) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"Hash": func(ctx context.Context) error { _, err := p.Hash(ctx, eightRunes()); return err },
		"Verify": func(ctx context.Context) error {
			_, err := p.Verify(ctx, []byte("password"), GoldenListed0)
			return err
		},
		"Verify of an unreadable string": func(ctx context.Context) error {
			if _, err := p.Verify(ctx, []byte("password"), "unreadable"); !errors.Is(err, ErrMismatch) {
				return fmt.Errorf("want a mismatch: %w", err)
			}
			return nil
		},
		"Equalise": func(ctx context.Context) error {
			if err := p.Equalise(ctx, []byte("password")); !errors.Is(err, ErrMismatch) {
				return fmt.Errorf("want a mismatch: %w", err)
			}
			return nil
		},
	}
}

func eachMethod(t *testing.T, edit func(*Config), f func(t *testing.T, p *Policy, call func(context.Context) error)) {
	t.Helper()
	for name := range methods(nil) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := cheap(t, edit)
				f(t, p, methods(p)[name])
			})
		})
	}
}

func concurrency(n int) func(*Config) { return func(c *Config) { c.Concurrency = n } }

func TestLimiterBoundsConcurrentCalls(t *testing.T) {
	t.Parallel()
	eachMethod(t, concurrency(3), func(t *testing.T, p *Policy, call func(context.Context) error) {
		var inside, runs atomic.Int32
		gate := make(chan struct{})
		p.onRun = func(run) {
			runs.Add(1)
			if n := inside.Add(1); n > 3 {
				t.Errorf("%d KDFs run at once, want at most 3", n)
			}
			<-gate
			inside.Add(-1)
		}
		errs := make(chan error, 8)
		for range cap(errs) {
			go func() { errs <- call(t.Context()) }()
		}
		synctest.Wait()
		if runs.Load() != 3 {
			t.Errorf("%d of 8 calls run a KDF at once, want 3", runs.Load())
		}
		close(gate)
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		if inside.Load() != 0 || len(p.slots) != 0 {
			t.Errorf("%d runs and %d slots are left", inside.Load(), len(p.slots))
		}
	})
}

// parkAt makes the n-th run of p, counted from one, wait until release is called.
func parkAt(p *Policy, n int32) (runs *atomic.Int32, release func()) {
	gate := make(chan struct{})
	runs = new(atomic.Int32)
	p.onRun = func(run) {
		if runs.Add(1) == n {
			<-gate
		}
	}
	return runs, func() { close(gate) }
}

func TestLimiterSlotCoversTheWholeCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := cheap(t, concurrency(1))
		runs, release := parkAt(p, 4) // the last run of the first call
		errs := make(chan error, 2)
		go func() { errs <- p.Equalise(t.Context(), []byte("password")) }()
		synctest.Wait()
		go func() { errs <- p.Equalise(t.Context(), []byte("password")) }()
		synctest.Wait()
		if runs.Load() != 4 {
			t.Errorf("%d runs while the first call is in its last, want 4", runs.Load())
		}
		release()
		for range 2 {
			if err := <-errs; !errors.Is(err, ErrMismatch) {
				t.Error(err)
			}
		}
		if runs.Load() != 8 {
			t.Errorf("%d runs in two calls, want 8", runs.Load())
		}
	})
}

// Attack: a slot given back between two runs lets another call in, so under load
// each call waits once per run, and a string that costs more runs shows in the
// time of its answer (CWE-208). One slot covers a whole call.
func TestLimiterSlotIsHeldBetweenRuns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := cheap(t, func(c *Config) { c.Concurrency = 1 })
		var (
			mu    sync.Mutex
			order []int // the input length of each run: it names the call
		)
		gate := make(chan struct{})
		p.onRun = func(r run) {
			mu.Lock()
			order = append(order, r.inputLen)
			first := len(order) == 1
			mu.Unlock()
			if first {
				<-gate
			}
		}
		errs := make(chan error, 2)
		for _, given := range []string{"password", "passwords"} {
			go func() { errs <- p.Equalise(t.Context(), []byte(given)) }()
			synctest.Wait()
		}
		close(gate)
		for range 2 {
			if err := <-errs; !errors.Is(err, ErrMismatch) {
				t.Error(err)
			}
		}
		if want := []int{8, 8, 8, 8, 9, 9, 9, 9}; !slices.Equal(order, want) {
			t.Errorf("the runs of two calls came in the order %v, want %v", order, want)
		}
	})
}

// Attack: a client that hangs up while it is queued still costs a KDF (CWE-400).
func TestLimiterCancelledWaiterRunsNoKDF(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		context func(context.Context) (context.Context, context.CancelFunc)
		want    error
	}{
		"cancelled": {context.WithCancel, context.Canceled},
		"deadline": {func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, time.Minute)
		}, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachMethod(t, concurrency(1), func(t *testing.T, p *Policy, call func(context.Context) error) {
				runs, release := parkAt(p, 1)
				first, waiter := make(chan error, 1), make(chan error, 1)
				go func() { first <- p.Equalise(t.Context(), []byte("password")) }()
				synctest.Wait()
				ctx, cancel := tc.context(t.Context())
				defer cancel()
				go func() { waiter <- call(ctx) }()
				synctest.Wait()
				if errors.Is(tc.want, context.Canceled) {
					cancel()
				}
				requireInfrastructure(t, "the waiter", <-waiter, tc.want) // the bubble's clock reaches the deadline
				if runs.Load() != 1 {
					t.Errorf("%d runs, want the one that is parked", runs.Load())
				}
				release()
				if err := <-first; !errors.Is(err, ErrMismatch) {
					t.Error(err)
				}
				if err := call(t.Context()); err != nil {
					t.Errorf("the next call: %v", err)
				}
			})
		})
	}
}

// A select with a free slot and an ended context picks at random, so once proves
// nothing.
func TestEndedContextRunsNoKDF(t *testing.T) {
	t.Parallel()
	eachMethod(t, concurrency(1), func(t *testing.T, p *Policy, call func(context.Context) error) {
		runs, release := parkAt(p, 1)
		release()
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancelExpired()
		caused, cancelCause := context.WithCancelCause(t.Context())
		cancelCause(fmt.Errorf("a cause: %w", errors.Join(ErrMismatch, ErrRejected)))
		for range 100 {
			requireInfrastructure(t, "a cancelled context", call(cancelled), context.Canceled)
			requireInfrastructure(t, "a context past its deadline", call(expired), context.DeadlineExceeded)
			requireInfrastructure(t, "a cause that is a sentinel", call(caused), context.Canceled)
		}
		if runs.Load() != 0 {
			t.Errorf("%d runs for contexts that had ended", runs.Load())
		}
		if err := call(t.Context()); err != nil {
			t.Errorf("the next call: %v", err)
		}
	})
}

func TestStartedCallIsNotAbandoned(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runs := 0
	p.onRun = func(run) {
		runs++
		cancel()
	}
	if res, err := p.Verify(ctx, []byte("password"), GoldenBcrypt4); err != nil || !res.NeedsRehash {
		t.Errorf("Verify = %+v, %v, want the match", res, err)
	}
	if runs != 4 {
		t.Errorf("%d runs, want all 4", runs)
	}
}

func TestLimiterReleasesTheSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := cheap(t, concurrency(1))
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		for name, call := range map[string]func() error{
			"a match":     func() error { _, err := p.Verify(t.Context(), []byte("password"), GoldenCurrent); return err },
			"a mismatch":  func() error { _, err := p.Verify(t.Context(), []byte("passwore"), GoldenCurrent); return err },
			"unreadable":  func() error { _, err := p.Verify(t.Context(), []byte("password"), "unreadable"); return err },
			"rejected":    func() error { return p.Check(t.Context(), NewPassword{MinRunes: 8}) },
			"a new one":   func() error { _, err := p.Hash(t.Context(), eightRunes()); return err },
			"a cancelled": func() error { return p.Equalise(ended, []byte("password")) },
			"a panic": func() (err error) {
				p.onRun = func(run) { panic("in a run") }
				defer func() {
					p.onRun = nil
					err = fmt.Errorf("recovered: %v", recover())
				}()
				return p.Equalise(t.Context(), []byte("password"))
			},
		} {
			err := call()
			if len(p.slots) != 0 {
				t.Fatalf("%s (%v) kept the slot", name, err)
			}
			// Without the slot this call would end at the deadline.
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			if _, err := p.Verify(ctx, []byte("password"), GoldenCurrent); err != nil {
				t.Errorf("the call after %s: %v", name, err)
			}
			stop()
		}
	})
}

func TestRefusedLengthTakesNoSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := cheap(t, concurrency(1))
		runs, release := parkAt(p, 1)
		first := make(chan error, 1)
		go func() { first <- p.Equalise(t.Context(), []byte("password")) }()
		synctest.Wait()
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		for _, given := range []string{"", strings.Repeat("a", 257)} {
			if _, err := p.Verify(ended, []byte(given), GoldenCurrent); !errors.Is(err, ErrMismatch) {
				t.Errorf("Verify of %d bytes with the slot held: %v", len(given), err)
			}
			if err := p.Equalise(ended, []byte(given)); !errors.Is(err, ErrMismatch) {
				t.Errorf("Equalise of %d bytes with the slot held: %v", len(given), err)
			}
		}
		if runs.Load() != 1 {
			t.Errorf("%d runs, want the one that is parked", runs.Load())
		}
		release()
		if err := <-first; !errors.Is(err, ErrMismatch) {
			t.Error(err)
		}
	})
}

// Attack: an outage of the blocklist's service stops every sign-in (CWE-400).
func TestBlocklistHoldsNoSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		list := &stuckList{answer: make(chan struct{})}
		p := cheap(t, func(c *Config) { c.Concurrency, c.Blocklist = 1, list })
		hashed := make(chan error, 1)
		go func() { _, err := p.Hash(t.Context(), eightRunes()); hashed <- err }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if _, err := p.Verify(ctx, []byte("password"), GoldenCurrent); err != nil {
			t.Errorf("Verify while the blocklist does not answer: %v", err)
		}
		if !list.asked.Load() {
			t.Error("Hash never asked the blocklist, so nothing was proved")
		}
		close(list.answer)
		if err := <-hashed; err != nil {
			t.Error(err)
		}
	})
}

type stuckList struct {
	asked  atomic.Bool
	answer chan struct{}
}

func (l *stuckList) Blocked(context.Context, []byte, []string) (bool, error) {
	l.asked.Store(true)
	<-l.answer
	return false, nil
}
