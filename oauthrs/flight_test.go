package oauthrs_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

// noSentinel fails unless err is an infrastructure error, with the zero Token.
func noSentinel(t *testing.T, name string, tok oauthrs.Token, err error) {
	t.Helper()
	if err == nil || errors.Is(err, oauthrs.ErrInvalidToken) || !reflect.DeepEqual(tok, oauthrs.Token{}) {
		t.Errorf("%s: Verify = %+v, %v; want an error matching no sentinel and the zero Token", name, tok, err)
	}
}

// stalled is an endpoint whose requests announce themselves on entered and
// answer with body once release is closed.
func stalled(entered chan<- struct{}, release <-chan struct{}, body string) *http.Client {
	return &http.Client{Timeout: time.Minute, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return ok(r, body), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}
}

// CWE-770: a flood of distinct tokens against a stalled endpoint grows neither
// requests nor goroutines, also after the callers that hold the slots left.
//
//nolint:paralleltest // it counts the goroutines of the process, so nothing may run beside it
func TestVerify_InFlightBounded(t *testing.T) {
	const bound = 4
	var calls atomic.Int32
	entered, release := make(chan struct{}, 1024), make(chan struct{})
	client := stalled(entered, release, answer(nil))
	inner := client.Transport
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return inner.RoundTrip(r)
	})
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) { c.HTTPClient, c.MaxConcurrent = client, bound })
	holders, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	gone := make(chan error, bound)
	for i := range bound {
		go func() {
			_, err := in.Verify(holders, "holder"+strconv.Itoa(i))
			gone <- err
		}()
		select {
		case <-entered:
		case err := <-gone:
			t.Fatalf("holder %d returned %v before the endpoint saw its request", i, err)
		}
	}
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	flood := func(n int, prefix string) {
		t.Helper()
		for i := range n {
			tok, err := in.Verify(ctx, prefix+strconv.Itoa(i))
			noSentinel(t, prefix, tok, err)
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s %d waited for a slot; want a refusal at once", prefix, i)
			}
		}
		if n := calls.Load(); n != bound {
			t.Errorf("%s: the endpoint saw %d requests, want %d", prefix, n, bound)
		}
		if n := runtime.NumGoroutine(); n > before+bound {
			t.Errorf("%s: %d goroutines, %d before the flood", prefix, n, before)
		}
	}
	flood(500, "flood")
	hangUp()
	for range bound {
		if err := <-gone; !errors.Is(err, context.Canceled) {
			t.Errorf("a holder that hung up got %v", err)
		}
	}
	flood(100, "after")
	close(release)
}

// A slot belongs to the request, not to its caller: it is freed when the
// request ends, whatever the answer, and not when the caller leaves.
func TestVerify_SlotFreedWhenRequestEnds(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]struct {
		status int
		body   string
	}{
		"verified": {http.StatusOK, answer(nil)}, "refused": {http.StatusOK, `{"active":false}`},
		"unreadable": {http.StatusOK, `<html>`}, "a 500": {http.StatusInternalServerError, answer(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				entered, release := make(chan struct{}, 8), make(chan struct{})
				client := stalled(entered, release, end.body)
				inner := client.Transport
				client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					resp, err := inner.RoundTrip(r)
					if err != nil {
						return nil, err
					}
					resp.StatusCode = end.status
					return resp, nil
				})
				in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) { c.HTTPClient, c.MaxConcurrent = client, 1 })
				caller, hangUp := context.WithCancel(t.Context())
				gone := make(chan error, 1)
				go func() {
					_, err := in.Verify(caller, "first")
					gone <- err
				}()
				synctest.Wait()
				tok, err := in.Verify(t.Context(), "second")
				noSentinel(t, "while the request runs", tok, err)
				hangUp()
				if hungUp := <-gone; !errors.Is(hungUp, context.Canceled) {
					t.Fatalf("the caller that hung up got %v", hungUp)
				}
				tok, err = in.Verify(t.Context(), "second")
				noSentinel(t, "after its caller left", tok, err)
				if len(entered) != 1 {
					t.Fatalf("%d requests, want 1", len(entered))
				}
				close(release)
				synctest.Wait()
				if _, err = in.Verify(t.Context(), "second"); len(entered) != 2 {
					t.Fatalf("after the request ended: %d requests (%v), want a second one", len(entered), err)
				}
			})
		})
	}
}

// The client's Timeout is what bounds a slot whose caller has gone.
func TestVerify_ClientTimeoutFreesSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Minute // stalled's
		entered := make(chan struct{}, 8)
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.MaxConcurrent = stalled(entered, nil, ""), 1
		})
		caller, hangUp := context.WithCancel(t.Context())
		gone := make(chan struct{})
		go func() {
			defer close(gone)
			tok, err := in.Verify(caller, "first")
			noSentinel(t, "first", tok, err)
		}()
		synctest.Wait()
		hangUp()
		<-gone
		time.Sleep(timeout - time.Nanosecond)
		tok, err := in.Verify(t.Context(), "second")
		noSentinel(t, "before the timeout", tok, err)
		if len(entered) != 1 {
			t.Fatalf("%d requests before the timeout, want 1", len(entered))
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		tok, err = in.Verify(t.Context(), "second")
		noSentinel(t, "the second request, which times out too", tok, err)
		if len(entered) != 2 {
			t.Fatalf("%d requests after the timeout, want 2", len(entered))
		}
	})
}

// Joining a request in flight takes no slot, so a full house still answers the
// callers of the tokens it is asking about.
func TestVerify_JoinNeedsNoSlot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}, 8), make(chan struct{})
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.MaxConcurrent, c.CacheTTL = stalled(entered, release, answer(nil)), 1, time.Second
		})
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := in.Verify(t.Context(), "shared")
				errs <- err
			}()
			synctest.Wait()
		}
		tok, err := in.Verify(t.Context(), "other")
		noSentinel(t, "another token", tok, err)
		close(release)
		for range 2 {
			if err := <-errs; err != nil {
				t.Errorf("a caller of the shared token got %v", err)
			}
		}
		if len(entered) != 1 {
			t.Fatalf("%d requests, want 1", len(entered))
		}
	})
}

// CWE-613: with CacheTTL 0 nothing is answered from the past, also not from a
// request that was in flight before the call. A token revoked after the server
// answered the first caller is refused to the second, whose own request runs
// while the first is still held up.
func TestVerify_ZeroCacheTTLNeverJoins(t *testing.T) {
	t.Parallel()
	for _, refusals := range []time.Duration{oauthrs.NoRefusalCache, time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
				c.CacheTTL, c.RefusalCacheTTL = 0, refusals
				c.HTTPClient = &http.Client{Timeout: time.Minute, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if calls.Add(1) == 1 {
						<-release // answered while active, and slow to arrive
						return ok(r, answer(nil)), nil
					}
					return ok(r, `{"active":false}`), nil
				})}
			})
			first := make(chan error, 1)
			go func() {
				_, err := in.Verify(t.Context(), "tok")
				first <- err
			}()
			synctest.Wait()
			if calls.Load() != 1 {
				t.Fatalf("%d requests before the second call, want 1", calls.Load())
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			tok, err := in.Verify(ctx, "tok") // the first request is still held
			wantRefused(t, "the second caller", tok, err)
			close(release)
			if err := <-first; err != nil || calls.Load() != 2 {
				t.Errorf("the first caller: %v after %d requests, want its own answer and 2", err, calls.Load())
			}
		})
	}
}

// CWE-770: calls that do not join are bounded like any other: each takes a slot
// and gives back one, also when they ask about one token.
func TestVerify_ZeroCacheTTLTakesASlotPerCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const bound = 3
		entered, release := make(chan struct{}, 3*bound), make(chan struct{})
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.MaxConcurrent = stalled(entered, release, answer(nil)), bound
		})
		errs := make(chan error, bound)
		for range bound {
			go func() {
				_, err := in.Verify(t.Context(), "shared")
				errs <- err
			}()
		}
		synctest.Wait()
		tok, err := in.Verify(t.Context(), "shared")
		noSentinel(t, "with every slot in use", tok, err)
		if len(entered) != bound {
			t.Fatalf("%d requests, want %d", len(entered), bound)
		}
		close(release)
		for range bound {
			if err := <-errs; err != nil {
				t.Errorf("a caller with a slot got %v", err)
			}
		}
		synctest.Wait()
		for range bound + 1 {
			if _, err := in.Verify(t.Context(), "shared"); err != nil {
				t.Fatalf("once the slots are free: %v", err)
			}
			synctest.Wait()
		}
	})
}

// hooked is a body that calls its hooks in Read and Close.
type hooked struct {
	io.Reader
	read, closed func()
}

func (h hooked) Read(p []byte) (int, error) {
	h.read()
	return h.Reader.Read(p)
}

func (h hooked) Close() error {
	h.closed()
	return nil
}

// brokenTransport runs end where the test says, once, and works afterwards. A
// caller and a joiner of that request must both get an infrastructure error
// that names neither the token nor what the transport panicked with; the slot
// must be free again.
func brokenTransport(t *testing.T, end func(form string)) {
	t.Helper()
	for _, where := range []string{"RoundTrip", "Read", "Close"} {
		t.Run(where, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var calls atomic.Int32
				in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
					c.MaxConcurrent, c.CacheTTL, c.RefusalCacheTTL = 1, time.Minute, time.Minute
					c.HTTPClient = &http.Client{Timeout: time.Minute, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
						if calls.Add(1) > 1 {
							return ok(r, answer(nil)), nil
						}
						form, err := io.ReadAll(r.Body)
						if err != nil {
							return nil, err
						}
						<-release
						at := func(here string) func() {
							return func() {
								if here == where {
									end(string(form))
								}
							}
						}
						at("RoundTrip")()
						resp := ok(r, answer(nil))
						resp.Body = hooked{Reader: strings.NewReader(answer(nil)), read: at("Read"), closed: at("Close")}
						return resp, nil
					})}
				})
				type result struct {
					tok oauthrs.Token
					err error
				}
				results := make(chan result, 2)
				for range 2 {
					go func() {
						tok, err := in.Verify(t.Context(), "tok-in-flight")
						results <- result{tok, err}
					}()
					synctest.Wait()
				}
				close(release)
				for range 2 {
					got := <-results
					noSentinel(t, where, got.tok, got.err)
					if got.err != nil && strings.Contains(got.err.Error(), "tok-in-flight") {
						t.Errorf("the error names the token: %v", got.err)
					}
				}
				if _, err := in.Verify(t.Context(), "tok-in-flight"); err != nil || calls.Load() != 2 {
					t.Errorf("the next call: %v after %d requests; want it verified by a second one", err, calls.Load())
				}
				time.Sleep(time.Minute) // net/http's own timer goroutine lasts until the Timeout
			})
		})
	}
}

// CWE-248: a panic in the application's transport runs on a goroutine of this
// package, so without a recover it would end the process.
func TestVerify_TransportPanic(t *testing.T) {
	t.Parallel()
	brokenTransport(t, func(form string) { panic(form) })
}

// recover does not see runtime.Goexit. Above all it must never read as a pass.
func TestVerify_TransportGoexit(t *testing.T) {
	t.Parallel()
	brokenTransport(t, func(string) { runtime.Goexit() })
}

// CWE-772: a nil context is a programming error and panics as it does in the
// standard library; the call gives its slot back all the same.
func TestVerify_NilContextLeaksNoSlot(t *testing.T) {
	t.Parallel()
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) { c.HTTPClient, c.MaxConcurrent = always(answer(nil)), 1 })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a nil context did not panic")
			}
		}()
		_, _ = in.Verify(nil, "first") //nolint:staticcheck,errcheck // the misuse under test
	}()
	if _, err := in.Verify(t.Context(), "second"); err != nil {
		t.Fatalf("after a nil context: %v", err)
	}
}
