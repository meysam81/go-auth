package oauthrs_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

// clock is a settable Now.
type clock struct{ ns atomic.Int64 }

func newClock() *clock               { c := &clock{}; c.ns.Store(t0.UnixNano()); return c }
func (c *clock) now() time.Time      { return time.Unix(0, c.ns.Load()).UTC() }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }
func cached(c *clock, ttl time.Duration, size int) func(*oauthrs.IntrospectorConfig) {
	return func(cfg *oauthrs.IntrospectorConfig) { cfg.Now, cfg.CacheTTL, cfg.CacheSize = c.now, ttl, size }
}

func TestIntrospector_CacheHitMissAndExpiry(t *testing.T) {
	t.Parallel()
	endpoint, hits := hydra(t, respond(http.StatusOK, answer(nil)))
	c := newClock()
	in := introspector(t, endpoint, cached(c, 30*time.Second, 0))
	steps := []struct {
		advance time.Duration
		token   string
		hits    int32
	}{
		{0, "a", 1},                // miss
		{29 * time.Second, "a", 1}, // hit
		{0, "b", 2},                // another token misses
		{time.Second, "a", 3},      // 30 s after it was cached: expired
	}
	for i, s := range steps {
		c.add(s.advance)
		if _, err := in.Verify(t.Context(), s.token); err != nil {
			t.Fatalf("step %d: Verify: %v", i, err)
		}
		if hits.Load() != s.hits {
			t.Fatalf("step %d: %d endpoint hits, want %d", i, hits.Load(), s.hits)
		}
	}
}

// A cached token never outlives its own exp, whatever the TTL.
func TestIntrospector_CacheStopsAtTheTokenExpiry(t *testing.T) {
	t.Parallel()
	endpoint, hits := hydra(t, respond(http.StatusOK, answer(func(a *answerJSON) { a.Exp = t0.Add(10 * time.Second).Unix() })))
	c := newClock()
	in := introspector(t, endpoint, cached(c, time.Minute, 0))
	if _, err := in.Verify(t.Context(), "a"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	c.add(10 * time.Second)
	if _, err := in.Verify(t.Context(), "a"); !errors.Is(err, oauthrs.ErrInvalidToken) || hits.Load() != 2 {
		t.Fatalf("Verify at exp = %v after %d hits; want ErrInvalidToken from a fresh introspection", err, hits.Load())
	}
}

func TestIntrospector_CacheIsBoundedAndReturnsCopies(t *testing.T) {
	t.Parallel()
	endpoint, hits := hydra(t, respond(http.StatusOK, answer(nil)))
	in := introspector(t, endpoint, cached(newClock(), 30*time.Second, 2))
	for _, tok := range []string{"a", "b", "c", "a", "c"} { // a is evicted by c; c stays
		got, err := in.Verify(t.Context(), tok)
		if err != nil {
			t.Fatalf("Verify(%s): %v", tok, err)
		}
		got.Scopes[0] = "admin"
	}
	if hits.Load() != 4 {
		t.Fatalf("%d endpoint hits, want 4", hits.Load())
	}
	if got, err := in.Verify(t.Context(), "c"); err != nil || got.Scopes[0] != "read" {
		t.Fatalf("cached Scopes = %v, %v; a caller's edit reached the cache", got.Scopes, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Concurrent requests with one token share one introspection, and a waiter
// that hangs up neither fails the others nor cancels the call.
func TestIntrospector_ConcurrentVerifiesShareOneCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}, 8), make(chan struct{})
		in := introspector(t, "http://hydra.test/admin/oauth2/introspect", func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.CacheTTL = stalled(entered, release, answer(nil)), 30*time.Second
		})
		leader, hangUp := context.WithCancel(t.Context())
		leaderErr := make(chan error, 1)
		var wg sync.WaitGroup
		wg.Go(func() {
			_, err := in.Verify(leader, "tok")
			leaderErr <- err
		})
		synctest.Wait()
		const followers = 8
		errs := make(chan error, followers)
		for range followers {
			wg.Go(func() {
				_, err := in.Verify(t.Context(), "tok")
				errs <- err
			})
		}
		synctest.Wait()
		hangUp()
		if err := <-leaderErr; len(entered) != 1 || !errors.Is(err, context.Canceled) {
			t.Fatalf("hits %d, leader err %v; want 1 and context.Canceled", len(entered), err)
		}
		close(release)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("follower: %v", err)
			}
		}
		if len(entered) != 1 {
			t.Fatalf("%d endpoint hits, want 1", len(entered))
		}
	})
}

// scripted is an in-process endpoint that answers per token, with the status
// and body its script gives, and counts its requests.
func scripted(hits *atomic.Int32, script func(token string) (status int, body string)) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		form, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		status, body := script(strings.TrimPrefix(string(form), "token="))
		resp := ok(r, body)
		resp.StatusCode = status
		return resp, nil
	})}
}

func constant(body string) func(string) (int, string) {
	return func(string) (int, string) { return http.StatusOK, body }
}

// CWE-400: with a RefusalCacheTTL a repeated bad token costs one request and is still a
// refusal; without one every repeat is asked again.
func TestVerify_RefusalCached(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"inactive":         `{"active":false}`,
		"another resource": answer(nil), // its aud is empty
		"expired":          answer(func(a *answerJSON) { a.Exp, a.Aud = t0.Unix(), json.RawMessage(`"`+resource+`"`) }),
	} {
		for _, ttl := range []time.Duration{10 * time.Second, oauthrs.NoRefusalCache} {
			var hits atomic.Int32
			c := newClock()
			in := introspector(t, plainEndpoint, func(cfg *oauthrs.IntrospectorConfig) {
				cfg.HTTPClient, cfg.Now, cfg.RefusalCacheTTL = scripted(&hits, constant(body)), c.now, ttl
				cfg.Audience = oauthrs.RequireAudience(resource)
			})
			for i, step := range []struct {
				advance time.Duration
				cached  int32 // requests so far with the cache on
			}{{0, 1}, {0, 1}, {9999 * time.Millisecond, 1}, {time.Millisecond, 2}} {
				c.add(step.advance)
				tok, err := in.Verify(t.Context(), "bad")
				wantRefused(t, name, tok, err)
				want := step.cached
				if ttl == oauthrs.NoRefusalCache {
					want = int32(i) + 1
				}
				if hits.Load() != want {
					t.Errorf("%s, TTL %s, step %d: %d requests, want %d", name, ttl, i, hits.Load(), want)
				}
			}
		}
	}
}

// CWE-754: a failure says nothing about the token, so it is never remembered: the next
// call asks again and can succeed.
func TestVerify_FailureNeverCached(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]func(*http.Request) (*http.Response, error){
		"500": func(r *http.Request) (*http.Response, error) {
			resp := ok(r, answer(nil))
			resp.StatusCode = http.StatusInternalServerError
			return resp, nil
		},
		"transport error": func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF },
		"not JSON":        func(r *http.Request) (*http.Response, error) { return ok(r, `<html>`), nil },
		"panic":           func(*http.Request) (*http.Response, error) { panic("transport") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
				c.CacheTTL, c.RefusalCacheTTL = time.Minute, time.Minute
				c.HTTPClient = &http.Client{Timeout: time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if hits.Add(1) == 1 {
						return broken(r)
					}
					return ok(r, answer(nil)), nil
				})}
			})
			tok, err := in.Verify(t.Context(), "tok")
			noSentinel(t, name, tok, err)
			if _, err = in.Verify(t.Context(), "tok"); err != nil || hits.Load() != 2 {
				t.Errorf("the next call: %v after %d requests; want it verified by the second", err, hits.Load())
			}
		})
	}
}

// RFC 7519 section 4.1.5: a token refused only for its nbf becomes valid by itself, so its refusal must
// not outlive that moment.
func TestVerify_NotYetValidNeverCached(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	c := newClock()
	in := introspector(t, plainEndpoint, func(cfg *oauthrs.IntrospectorConfig) {
		cfg.Now, cfg.CacheTTL, cfg.RefusalCacheTTL = c.now, time.Minute, time.Minute
		cfg.HTTPClient = scripted(&hits, constant(answer(func(a *answerJSON) { a.Nbf = t0.Unix() + 5 })))
	})
	tok, err := in.Verify(t.Context(), "early")
	wantRefused(t, "before nbf", tok, err)
	c.add(5 * time.Second)
	if _, err := in.Verify(t.Context(), "early"); err != nil || hits.Load() != 2 {
		t.Fatalf("at nbf: %v after %d requests; want it verified", err, hits.Load())
	}
}

// CWE-770: distinct bad tokens fill the refusal cache only, so a flood of them
// cannot push a verified token out.
func TestVerify_FloodKeepsVerifiedEntries(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
		c.CacheTTL, c.RefusalCacheTTL, c.CacheSize = time.Minute, time.Minute, 1
		c.HTTPClient = scripted(&hits, func(token string) (int, string) {
			if token == "good" {
				return http.StatusOK, answer(nil)
			}
			return http.StatusOK, `{"active":false}`
		})
	})
	if _, err := in.Verify(t.Context(), "good"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for i := range 50 {
		tok, err := in.Verify(t.Context(), "bad"+strconv.Itoa(i))
		wantRefused(t, "flood", tok, err)
	}
	if _, err := in.Verify(t.Context(), "good"); err != nil || hits.Load() != 51 {
		t.Fatalf("after the flood: %v, %d requests; want the verified token still cached (51)", err, hits.Load())
	}
}

func TestVerify_RefusalCacheBounded(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
		c.RefusalCacheTTL, c.CacheSize = time.Minute, 2
		c.HTTPClient = scripted(&hits, constant(`{"active":false}`))
	})
	for i, step := range []struct {
		token string
		hits  int32
	}{{"a", 1}, {"b", 2}, {"c", 3}, {"c", 3}, {"b", 3}, {"a", 4}} { // c evicts a
		tok, err := in.Verify(t.Context(), step.token)
		wantRefused(t, step.token, tok, err)
		if hits.Load() != step.hits {
			t.Errorf("step %d (%s): %d requests, want %d", i, step.token, hits.Load(), step.hits)
		}
	}
}

// CacheTTL 0 is no cache, so a revoked token stops working at once, also when
// the clock steps back between the two calls.
func TestVerify_ZeroCacheTTLAsksEveryTime(t *testing.T) {
	t.Parallel()
	for _, refusals := range []time.Duration{oauthrs.NoRefusalCache, 10 * time.Second} {
		var hits atomic.Int32
		c := newClock()
		in := introspector(t, plainEndpoint, func(cfg *oauthrs.IntrospectorConfig) {
			cfg.Now, cfg.CacheTTL, cfg.RefusalCacheTTL = c.now, 0, refusals
			cfg.HTTPClient = scripted(&hits, constant(answer(nil)))
		})
		for _, step := range []time.Duration{0, 0, -time.Second} {
			c.add(step)
			if _, err := in.Verify(t.Context(), "tok"); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		}
		if hits.Load() != 3 {
			t.Errorf("RefusalCacheTTL %s: %d requests, want 3", refusals, hits.Load())
		}
	}
}

// CacheSize 0 is exactly 10,000 entries, in each cache.
func TestVerify_CacheSizeDefault(t *testing.T) {
	t.Parallel()
	const size = 10_000
	for name, body := range map[string]string{"verified": answer(nil), "refused": `{"active":false}`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
				c.CacheTTL, c.RefusalCacheTTL, c.CacheSize = time.Minute, time.Minute, 0
				c.HTTPClient = scripted(&hits, constant(body))
			})
			ask := func(from, to int, want int32) {
				t.Helper()
				before := hits.Load()
				for i := from; i < to; i++ {
					if _, err := in.Verify(t.Context(), strconv.Itoa(i)); (err == nil) != (name == "verified") {
						t.Fatalf("Verify(%d) = %v", i, err)
					}
				}
				if got := hits.Load() - before; got != want {
					t.Errorf("tokens %d to %d: %d requests, want %d", from, to-1, got, want)
				}
			}
			ask(0, size, size)
			ask(0, size, 0)
			ask(size, size+1, 1) // evicts the first
			ask(1, 2, 0)
			ask(size, size+1, 0)
			ask(0, 1, 1)
		})
	}
}

// CWE-770: the server decides how long an answer is, so a token that weighs over
// 8 KiB is returned whole and never kept. Everything the cache would hold
// counts, and 16 bytes for each scope and each audience element.
func TestVerify_LargeEntryNotCached(t *testing.T) {
	t.Parallel()
	const limit = 8 << 10
	ext := func(n int) json.RawMessage { return json.RawMessage(`"` + strings.Repeat("e", n-2) + `"`) }
	aud := func(elements ...string) json.RawMessage {
		b, err := json.Marshal(elements)
		if err != nil {
			t.Error(err)
		}
		return b
	}
	// Each fill makes a token of n bytes beside the two of sub and client_id.
	for name, fill := range map[string]func(a *answerJSON, n int){
		"ext":       func(a *answerJSON, n int) { a.Ext = ext(n) },
		"sub":       func(a *answerJSON, n int) { a.Subject = strings.Repeat("s", n+1) },
		"client_id": func(a *answerJSON, n int) { a.ClientID = strings.Repeat("c", n+1) },
		"scope":     func(a *answerJSON, n int) { a.Scope = strings.Repeat("s", n-16) },
		"many scopes": func(a *answerJSON, n int) { // 17 bytes each, 18 with the space
			a.Scope = strings.TrimSuffix(strings.Repeat("s ", 400), " ") + strings.Repeat("s", n-400*18+1)
		},
		"aud":                func(a *answerJSON, n int) { a.Aud = aud(strings.Repeat("a", n-37), "other") },
		"empty aud elements": func(a *answerJSON, n int) { a.Aud = aud(append(make([]string, 400), strings.Repeat("a", n-401*16))...) },
		"one aud string":     func(a *answerJSON, n int) { a.Aud = json.RawMessage(`"` + strings.Repeat("a", n-16) + `"`) },
		"all of them": func(a *answerJSON, n int) {
			a.Subject, a.ClientID = strings.Repeat("s", 1001), strings.Repeat("c", 1001)
			a.Ext, a.Scope, a.Aud = ext(1000), strings.Repeat("s", 1000-16), aud(strings.Repeat("a", n-4016))
		},
		"padded scope": func(a *answerJSON, n int) { a.Scope = "s" + strings.Repeat(" ", n-17) },
		"null ext":     func(a *answerJSON, n int) { a.Ext, a.Scope = json.RawMessage(`null`), strings.Repeat("s", n-16) },
	} {
		for n, want := range map[int]int32{limit - 2: 1, limit - 1: 2} {
			var sent answerJSON
			body := answer(func(a *answerJSON) {
				a.Subject, a.ClientID, a.Ext, a.Scope, a.Aud = "s", "c", nil, "", nil
				fill(a, n)
				sent = *a
			})
			var audience []string
			if one := strings.Trim(string(sent.Aud), `"`); strings.HasPrefix(one, "[") {
				if err := json.Unmarshal(sent.Aud, &audience); err != nil {
					t.Fatal(err)
				}
			} else if one != "" {
				audience = []string{one}
			}
			var hits atomic.Int32
			in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
				c.CacheTTL, c.HTTPClient = time.Minute, scripted(&hits, constant(body))
			})
			for range 2 {
				tok, err := in.Verify(t.Context(), "tok")
				if err != nil {
					t.Fatalf("%s at %d: %v", name, n, err)
				}
				if tok.Subject != sent.Subject || tok.ClientID != sent.ClientID || string(tok.Ext) != strings.TrimPrefix(string(sent.Ext), "null") ||
					!slices.Equal(tok.Scopes, strings.Fields(sent.Scope)) || !slices.Equal(tok.Audience, audience) {
					t.Fatalf("%s at %d: the token is not whole", name, n)
				}
			}
			if hits.Load() != want {
				t.Errorf("%s, a token of %d bytes: %d requests, want %d", name, n+2, hits.Load(), want)
			}
		}
	}
}

// CWE-770: what a cached token really keeps stays near the 8 KiB, whichever
// member is long: a string header for every element is memory too.
//
//nolint:paralleltest // it reads the heap of the process, so nothing may run beside it
func TestVerify_CachedEntryHeapIsBounded(t *testing.T) {
	const entries = 25
	for name, fill := range map[string]func(*answerJSON){
		"empty audience elements": func(a *answerJSON) { a.Aud = json.RawMessage(`[` + strings.Repeat(`"",`, 19_999) + `""]`) },
		"one-letter scopes":       func(a *answerJSON) { a.Scope = strings.Repeat("s ", 4000) },
		"a long sub":              func(a *answerJSON) { a.Subject = strings.Repeat("s", 60_000) },
		"a long client_id":        func(a *answerJSON) { a.ClientID = strings.Repeat("c", 60_000) },
		"at the limit":            func(a *answerJSON) { a.Scope = strings.TrimSpace(strings.Repeat("s ", 440)) },
	} {
		var hits atomic.Int32
		body := answer(fill)
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.CacheTTL, c.HTTPClient = time.Minute, scripted(&hits, constant(body))
		})
		heap := func() int64 {
			runtime.GC()
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return int64(m.HeapAlloc)
		}
		before := heap()
		for i := range entries {
			if _, err := in.Verify(t.Context(), strconv.Itoa(i)); err != nil {
				t.Fatalf("%s: Verify: %v", name, err)
			}
		}
		if each := (heap() - before) / entries; each > 16<<10 {
			t.Errorf("%s: %d bytes of heap for each token verified, want about 8 KiB at most", name, each)
		}
		runtime.KeepAlive(in)
	}
}

// CacheTTL is the bound a revocation lags by, so it counts from before the
// request: the server may have answered at any moment after that.
func TestVerify_CacheTTLCountsFromTheRequest(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{"verified": answer(nil), "refused": `{"active":false}`} {
		var hits atomic.Int32
		c := newClock()
		in := introspector(t, plainEndpoint, func(cfg *oauthrs.IntrospectorConfig) {
			cfg.Now, cfg.CacheTTL, cfg.RefusalCacheTTL = c.now, 30*time.Second, 30*time.Second
			cfg.HTTPClient = scripted(&hits, func(string) (int, string) {
				c.add(5 * time.Second)
				return http.StatusOK, body
			})
		})
		for i, step := range []struct {
			advance time.Duration
			hits    int32
		}{{0, 1}, {24999 * time.Millisecond, 1}, {time.Millisecond, 2}} {
			c.add(step.advance)
			if _, err := in.Verify(t.Context(), "tok"); (err == nil) != (name == "verified") || hits.Load() != step.hits {
				t.Errorf("%s, step %d: %v after %d requests, want %d", name, i, err, hits.Load(), step.hits)
			}
		}
	}
}

// CWE-374: a caller that edits its Token never edits what a later caller reads
// from the cache, neither the audience nor the extension claims.
func TestVerify_CachedAudienceAndExtAreCopies(t *testing.T) {
	t.Parallel()
	body := answer(func(a *answerJSON) { a.Aud = json.RawMessage(`["one"]`) })
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) { c.HTTPClient, c.CacheTTL = always(body), 30*time.Second })
	for range 3 { // the miss, then two hits
		tok, err := in.Verify(t.Context(), "tok")
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if tok.Audience[0] != "one" || string(tok.Ext) != `{"grant":"g1"}` {
			t.Fatalf("Audience %q, Ext %s; a caller's edit reached the cache", tok.Audience, tok.Ext)
		}
		tok.Audience[0], tok.Ext[len(`{"grant":"`)] = "two", 'x'
	}
}

// CWE-374: callers that joined one request do not share the slices of its answer.
func TestVerify_JoinedCallersGetTheirOwnCopies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}, 2), make(chan struct{})
		body := answer(func(a *answerJSON) { a.Aud = json.RawMessage(`["one"]`) })
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.CacheTTL = stalled(entered, release, body), time.Second
		})
		got := make(chan oauthrs.Token, 2)
		for range 2 {
			go func() {
				tok, err := in.Verify(t.Context(), "tok")
				if err != nil {
					t.Errorf("Verify: %v", err)
				}
				got <- tok
			}()
		}
		synctest.Wait()
		close(release)
		first, second := <-got, <-got
		if len(entered) != 1 || len(first.Scopes) == 0 || len(second.Scopes) == 0 {
			t.Fatalf("%d requests, scopes %q and %q; want one request and two tokens", len(entered), first.Scopes, second.Scopes)
		}
		first.Scopes[0], first.Audience[0], first.Ext[0] = "admin", "two", 'x'
		if second.Scopes[0] != "read" || second.Audience[0] != "one" || second.Ext[0] != '{' {
			t.Fatalf("one caller's edit reached the other: %q %q %s", second.Scopes, second.Audience, second.Ext)
		}
	})
}

// RFC 7662 section 2.2: exp is judged after the answer, so a token that expires
// while the request runs is refused.
func TestVerify_ExpiresWhileAsked(t *testing.T) {
	t.Parallel()
	clk := newClock()
	body := answer(func(a *answerJSON) { a.Exp = t0.Unix() + 1 })
	in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
		c.Now = clk.now
		c.HTTPClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			clk.add(2 * time.Second)
			return ok(r, body), nil
		})}
	})
	tok, err := in.Verify(t.Context(), "tok")
	wantRefused(t, "expired during the request", tok, err)
}

// CWE-613: every expiry lies after the zero time, so a clock that reads it can
// judge none. Nothing is served then, a cached verdict included, and nothing
// is cached.
func TestVerify_ZeroNowRefused(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{"verified": answer(nil), "refused": `{"active":false}`} {
		now := t0
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient, c.CacheTTL, c.RefusalCacheTTL = always(body), 30*time.Second, 30*time.Second
			c.Now = func() time.Time { return now }
		})
		_, before := in.Verify(t.Context(), "tok")
		now = time.Time{}
		for _, token := range []string{"tok", "never-asked"} {
			tok, err := in.Verify(t.Context(), token)
			noSentinel(t, name+", "+token, tok, err)
		}
		now = t0
		if _, after := in.Verify(t.Context(), "tok"); errors.Is(after, oauthrs.ErrInvalidToken) != errors.Is(before, oauthrs.ErrInvalidToken) {
			t.Errorf("%s: err = %v once the clock is back, want %v", name, after, before)
		}
	}
}

// CWE-613: the same for a clock that fails while the request runs. An nbf far
// in the past would otherwise let an expired token pass.
func TestVerify_ZeroNowAfterTheAnswer(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"valid":   answer(nil),
		"expired": answer(func(a *answerJSON) { a.Exp, a.Nbf = 1, math.MinInt64 }),
	} {
		var asked atomic.Int32
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.CacheTTL, c.RefusalCacheTTL = 30*time.Second, 30*time.Second
			c.Now = func() time.Time {
				if asked.Load() == 1 {
					return time.Time{}
				}
				return t0
			}
			c.HTTPClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				asked.Add(1)
				return ok(r, body), nil
			})}
		})
		tok, err := in.Verify(t.Context(), "tok")
		noSentinel(t, name, tok, err)
		asked.Store(2)
		_, err = in.Verify(t.Context(), "tok")
		if asked.Load() != 3 {
			t.Errorf("%s: %d requests once the clock is back (%v); want a second one, for nothing was cached", name, asked.Load()-1, err)
		}
	}
}
