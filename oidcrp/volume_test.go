package oidcrp_test

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

// 10,000 calls against each way a provider misbehaves: each is a fault and none a verdict
// about the sign-in, no redirect is followed, and no goroutine is left behind.
func TestDiscovery_TenThousandHostileCalls(t *testing.T) { //nolint:paralleltest // it counts the goroutines of the process
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	// Each shape is made for its own wire: a document that parses stays cached.
	shapes := map[string]func(w *wire) http.HandlerFunc{
		"never": func(*wire) http.HandlerFunc {
			return func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}
		},
		"redirect": func(*wire) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Location", "/elsewhere")
				rw.WriteHeader(http.StatusMovedPermanently)
			}
		},
		"huge": func(w *wire) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				if _, err := rw.Write([]byte(strings.Repeat(" ", 2<<20) + w.discovery(nil))); err != nil {
					return
				}
			}
		},
		"another issuer": func(w *wire) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				if _, err := rw.Write([]byte(w.discovery(map[string]string{"issuer": `"https://other.example"`}))); err != nil {
					return
				}
			}
		},
		"plain http endpoint": func(w *wire) http.HandlerFunc {
			return func(rw http.ResponseWriter, _ *http.Request) {
				if _, err := rw.Write([]byte(w.discovery(map[string]string{"end_session_endpoint": `"http://other.example/x"`}))); err != nil {
					return
				}
			}
		},
	}
	count := func() (int, uint64) {
		var m runtime.MemStats
		for range 3 {
			runtime.GC()
		}
		runtime.ReadMemStats(&m)
		return runtime.NumGoroutine(), m.HeapAlloc
	}
	for name, shape := range shapes {
		w := newWireWith(t, oidcrp.OIDC, nil, boundsOf(200*time.Millisecond, 1<<20))
		w.serve("/.well-known/openid-configuration", shape(w))
		goroutines, heap := count()
		var wg sync.WaitGroup
		for worker := range 50 {
			wg.Go(func() {
				for i := range 200 {
					ctx, cancel := context.WithCancel(t.Context())
					if (worker+i)%2 == 0 {
						go cancel()
					}
					_, err := w.client.Begin(ctx, w.flows, w.catalog,
						oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}, w.clock.read())
					cancel()
					if err == nil || errors.Is(err, oidcrp.ErrRefused) || errors.Is(err, oidcrp.ErrInvalidCallback) {
						t.Errorf("%s: %v", name, err)
						return
					}
				}
			})
		}
		wg.Wait()
		// The fetches under way end by the Timeout of the client.
		deadline := time.After(time.Minute) // it ends a test that hangs
		after, grown := count()
		for after > goroutines+10 {
			select {
			case <-deadline:
				t.Fatalf("%s: %d goroutines, %d before", name, after, goroutines)
			case <-time.After(50 * time.Millisecond):
				w.server.CloseClientConnections()
				after, grown = count()
			}
		}
		t.Logf("%s: goroutines %d to %d, heap %d to %d KiB, requests %d", name, goroutines, after, heap>>10, grown>>10,
			w.seen("/.well-known/openid-configuration"))
		if n := w.seen("/elsewhere"); n != 0 {
			t.Errorf("%s: a redirect was followed %d times", name, n)
		}
	}
}

// Requests per minute: unknown key ids make one provider ask once a minute, and each
// further provider that names the same URL once more.
func TestKeys_ReadsPerMinute(t *testing.T) { //nolint:paralleltest // it counts requests per minute
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	for _, providers := range []int{1, 20} {
		w := newWire(t, oidcrp.OIDC)
		ids := make([]string, providers)
		for i := range ids {
			ids[i] = "p" + strconv.Itoa(i)
			w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.RedirectURI = ids[i], callbackURI+"/"+ids[i] }))
		}
		stranger := newKey(t)
		perMinute := make([]int, 0, 3)
		last := 0
		for range 3 {
			for range 30 {
				for _, id := range ids {
					b := w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = id })
					w.answerWith(signES256(t, stranger, `{"alg":"ES256","kid":"`+random(t)+`"}`, w.claims(asked(t, b).Get("nonce"), nil)))
					_, err := w.finish(w.back(b), route(id))
					if !errors.Is(err, oidcrp.ErrInvalidCallback) {
						t.Fatal(err)
					}
				}
				w.clock.move(2 * time.Second)
			}
			perMinute = append(perMinute, w.seen("/keys")-last)
			last = w.seen("/keys")
		}
		t.Logf("%d providers on one URL, %d sign-ins a minute: key reads per minute %v", providers, 30*providers, perMinute)
		for _, n := range perMinute {
			if n > providers+1 {
				t.Errorf("%d reads in a minute for %d providers", n, providers)
			}
		}
	}
}
