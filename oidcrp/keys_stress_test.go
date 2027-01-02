package oidcrp_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

// 64 sign-ins at a time against a provider that flips between healthy, failing and
// rotated keys. A key that is in every set the provider ever publishes is never refused
// for its signature, and a key it never published never signs anybody in.
// GOAUTH_STRESS is the length in seconds.
func TestKeys_UnderStress(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	length := 3
	if given := os.Getenv("GOAUTH_STRESS"); given != "" {
		var err error
		if length, err = strconv.Atoi(given); err != nil || length < 1 {
			t.Fatalf("GOAUTH_STRESS is a number of seconds, one at least: %q (%v)", given, err)
		}
	}
	w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.MetadataTTL = time.Minute }, boundsOf(500*time.Millisecond, 1<<20))
	ids := []string{providerID, "second", "third"}
	for _, id := range ids[1:] {
		w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.RedirectURI = id, callbackURI+"/"+id }))
	}

	stable, forger := w.key, newKey(t)
	var (
		mu      sync.RWMutex
		current = newKey(t)
		kid     = 1
		mode    atomic.Int32
		codes   sync.Map
	)
	w.serve("/keys", func(rw http.ResponseWriter, r *http.Request) {
		mu.RLock()
		set := keySet(publicKey(stable, `"kid":"k0"`), publicKey(current, `"kid":"r`+strconv.Itoa(kid)+`"`))
		mu.RUnlock()
		switch mode.Load() {
		case 1:
			rw.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			rw.Header().Set("Location", "/elsewhere")
			rw.WriteHeader(http.StatusFound)
		case 3:
			if _, err := rw.Write([]byte(set[:len(set)/2])); err != nil {
				return
			}
		case 4:
			<-r.Context().Done()
		default:
			if _, err := rw.Write([]byte(set)); err != nil {
				return
			}
		}
	})
	w.serve("/token", func(rw http.ResponseWriter, r *http.Request) {
		raw, ok := codes.LoadAndDelete(r.PostFormValue("code"))
		if !ok {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		body := object(map[string]string{
			"access_token": strconv.Quote(random(t)), "token_type": `"Bearer"`, "id_token": strconv.Quote(fmt.Sprint(raw)),
		}, nil)
		if _, err := rw.Write([]byte(body)); err != nil {
			return
		}
	})

	over := make(chan struct{}) // no context: the calls under way at the end are not cut
	time.AfterFunc(time.Duration(length)*time.Second, func() { close(over) })
	running := func() bool {
		select {
		case <-over:
			return false
		default:
			return true
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { // the provider and the clock
		tick := time.NewTicker(3 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-over:
				return
			case <-tick.C:
			}
			w.clock.move(time.Duration(rand.IntN(2000)) * time.Millisecond)
			switch n := rand.IntN(100); {
			case n < 3:
				mode.Store(int32(1 + rand.IntN(4)))
			case n < 15:
				mode.Store(0)
			case n < 16:
				k := newKey(t)
				mu.Lock()
				current, kid = k, kid+1
				mu.Unlock()
			}
			w.log.take()
		}
	})

	var accepted, outage, refusedRotated, refusedForged atomic.Int64
	for range 64 {
		wg.Go(func() {
			for running() {
				id := ids[rand.IntN(len(ids))]
				begun, err := w.tryBegin(func(r *oidcrp.BeginRequest) { r.ProviderID = id })
				if err != nil {
					outage.Add(1)
					continue
				}
				u, err := url.Parse(begun.RedirectURL)
				if err != nil {
					t.Error(err)
					return
				}
				who := rand.IntN(3)
				var k *ecdsa.PrivateKey
				var header string
				switch who {
				case 0:
					k, header = stable, []string{`{"alg":"ES256","kid":"k0"}`, unnamed}[rand.IntN(2)]
				case 1:
					mu.RLock()
					k, header = current, `{"alg":"ES256","kid":"r`+strconv.Itoa(kid)+`"}`
					mu.RUnlock()
				default:
					k, header = forger, []string{`{"alg":"ES256","kid":"k0"}`, unnamed, `{"alg":"ES256","kid":"nobody"}`}[rand.IntN(3)]
				}
				code := random(t)
				codes.Store(code, signES256(t, k, header, w.claims(u.Query().Get("nonce"), nil)))
				call, cancel := context.WithCancel(t.Context())
				if rand.IntN(5) == 0 {
					go cancel()
				}
				r := back(t, url.Values{"state": {u.Query().Get("state")}, "code": {code}}.Encode(), begun.Binding)
				_, err = w.client.Complete(call, w.flows, w.catalog, oidcrp.Callback{Request: r, Route: id}, w.clock.read())
				cancel()
				signature := err != nil && errors.Is(err, oidcrp.ErrInvalidCallback) &&
					(strings.Contains(err.Error(), "signature") || strings.Contains(err.Error(), "keys fit"))
				switch {
				case err == nil && who == 2:
					t.Error("a forged token signed somebody in")
				case err == nil:
					accepted.Add(1)
				case signature && who == 0:
					t.Errorf("a token of a key that is always published was refused: %v", err)
				case signature && who == 1:
					refusedRotated.Add(1)
				case signature:
					refusedForged.Add(1)
				default:
					outage.Add(1)
				}
			}
		})
	}
	wg.Wait()
	count, weight := w.client.Held()
	t.Logf("accepted %d, no answer %d, rotated key refused (floor) %d, forged refused %d, key reads %d, held %d/%d",
		accepted.Load(), outage.Load(), refusedRotated.Load(), refusedForged.Load(), w.seen("/keys"), count, weight)
	if accepted.Load() == 0 || refusedForged.Load() == 0 {
		t.Errorf("the run proves nothing: %d sign-ins accepted and %d forged ones refused", accepted.Load(), refusedForged.Load())
	}
}
