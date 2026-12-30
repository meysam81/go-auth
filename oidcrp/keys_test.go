package oidcrp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const unnamed = `{"alg":"ES256"}`

// signedBy runs a flow whose token k signed under this header.
func (w *wire) signedBy(k *ecdsa.PrivateKey, header string) (oidcrp.Result, error) {
	w.t.Helper()
	return w.present(func(nonce string) string { return signES256(w.t, k, header, w.claims(nonce, nil)) })
}

// RFC 7517 sections 4.2 and 4.5.
func TestKeys_Selection(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile, "microsoft": oidcrptest.MicrosoftProfile,
	}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.OmitKeyID() // the second published key signs
		res, err := r.complete()
		r.accepted(t, res, err)
		if n := received(r.idp, "/keys"); n != 1 {
			t.Errorf("the key set was read %d times", n)
		}
		r.idp.Arm(oidcrptest.RotatedKeys)
		res, err = r.complete()
		r.accepted(t, res, err)
		r.idp.Arm(oidcrptest.EncryptionKey)
		r.log.take()
		b := r.begin()
		request := r.visit(b)
		r.log.take()
		res, err = r.finish(request)
		r.invalid(t, res, err, audit.ReasonSignature)
	})

	// Without a kid, a rotation costs one refetch.
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signedBy(w.key, unnamed)
	w.accepted(t, res, err)
	next := newKey(t)
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	res, err = w.signedBy(next, unnamed)
	w.accepted(t, res, err)
	if n := w.seen("/keys"); n != 2 {
		t.Errorf("the key set was read %d times, want 2", n)
	}
	// With the kid of a held key, a bad signature is no reason to ask again.
	w.clock.move(2 * time.Minute)
	w.log.take()
	res, err = w.signedBy(w.key, `{"alg":"ES256","kid":"k2"}`)
	w.invalid(t, res, err, audit.ReasonSignature)
	if n := w.seen("/keys"); n != 2 {
		t.Errorf("a bad signature under a held kid read the key set again: %d", n)
	}
}

func TestKeys_CacheLimits(t *testing.T) {
	t.Parallel()
	t.Run("the floor of a provider", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		stranger := newKey(t)
		try := func(want int) {
			t.Helper()
			res, err := w.signedBy(stranger, `{"alg":"ES256","kid":"unknown"}`)
			w.invalid(t, res, err, audit.ReasonSignature)
			if n := w.seen("/keys"); n != want {
				t.Errorf("the key set was read %d times, want %d", n, want)
			}
		}
		try(2) // the first read, and one refetch
		try(2)
		w.clock.move(time.Minute - time.Microsecond)
		try(2)
		w.clock.move(time.Microsecond)
		try(3)
	})
	t.Run("the age", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		for _, step := range []struct {
			after time.Duration
			reads int
		}{{0, 1}, {time.Hour - time.Microsecond, 1}, {time.Microsecond, 2}} {
			w.clock.move(step.after)
			res, err := w.signIn(nil)
			w.accepted(t, res, err)
			if n := w.seen("/keys"); n != step.reads {
				t.Errorf("after %v: the key set was read %d times, want %d", step.after, n, step.reads)
			}
			if n := w.seen(wellKnown); n != step.reads {
				t.Errorf("after %v: discovery was read %d times, want %d", step.after, n, step.reads)
			}
		}
	})
	t.Run("the 1025th URL", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		at := func(i int) string { return fmt.Sprintf("tenant-%d", i) }
		for i := range 1025 {
			path := "/" + at(i)
			w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.Issuer = at(i), w.server.URL+path }))
			w.reply(path+wellKnown, http.StatusOK, w.discovery(map[string]string{"issuer": strconv.Quote(w.server.URL + path)}))
		}
		visit := func(i, want int) {
			t.Helper()
			w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = at(i) })
			if n := w.seen("/" + at(i) + wellKnown); n != want {
				t.Errorf("document %d was read %d times, want %d", i, n, want)
			}
		}
		for i := range 1024 {
			visit(i, 1)
		}
		visit(0, 1) // in use, so 1 is the oldest
		visit(1024, 1)
		visit(0, 1)
		visit(1, 2)
	})
}

// OIDC Core section 10.1.1: begun under one key, finished under the next.
func TestKeys_RotatedInFlight(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile, "microsoft": oidcrptest.MicrosoftProfile,
	}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.complete()
		r.accepted(t, res, err)
		request := r.visit(r.begin())
		r.idp.Arm(oidcrptest.RotatedKeys)
		res, err = r.finish(request)
		r.accepted(t, res, err)
		if n := received(r.idp, "/keys"); n != 2 {
			t.Errorf("the key set was read %d times, want one refetch", n)
		}
	})
}

// Every callback in flight across a rotation signs in, and the new keys are read
// once for all of them.
func TestKeys_RotatedUnderConcurrency(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GenericOIDC)
	res, err := r.complete()
	r.accepted(t, res, err)
	r.idp.Arm(oidcrptest.RotatedKeys)
	const callers = 24
	requests := make([]*http.Request, callers)
	for i := range requests {
		requests[i] = r.visit(r.begin())
	}
	meet := newMeeting(t, callers)
	r.flows.set(func() { r.flows.meeting = meet })
	failed := make([]error, callers)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() { _, failed[i] = r.finish(requests[i]) })
	}
	wg.Wait()
	if err := errors.Join(failed...); err != nil {
		t.Error(err)
	}
	if n := received(r.idp, "/keys"); n != 2 {
		t.Errorf("the key set was read %d times, want one refetch", n)
	}
}

// A withdrawn key is trusted for MetadataTTL and no longer.
func TestKeys_WithdrawnKeyAgesOut(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{"generic": oidcrptest.GenericOIDC, "microsoft": oidcrptest.MicrosoftProfile}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.complete()
		r.accepted(t, res, err)
		r.idp.Arm(oidcrptest.WithdrawnKey)
		r.clock.move(time.Hour - time.Microsecond)
		res, err = r.complete()
		r.accepted(t, res, err)
		r.clock.move(time.Microsecond)
		request := r.visit(r.begin())
		r.log.take()
		res, err = r.finish(request)
		r.invalid(t, res, err, audit.ReasonSignature)
	})
}

// A connection that names the keys of another provider spends its own floor only.
func TestKeys_RefetchFloorSharedURL(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	const path = "/hostile"
	w.reply(path+wellKnown, http.StatusOK, w.discovery(map[string]string{"issuer": strconv.Quote(w.server.URL + path)}))
	w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) {
		chosen(p)
		p.ID, p.Issuer, p.RedirectURI = "hostile", w.server.URL+path, callbackURI+"/hostile"
	}))
	res, err := w.signIn(nil)
	w.accepted(t, res, err)

	hostile := func() {
		t.Helper()
		b := w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = "hostile" })
		w.answerWith(signES256(t, newKey(t), `{"alg":"ES256","kid":"unknown"}`, w.claims(asked(t, b).Get("nonce"), nil)))
		w.log.take()
		_, refusal := w.finish(w.back(b), route("hostile"))
		w.invalid(t, oidcrp.Result{}, refusal, audit.ReasonSignature)
	}
	hostile()
	hostile()
	if n := w.seen("/keys"); n != 2 {
		t.Fatalf("the key set was read %d times, want 2", n)
	}
	// The honest provider rotates in the same minute, and still finds its key.
	next := newKey(t)
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.accepted(t, res, err)

	// A refetch that failed counts too.
	w = newWire(t, oidcrp.OIDC)
	res, err = w.signIn(nil)
	w.accepted(t, res, err)
	w.reply("/keys", http.StatusServiceUnavailable, "")
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.broken(t, res, err)
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"unknown"}`)
	w.broken(t, res, err) // the floor is closed, and what the provider publishes is not known
	if n := w.seen("/keys"); n != 2 {
		t.Errorf("the key set was asked for %d times, want 2", n)
	}
	// And the keys that are held still work.
	res, err = w.signIn(nil)
	w.accepted(t, res, err)
}

// A set fetched while the clock was a year ahead is not kept for a year.
func TestKeys_ClockSteppedBack(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	const year = 365 * 24 * time.Hour
	w.clock.move(year)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	w.clock.move(-year)
	w.reply("/keys", http.StatusOK, keySet(publicKey(newKey(t), `"kid":"k2"`))) // k1 was withdrawn
	res, err = w.signIn(nil)
	w.invalid(t, res, err, audit.ReasonSignature)
}
