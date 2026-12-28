package oidcrp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	"github.com/meysam81/go-auth/v2/oidcrp"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
	_ "github.com/meysam81/go-auth/v2/webauthn"
)

// storeAnswers are what some method of a store may say about a record.
var storeAnswers = []error{store.ErrNotFound, store.ErrDuplicate}

// carried are the errors a dependency must not smuggle in: every sentinel, and the typed
// error of this package, which stands for one and holds the data of another flow.
func carried() []error {
	return append(verdicts.All(), &oidcrp.ProviderError{Code: "access_denied", AppData: []byte("of another flow")})
}

// faultsWith are the errors in which a dependency can carry sentinel: alone, or together
// with an answer that one of its methods may give.
func faultsWith(sentinel error) []error {
	out := []error{sentinel, fmt.Errorf("a store: %w", sentinel)}
	for _, answer := range storeAnswers {
		if answer != sentinel { //nolint:errorlint // the identity of the sentinel
			out = append(out, errors.Join(answer, sentinel), errors.Join(sentinel, answer), fmt.Errorf("a store: %w", errors.Join(answer, sentinel)))
		}
	}
	return out
}

// requireOnly requires an error that matches the sentinels of want and no other, and that
// names no provider error.
func requireOnly(t testing.TB, what string, err error, want ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error", what)
	}
	for _, s := range append(verdicts.All(), store.ErrNotFound) {
		if errors.Is(err, s) != slices.Contains(want, s) {
			t.Fatalf("%s: error %q matches %q: %v", what, err, s, errors.Is(err, s))
		}
	}
	if pe, ok := errors.AsType[*oidcrp.ProviderError](err); ok {
		t.Fatalf("%s: the error names an answer of the provider that nobody got: %+v", what, pe)
	}
}

// step is one call of a dependency that can fail.
type step struct {
	name string
	run  func(w *wire, fail func()) error // calls fail when the dependency is to fail from then on
}

// afterBegin runs one flow that fails between its legs.
func afterBegin(w *wire, fail func()) error {
	request := w.back(w.begin())
	fail()
	res, err := w.finish(request)
	if !zero(res) {
		w.t.Errorf("a callback that failed returned %+v", res)
	}
	return err
}

func atBegin(w *wire, fail func()) error {
	fail()
	b, err := w.tryBegin()
	if b.RedirectURL != "" || b.Binding != nil {
		w.t.Errorf("a Begin that failed returned %+v", b)
	}
	return err
}

// The attack: a store or a resolver, or what it is built on, fails with an error that
// carries a sentinel of any package, and the outage reads as an answer: a sign-in that was
// refused, a flow that does not exist, a provider that said no (CWE-755). The table is
// made from the list of all sentinels: a new one is in it without an edit.
func TestStoreError_CarryingAnyOtherSentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	w.prepare(w.honest(nil), "", nil)
	done, err := w.whole()
	w.accepted(t, done, err)
	code, browser := handed(t, w, nil)
	w.prepare(w.honest(nil), "", nil)

	for _, s := range []struct {
		step
		fails func(error)
	}{
		{step{"Begin, Resolve", atBegin}, w.catalog.fail},
		{step{"Begin, Put", atBegin}, w.fails("put")},
		{step{"Complete, Take", afterBegin}, w.fails("take")},
		{step{"Complete, Resolve", afterBegin}, w.catalog.fail},
		{step{"Handoff, Put", func(w *wire, fail func()) error {
			fail()
			given, err := w.client.Handoff(t.Context(), w.flows, done, nil, w.clock.read())
			if !given.IsZero() {
				t.Error("a hand-off that was not stored has a code")
			}
			return err
		}}, w.fails("put")},
		{step{"Redeem, Take", func(w *wire, fail func()) error {
			fail()
			payload, cleared, err := w.redeem(code, browser)
			if payload != nil || cleared != nil {
				t.Errorf("a hand-off that was not taken returned %q, %v", payload, cleared)
			}
			return err
		}}, w.fails("take")},
	} {
		for _, sentinel := range carried() {
			for _, fault := range faultsWith(sentinel) {
				what := fmt.Sprintf("%s answers %q", s.name, fault)
				w.log.take()
				err := s.run(w, func() { s.fails(fault) })
				s.fails(nil)
				requireOnly(t, what, err)
				if !strings.Contains(err.Error(), fault.Error()) {
					t.Fatalf("%s: error = %v, want one that says so", what, err)
				}
				for _, e := range w.log.take() {
					if e.Refusal() {
						t.Fatalf("%s: a refusal was recorded: %+v", what, e)
					}
				}
			}
		}
	}
}

// fails makes a method of the store answer with an error, or as it is with nil.
func (w *wire) fails(method string) func(error) {
	return func(err error) { w.flows.set(func() { w.flows.failing[method] = err }) }
}

// The attack: the sink of the events fails with an error that carries a sentinel. A grant
// is then a lost event and nothing else, and a refusal keeps its own sentinel alone
// beside it (CWE-755, CWE-778).
func TestLog_FailureCarryingASentinelIsALostEvent_CWE755(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	w.prepare(w.honest(nil), "", nil)
	for _, sentinel := range carried() {
		for _, fault := range faultsWith(sentinel) {
			for name, tc := range map[string]struct {
				run  func(*wire, func()) error
				want error
			}{
				"Begin": {atBegin, nil}, "Complete": {afterBegin, nil},
				"a refused Begin": {func(w *wire, fail func()) error {
					fail()
					_, err := w.tryBegin(func(r *oidcrp.BeginRequest) { r.Intent = 0 })
					return err
				}, oidcrp.ErrRefused},
				"a refused Complete": {func(w *wire, fail func()) error { fail(); _, err := w.finish(nil); return err }, oidcrp.ErrInvalidCallback},
				"a refused Redeem": {func(w *wire, fail func()) error {
					fail()
					_, _, err := w.redeem(keyring.Secret{}, back(t, ""))
					return err
				}, oidcrp.ErrInvalidCallback},
			} {
				err := tc.run(w, func() { w.log.fail(fault) })
				w.log.fail(nil)
				requireOnly(t, fmt.Sprintf("%s, the sink answers %q", name, fault), err, audit.ErrNotRecorded, tc.want)
			}
		}
	}
}

// A group of requests that share a context ends all of them when one is refused. The cause
// of the context is then the answer of another request, on every fetch.
func TestFetch_CauseOfTheContextIsNoAnswer_CWE755(t *testing.T) {
	t.Parallel()
	for _, f := range fetches {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			for _, sentinel := range carried() {
				w := newWire(t, f.protocol)
				w.prepare(w.honest(nil), "", nil)
				ctx, cancel := context.WithCancelCause(t.Context())
				over := make(chan struct{})
				w.serve(f.path, func(http.ResponseWriter, *http.Request) {
					cancel(sentinel)
					<-over
				})
				b, err := w.client.Begin(ctx, w.flows, w.catalog, oidcrp.BeginRequest{
					ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn,
				}, start)
				if err == nil {
					_, err = w.client.Complete(ctx, w.flows, w.catalog, oidcrp.Callback{Request: w.back(b), Route: providerID}, start)
				}
				close(over)
				cancel(nil)
				requireOnly(t, fmt.Sprintf("the context ends with %q", sentinel), err)
				if w.seen(f.path) != 1 {
					t.Fatalf("the fetch was made %d times: the context did not end in it (%v)", w.seen(f.path), err)
				}
			}
		})
	}
}

// The other side of the tables: the refusal of a dial keeps its sentinel, which serves logs
// and the choice whether to retry, and no other one is with it.
func TestPrivateIssuer_BlockedAddressIsTheOneSentinel(t *testing.T) {
	t.Parallel()
	h, err := httpx.New(boundsOf(30e9, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	c := newCore(t, h, nil)
	c.add(filled(t, oidcrp.GenericOIDC("https://127.0.0.1")))
	_, err = c.tryBegin()
	requireOnly(t, "a provider at a private address", err, httpx.ErrBlockedAddress)
}

// shaped is an outage whose As hands out a verdict. Its Is matches nothing.
type shaped struct{}

func (shaped) Error() string { return "the store is down" }

func (shaped) As(target any) bool {
	denied, ok := target.(**oidcrp.ProviderError)
	if ok {
		*denied = &oidcrp.ProviderError{Code: "access_denied"}
	}
	return ok
}

// CWE-755: an outage is no answer of the provider, whatever its As says, neither in what is
// recorded nor to the caller.
func TestStoreError_ShapedByAsIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	w.prepare(w.honest(nil), "", nil)
	done, err := w.whole()
	w.accepted(t, done, err)
	code, browser := handed(t, w, nil)
	w.prepare(w.honest(nil), "", nil)
	for name, tc := range map[string]struct {
		run   func(*wire, func()) error
		fails func(error)
	}{
		"Begin, Resolve": {atBegin, w.catalog.fail}, "Begin, Put": {atBegin, w.fails("put")},
		"Complete, Take": {afterBegin, w.fails("take")}, "Complete, Resolve": {afterBegin, w.catalog.fail},
		"Handoff, Put": {func(w *wire, fail func()) error {
			fail()
			_, failed := w.client.Handoff(t.Context(), w.flows, done, nil, w.clock.read())
			return failed
		}, w.fails("put")},
		"Redeem, Take": {func(w *wire, fail func()) error { fail(); _, _, failed := w.redeem(code, browser); return failed }, w.fails("take")},
	} {
		w.log.take()
		err = tc.run(w, func() { tc.fails(shaped{}) })
		tc.fails(nil)
		requireOnly(t, name, err)
		if !strings.Contains(err.Error(), shaped{}.Error()) {
			t.Errorf("%s: %v does not say what failed", name, err)
		}
		for _, e := range w.log.take() {
			if e.Refusal() {
				t.Errorf("%s: a refusal was recorded: %+v", name, e)
			}
		}
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	b := w.begin()
	w.serve("/token", func(http.ResponseWriter, *http.Request) { cancel(shaped{}) })
	_, err = w.client.Complete(ctx, w.flows, w.catalog, oidcrp.Callback{Request: w.back(b), Route: providerID}, start)
	requireOnly(t, "the cause of the context", err)
}
