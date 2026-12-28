package oidcrp_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

var errFault = errors.New("the dependency is down")

// CWE-754: whatever fails, nothing is granted and nobody is blamed for it.
func TestFault_EveryDependency(t *testing.T) {
	t.Parallel()
	down := func(w *wire, path string) { w.reply(path, http.StatusBadGateway, `{}`) }
	type fault struct {
		name   string
		inBoth bool // also in the OAuth 2.0 profile
		cause  func(*wire)
	}
	begins := []fault{
		{"resolver", true, func(w *wire) { w.catalog.fail(errFault) }},
		{"discovery", false, func(w *wire) { down(w, wellKnown) }},
		{"put", true, func(w *wire) { w.flows.failing["put"] = errFault }},
		{"event", true, func(w *wire) { w.log.fail(errFault) }},
	}
	completes := []fault{
		{"take", true, func(w *wire) { w.flows.failing["take"] = errFault }},
		{"resolver", true, func(w *wire) { w.catalog.fail(errFault) }},
		{"discovery", false, func(w *wire) { down(w, wellKnown); w.clock.move(6 * time.Minute) }},
		{"token", true, func(w *wire) { down(w, "/token") }},
		{"keys", false, func(w *wire) { down(w, "/keys") }},
		{"event", true, func(w *wire) { w.log.fail(errFault) }},
	}
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		fresh := func() *wire {
			w := newWireWith(t, protocol, func(c *oidcrp.Config) { c.MetadataTTL = 5 * time.Minute }, boundsOf(0, 0))
			w.prepare(w.honest(nil), "", nil)
			return w
		}
		for _, f := range begins {
			if protocol == oidcrp.OAuth2 && !f.inBoth {
				continue
			}
			t.Log("Begin:", f.name)
			w := fresh()
			f.cause(w)
			b, err := w.tryBegin()
			w.broken(t, oidcrp.Result{}, err)
			if b.RedirectURL != "" || b.Binding != nil {
				t.Errorf("a Begin that failed returned %+v", b)
			}
		}
		all := completes
		if protocol == oidcrp.OAuth2 {
			all = append([]fault{
				{"user", true, func(w *wire) { down(w, "/user") }}, {"emails", true, func(w *wire) { down(w, "/emails") }},
			}, completes...)
		}
		for _, f := range all {
			if protocol == oidcrp.OAuth2 && !f.inBoth {
				continue
			}
			t.Log("Complete:", f.name)
			w := fresh()
			request := w.back(w.begin())
			f.cause(w)
			res, err := w.finish(request)
			w.broken(t, res, err)
		}

		w := fresh()
		res, err := w.whole()
		w.accepted(t, res, err)
		w.flows.failing["put"] = errFault
		code, err := w.client.Handoff(t.Context(), w.flows, res, nil, w.clock.read())
		w.broken(t, oidcrp.Result{}, err)
		if !code.IsZero() || !errors.Is(err, errFault) {
			t.Errorf("a hand-off that was not stored: %v", err)
		}
		delete(w.flows.failing, "put")
		b := w.begin()
		request := w.back(b)
		if res, err = w.finish(request); err != nil {
			t.Fatal(err)
		}
		if code, err = w.client.Handoff(t.Context(), w.flows, res, nil, w.clock.read()); err != nil {
			t.Fatal(err)
		}
		w.flows.failing["take"] = errFault
		got, cleared, err := w.redeem(code, request)
		w.broken(t, oidcrp.Result{}, err)
		if got != nil || cleared != nil {
			t.Errorf("a hand-off that was not taken returned %q, %v", got, cleared)
		}
	})

	w := newWire(t, oidcrp.OIDC)
	down(w, wellKnown)
	to, err := w.client.LogoutURL(t.Context(), w.catalog.held[providerID], keyring.Secret{}, callbackURI, start)
	w.broken(t, oidcrp.Result{}, err)
	if to != "" {
		t.Errorf("a logout without a document goes to %s", to)
	}

	// An error of the application that wraps one of our sentinels is still no
	// refusal.
	for _, sentinel := range []error{oidcrp.ErrRefused, oidcrp.ErrInvalidCallback, oidcrp.ErrNoEndSession} {
		w = newWire(t, oidcrp.OIDC)
		w.catalog.fail(errors.Join(errFault, sentinel))
		_, err = w.tryBegin()
		w.broken(t, oidcrp.Result{}, err)
		if !strings.Contains(err.Error(), errFault.Error()) {
			t.Errorf("the cause is lost: %v", err)
		}
	}

	// A caller that gives up while a document is on its way.
	w = newWire(t, oidcrp.OIDC)
	ctx, cancel := context.WithCancel(t.Context())
	over := make(chan struct{})
	t.Cleanup(func() { close(over) })
	w.serve(wellKnown, func(http.ResponseWriter, *http.Request) { cancel(); <-over })
	req := oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}
	_, err = w.client.Begin(ctx, w.flows, w.catalog, req, start)
	w.broken(t, oidcrp.Result{}, err)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that gave up: %v", err)
	}
}

// A store that breaks its contract is a fault, never a pass and never the fault
// of the browser.
func TestFault_StoreAnswers(t *testing.T) {
	t.Parallel()
	edit := func(change func(*store.Flow)) func(store.Flow, error) (store.Flow, error) {
		return func(f store.Flow, err error) (store.Flow, error) { change(&f); return f, err }
	}
	answers := map[string]func(store.Flow, error) (store.Flow, error){
		"a zero flow":   func(store.Flow, error) (store.Flow, error) { return store.Flow{}, nil },
		"another kind":  edit(func(f *store.Flow) { f.Kind += "2" }),
		"expired":       edit(func(f *store.Flow) { f.ExpiresAt = start }),
		"ErrDuplicate":  func(store.Flow, error) (store.Flow, error) { return store.Flow{}, store.ErrDuplicate },
		"another fault": func(f store.Flow, _ error) (store.Flow, error) { return f, errFault },
	}
	flows := map[string]func(store.Flow, error) (store.Flow, error){
		"no payload":   edit(func(f *store.Flow) { f.Payload = nil }),
		"half of it":   edit(func(f *store.Flow) { f.Payload = f.Payload[:len(f.Payload)/2] }),
		"a null nonce": edit(func(f *store.Flow) { f.Payload = replaced(t, f.Payload, `"nonce":"`, `"nonce":null,"x":"`) }),
		"an empty nonce": edit(func(f *store.Flow) {
			head, tail, _ := strings.Cut(string(f.Payload), `"nonce":"`)
			f.Payload = []byte(head + `"nonce":"` + tail[43:])
		}),
		"no nonce": edit(func(f *store.Flow) { f.Payload = replaced(t, f.Payload, `"nonce"`, `"x"`) }),
	}
	for name, answer := range answers {
		flows[name] = answer
	}
	w := newWire(t, oidcrp.OIDC)
	for name, answer := range flows {
		t.Log(name)
		w.flows.set(func() { w.flows.answer = nil })
		request := w.back(w.begin())
		w.flows.set(func() { w.flows.answer = answer })
		res, err := w.finish(request)
		w.broken(t, res, err)
	}
	if w.seen("/token") != 0 {
		t.Error("a code was exchanged for a broken flow")
	}
	for name, answer := range answers {
		t.Log("hand-off:", name)
		w.flows.set(func() { w.flows.answer = nil })
		code, request := handed(t, w, nil)
		w.flows.set(func() { w.flows.answer = answer })
		_, _, err := w.redeem(code, request)
		w.broken(t, oidcrp.Result{}, err)
	}

	w = newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	w.flows.failing["put"] = store.ErrDuplicate
	_, err = w.tryBegin()
	w.broken(t, oidcrp.Result{}, err)
	_, err = w.client.Handoff(t.Context(), w.flows, res, nil, start)
	w.broken(t, oidcrp.Result{}, err)
}

func replaced(t *testing.T, b []byte, from, to string) []byte {
	t.Helper()
	out := strings.Replace(string(b), from, to, 1)
	if out == string(b) {
		t.Errorf("the record holds no %s", from)
	}
	return []byte(out)
}

// A clock that stepped back between the legs.
func TestClock_BackwardsBetweenTheLegs(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		for back, ok := range map[time.Duration]bool{30 * time.Second: true, time.Minute: true, 2 * time.Minute: false, time.Hour: false} {
			r := newRig(t, p)
			b := r.begin()
			r.clock.move(-back)
			request := r.visit(b)
			r.log.take()
			res, err := r.finish(request)
			if ok || p == oidcrptest.GitHubProfile { // no signed instant to compare with
				r.accepted(t, res, err)
			} else {
				r.invalid(t, res, err, "claims")
			}
		}
	})
}

func TestClock_FlowExpiryBoundary(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		if f := r.flows.last().flow; f.Kind != flowKind || !f.ExpiresAt.Equal(start.Add(10*time.Minute)) {
			t.Errorf("a flow of kind %s until %v", f.Kind, f.ExpiresAt)
		}
		request := r.visit(b)
		r.clock.move(10 * time.Minute)
		r.log.take()
		res, err := r.finish(request)
		r.invalid(t, res, err, "flow")
		r.clock.move(-time.Microsecond)
		late := r.visit(r.begin()) // the first code is older than the mock's ID token lives
		res, err = r.finish(late)
		r.accepted(t, res, err)
		r.idp.SetNow(func() time.Time { return start.Add(10*time.Minute - time.Microsecond) })
		res, err = r.finish(request)
		r.accepted(t, res, err)
	})
}

// The provider writes iat after the now of Complete. One that takes longer than
// ClockSkew to answer fails closed.
func TestClock_SlowExchangeFailsClosed(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	for slow, ok := range map[time.Duration]bool{59 * time.Second: true, 60 * time.Second: true, 61 * time.Second: false} {
		b := w.begin()
		nonce := asked(t, b).Get("nonce")
		w.serve("/token", func(rw http.ResponseWriter, _ *http.Request) {
			w.clock.move(slow)
			raw := signES256(t, w.key, headerES256, w.claims(nonce, nil))
			if _, err := rw.Write([]byte(`{"id_token":"` + raw + `"}`)); err != nil {
				t.Error(err)
			}
		})
		w.log.take()
		res, err := w.finish(w.back(b))
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, "claims")
		}
	}
}
