package oidcrp_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

// without returns the request with these cookies and no other.
func without(r *http.Request, cookies ...*http.Cookie) *http.Request {
	out := r.Clone(r.Context())
	out.Header.Del("Cookie")
	for _, cookie := range cookies {
		out.AddCookie(cookie)
	}
	return out
}

// forged has the name of a binding cookie and a value the client made up.
func forged(t *testing.T, b oidcrp.Begun) *http.Cookie {
	t.Helper()
	return &http.Cookie{Name: b.Binding.Name, Value: random(t)} //nolint:gosec // G124: a cookie of a client
}

// RFC 6749 section 10.12, CWE-352: the finished flow of an attacker, opened in the
// browser of a victim.
func TestComplete_LoginCSRF(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p, func(p *oidcrp.Provider) { p.ExternalEntry = true })
		// Two entry flows of one provider have one cookie name, so there only the
		// value tells the victim's flow from the attacker's.
		for _, edit := range []editRequest{func(*oidcrp.BeginRequest) {}, external} {
			victim := r.begin(edit)
			attacker := r.visit(r.begin(edit))
			r.log.take()
			res, err := r.finish(without(attacker, victim.Binding))
			r.invalid(t, res, err, audit.ReasonBinding)
		}
		if exchanges(r.idp) != 0 {
			t.Error("the code of the attacker was exchanged")
		}
	})
}

// RFC 9700 section 4.7: a request without the cookie of this flow spends nothing.
func TestComplete_NoBindingMakesNoStoreCall(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b, other := r.begin(), r.begin()
		request := r.visit(b)
		renamed := *other.Binding //nolint:gosec // G124: a cookie of a client
		renamed.Name = b.Binding.Name
		r.log.take()
		before := r.flows.calls()
		bad := map[string][]*http.Cookie{
			"no cookie": nil, "a made-up cookie": {forged(t, b)}, "the cookie of another flow": {other.Binding},
			"the cookie of another flow, renamed": {&renamed},
			"the state for a cookie":              {{Name: b.Binding.Name, Value: asked(t, b).Get("state")}}, //nolint:gosec // G124: a cookie of a client
		}
		for name, cookies := range bad {
			res, err := r.finish(without(request, cookies...))
			r.invalid(t, res, err, audit.ReasonBinding)
			if r.flows.calls() != before {
				t.Fatalf("%s: the store was called", name)
			}
		}
		res, err := r.finish(request)
		r.accepted(t, res, err)

		code, err := r.client.Handoff(t.Context(), r.flows, res, []byte("payload"), r.clock.read())
		if err != nil {
			t.Fatal(err)
		}
		before = r.flows.calls()
		for name, cookies := range bad {
			_, cleared, err := r.client.Redeem(t.Context(), r.flows, code, without(request, cookies...), r.clock.read())
			r.invalid(t, oidcrp.Result{}, err, audit.ReasonBinding)
			if cleared != nil || r.flows.calls() != before {
				t.Fatalf("%s: the store was called for a hand-off", name)
			}
		}
		if got, _, err := r.client.Redeem(t.Context(), r.flows, code, request, r.clock.read()); err != nil || string(got) != "payload" {
			t.Errorf("the browser of the flow: %q, %v", got, err)
		}
	})
}

// A state posted to another ceremony of the application spends nothing.
func TestTake_OtherCeremonyLeavesFlowUsable(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		state := asked(t, b).Get("state")
		for _, kind := range []string{"webauthn.assertion.v1", handoffKind} {
			if _, err := r.flows.Take(t.Context(), state, kind, r.clock.read()); err == nil {
				t.Fatalf("kind %s took the flow", kind)
			}
		}
		request := r.visit(b)
		res, err := r.finish(request)
		r.accepted(t, res, err)

		code, err := r.client.Handoff(t.Context(), r.flows, res, []byte("payload"), r.clock.read())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.flows.Take(t.Context(), r.flows.last().id, flowKind, r.clock.read()); err == nil {
			t.Fatal("a flow Take took the hand-off")
		}
		if got, _, err := r.client.Redeem(t.Context(), r.flows, code, request, r.clock.read()); err != nil || string(got) != "payload" {
			t.Errorf("the hand-off after it: %q, %v", got, err)
		}
	})
}

// A client that names a flow of the application neither spends it nor learns of
// it. The reason tells the refusal by the grammar from the one by the cookie.
func TestFinish_ApplicationFlowIDMakesNoStoreCall(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		r.log.take()
		before := r.flows.calls()
		for _, id := range []string{store.AppFlowID("signup"), store.AppFlowID(strings.Repeat("a", 39))} {
			res, err := r.finish(back(t, "code=c&state="+url.QueryEscape(id), b.Binding))
			r.invalid(t, res, err, audit.ReasonInput)
			_, _, err = r.client.Redeem(t.Context(), r.flows, keyring.NewSecret(id+"."+random(t)), back(t, "", b.Binding), r.clock.read())
			r.invalid(t, oidcrp.Result{}, err, audit.ReasonInput)
		}
		if r.flows.calls() != before {
			t.Error("the store was called")
		}
	})
}

func TestCookies_EntryAndCap(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		opt := func(p *oidcrp.Provider) { p.ExternalEntry = true }
		r := newRig(t, p, opt)
		r.adopt(r.idp.Peer("second", p), "second", "https://app.example.test/callback/second", p, opt)
		first, again := r.begin(external), r.begin(external)
		if first.Binding.Name != again.Binding.Name || first.Binding.Value == again.Binding.Value {
			t.Errorf("two entries of one provider: %s and %s", first.Binding.Name, again.Binding.Name)
		}
		other := r.begin(external, func(q *oidcrp.BeginRequest) { q.ProviderID = "second" })
		if other.Binding.Name == first.Binding.Name {
			t.Error("two providers share an entry cookie")
		}
		if a, b := r.begin(), r.begin(); a.Binding.Name == b.Binding.Name {
			t.Error("two tabs share a cookie")
		}
		res, err := r.finish(r.visit(again))
		r.accepted(t, res, err)

		// What a page can plant is looked at up to the bound and no further.
		entry := first.Binding.Name[:strings.LastIndexByte(first.Binding.Name, '-')+1]
		entry = entry[:strings.Index(entry, "entry-")+len("entry-")]
		for planted, ok := range map[int]bool{0: true, 63: true, 64: false, 200: false} {
			b := r.begin()
			request := r.visit(b)
			crowd := make([]*http.Cookie, 0, planted+3)
			for _, name := range []string{"session", "__Host-oidcrp-0123456789abcdef"} {
				crowd = append(crowd, &http.Cookie{Name: name, Value: random(t)}) //nolint:gosec // G124: a cookie of a client
			}
			for i := range planted {
				crowd = append(crowd, &http.Cookie{Name: fmt.Sprintf("%s%016d", entry, i), Value: random(t)}) //nolint:gosec // G124: a cookie of a client
			}
			r.log.take()
			res, err := r.finish(without(request, append(crowd, b.Binding)...))
			if ok {
				r.accepted(t, res, err)
			} else {
				r.invalid(t, res, err, audit.ReasonBinding)
			}
		}
	})
}

func TestLoopback_HostRefused(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		loopback := func(c *oidcrp.Config) { c.Cookie = oidcrp.LoopbackCookie() }
		r := newRigWith(t, p, loopback)
		_, err := r.tryBegin()
		r.refused(t, oidcrp.Result{}, err, oidcrp.ErrRefused, audit.ReasonBinding)
		if r.flows.calls() != 0 {
			t.Error("a flow was written for a host that is not loopback")
		}

		const uri = "http://127.0.0.1:3000/callback"
		r = newRigWith(t, p, loopback)
		r.adopt(r.idp.Peer("local", p), providerID, uri, p)
		b := r.begin()
		request, err := r.idp.Authorize(b.RedirectURL, b.Binding)
		if err != nil {
			t.Fatal(err)
		}
		before := r.flows.calls()
		code := keyring.NewSecret(asked(t, b).Get("state") + "." + random(t))
		for _, host := range []string{"localhost.example.test", "127.0.0.1.example.test", "", "app.example.test:3000", "10.0.0.1"} {
			r.log.take()
			abroad := request.Clone(t.Context())
			abroad.Host = host
			res, err := r.finish(abroad)
			r.invalid(t, res, err, audit.ReasonBinding)
			_, _, err = r.client.Redeem(t.Context(), r.flows, code, abroad, r.clock.read())
			r.invalid(t, oidcrp.Result{}, err, audit.ReasonBinding)
		}
		if r.flows.calls() != before {
			t.Error("the store was called for another host")
		}
		for _, host := range []string{"localhost", "LocalHost:3000", "127.0.0.1:3000", "[::1]:3000", "[::1]", "::1"} {
			b := r.begin()
			request, err := r.idp.Authorize(b.RedirectURL, b.Binding)
			if err != nil {
				t.Fatal(err)
			}
			request.Host = host
			res, err := r.finish(request)
			r.accepted(t, res, err)
		}
	})
}

// A browser drops a __Host- cookie only when the clearing one repeats its
// attributes.
func TestCookies_ClearMatchesBinding(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mode  oidcrp.CookieMode
		entry bool
	}{
		"host": {mode: oidcrp.HostCookie()}, "loopback": {mode: oidcrp.LoopbackCookie()}, "entry": {mode: oidcrp.HostCookie(), entry: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const uri = "http://localhost:3000/callback"
			w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.Cookie = tc.mode }, boundsOf(0, 0),
				func(p *oidcrp.Provider) { p.RedirectURI, p.ExternalEntry = uri, true })
			begin := func() (oidcrp.Begun, *http.Request) {
				edit := func(*oidcrp.BeginRequest) {}
				if tc.entry {
					edit = external
				}
				b := w.begin(edit)
				q := asked(t, b)
				w.answerWith(signES256(t, w.key, headerES256, w.claims(q.Get("nonce"), nil)))
				request := back(t, "code=c&state="+q.Get("state"), b.Binding)
				request.Host = "localhost:3000"
				return b, request
			}
			same := func(what string, b oidcrp.Begun, cleared *http.Cookie) {
				t.Helper()
				if cleared == nil {
					t.Fatalf("%s: no cookie", what)
				}
				want := *b.Binding //nolint:gosec // G124: compared, not sent
				want.Value, want.MaxAge = "", cleared.MaxAge
				if cleared.String() != want.String() || cleared.MaxAge >= 0 || cleared.Domain != "" {
					t.Errorf("%s: %s\nwant %s with a negative Max-Age", what, cleared, &want)
				}
			}
			b, request := begin()
			res, err := w.finish(request)
			if err != nil {
				t.Fatal(err)
			}
			same("a result", b, res.Clear)
			code, err := w.client.Handoff(t.Context(), w.flows, res, nil, w.clock.read())
			if err != nil {
				t.Fatal(err)
			}
			_, cleared, err := w.client.Redeem(t.Context(), w.flows, code, request, w.clock.read())
			if err != nil {
				t.Fatal(err)
			}
			same("a hand-off", b, cleared)

			b, request = begin()
			request.URL.RawQuery = strings.Replace(request.URL.RawQuery, "code=c", "error=access_denied", 1)
			_, err = w.finish(request)
			same("a provider error", b, providerError(t, err).Clear)
		})
	}
}
