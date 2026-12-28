package oidcrp_test

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

const wellKnown = "/.well-known/openid-configuration"

// OIDC Discovery sections 4.1 and 4.3.
func TestDiscovery_TrailingSlash(t *testing.T) {
	t.Parallel()
	idp := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC).Peer("slashed/", oidcrptest.GenericOIDC)
	r := &rig{core: newCore(t, idp.Client(), nil), idp: idp}
	r.adopt(idp, providerID, callbackURI, oidcrptest.GenericOIDC)
	res, err := r.complete()
	if err != nil || res.Verified.Issuer != r.catalog.held[providerID].Issuer {
		t.Errorf("an issuer that ends in a slash: %+v, %v", res.Verified, err)
	}
	if received(idp, "/slashed"+wellKnown) != 1 {
		t.Errorf("requests %+v", idp.Requests())
	}
	r = &rig{core: newCore(t, idp.Client(), nil), idp: idp}
	r.adopt(idp, providerID, callbackURI, oidcrptest.GenericOIDC, func(p *oidcrp.Provider) { p.Issuer = p.Issuer[:len(p.Issuer)-1] })
	_, err = r.tryBegin()
	r.broken(t, oidcrp.Result{}, err)
	if received(idp, "/slashed"+wellKnown) != 2 {
		t.Error("the refusal is not the comparison of the issuer")
	}
}

// Two providers share a cached document; the issuer is compared for each.
func TestDiscovery_IssuerPerProvider(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	w.begin()
	other := w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.Issuer = "other", w.server.URL+"/" })
	w.add(other)
	w.log.take()
	_, err := w.tryBegin(func(r *oidcrp.BeginRequest) { r.ProviderID = "other" })
	w.broken(t, oidcrp.Result{}, err)
	if n := w.seen(wellKnown); n != 1 {
		t.Errorf("the document was read %d times, want once: the comparison was not at the cache", n)
	}
	w.begin()
}

func TestDiscovery_IssuerMismatch(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile, "microsoft": oidcrptest.MicrosoftProfile,
	}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.Arm(oidcrptest.DiscoveryIssuerMismatch)
		_, err := r.tryBegin()
		r.broken(t, oidcrp.Result{}, err)
		if received(r.idp, wellKnown) != 1 || r.flows.calls() != 0 {
			t.Errorf("requests %+v, %d store calls", r.idp.Requests(), r.flows.calls())
		}
	})
}

// CWE-601, CWE-79: an endpoint of a tenant's document never reaches a browser
// unless it is https.
func TestDiscovery_Endpoints(t *testing.T) {
	t.Parallel()
	for _, member := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"} {
		for _, bad := range []string{"javascript:alert(document.domain)//", "http://127.0.0.1/x", "//evil.example.test", "data:text/html,x"} {
			r := newRig(t, oidcrptest.GenericOIDC)
			r.idp.SetDiscovery(member, bad)
			b, err := r.tryBegin()
			r.broken(t, oidcrp.Result{}, err)
			if b.RedirectURL != "" || r.flows.calls() != 0 {
				t.Errorf("%s = %s: %+v", member, bad, b)
			}
			to, err := r.client.LogoutURL(t.Context(), r.catalog.held[providerID], keyring.Secret{}, callbackURI, start)
			r.broken(t, oidcrp.Result{}, err)
			if to != "" {
				t.Errorf("%s = %s: logout at %s", member, bad, to)
			}
		}
	}
}

// CWE-918: the name of a provider that points into the network of the
// application.
func TestPrivateIssuer(t *testing.T) {
	t.Parallel()
	h, err := httpx.New(httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"https://127.0.0.1", "https://169.254.169.254", "https://[::1]", "https://10.0.0.1:8443"} {
		c := newCore(t, h, nil)
		p := filled(t, oidcrp.GenericOIDC(at))
		c.add(p)
		_, err := c.tryBegin()
		c.broken(t, oidcrp.Result{}, err)
		if !errors.Is(err, httpx.ErrBlockedAddress) {
			t.Errorf("%s: %v, want ErrBlockedAddress in the chain", at, err)
		}
		if _, err = c.client.LogoutURL(t.Context(), p, keyring.Secret{}, callbackURI, start); !errors.Is(err, httpx.ErrBlockedAddress) {
			t.Errorf("%s: logout: %v", at, err)
		}
	}
}

func TestDiscovery_ChangesBetweenTheLegs(t *testing.T) {
	t.Parallel()
	type after struct {
		change map[string]string
		broken bool
		reason audit.Reason
		path   string // where the code goes
	}
	for name, tc := range map[string]after{
		"another issuer":         {change: map[string]string{"issuer": `"https://evil.example.test"`}, broken: true},
		"an http token endpoint": {change: map[string]string{"token_endpoint": `"http://127.0.0.1/token"`}, broken: true}, //nolint:gosec // G101: an endpoint
		"another https endpoint": {change: map[string]string{"token_endpoint": "/token2"}, path: "/token2"},
		"iss is now advertised": {
			change: map[string]string{"authorization_response_iss_parameter_supported": "true"}, reason: audit.ReasonProvider},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.MetadataTTL = 5 * time.Minute }, boundsOf(0, 0))
			prepare := func() *http.Request {
				w.reply(wellKnown, http.StatusOK, w.discovery(nil))
				b := w.begin()
				w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
				if tc.path != "" {
					w.serve(tc.path, w.routes["/token"])
					tc.change["token_endpoint"] = strconv.Quote(w.server.URL + tc.path)
				}
				w.reply(wellKnown, http.StatusOK, w.discovery(tc.change))
				w.log.take()
				return w.back(b)
			}

			// Within its age the first document holds.
			request := prepare()
			w.clock.move(5*time.Minute - time.Microsecond)
			res, err := w.finish(request)
			w.accepted(t, res, err)
			if w.seen("/token") != 1 {
				t.Errorf("within the age: %d requests to the first token endpoint (%v)", w.seen("/token"), err)
			}

			w.clock.move(time.Hour)
			request = prepare()
			w.clock.move(5 * time.Minute)
			before := w.fetched()
			res, err = w.finish(request)
			switch {
			case tc.broken:
				w.broken(t, res, err)
			case tc.reason != "":
				w.invalid(t, res, err, tc.reason)
			}
			if tc.path == "" {
				if w.fetched() != before+1 {
					t.Errorf("%d requests after the document changed, want the document alone", w.fetched()-before)
				}
				return
			}
			w.accepted(t, res, err)
			if w.seen("/token") != 1 || w.seen(tc.path) != 1 {
				t.Errorf("the code went to the old endpoint %d times and to the new %d times", w.seen("/token"), w.seen(tc.path))
			}
		})
	}
}

// CWE-918 through claims and keys: nothing a token or a key names is fetched.
func TestFetch_OnlyThroughTheClient(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	listener := newWire(t, oidcrp.OIDC)
	trap := strconv.Quote(listener.server.URL + "/trap")
	w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1","x5u":`+trap)))
	res, err := w.signIn(map[string]string{
		"_claim_names": `{"groups":"src"}`, "_claim_sources": `{"src":{"endpoint":` + trap + `,"access_token":` + strconv.Quote(random(t)) + `}}`,
	})
	w.accepted(t, res, err)
	for _, header := range []string{
		`"jku":` + trap, `"x5u":` + trap, `"jwk":` + publicKey(listener.key, `"kid":"k1"`), `"jku":` + trap + `,"jwk":` + publicKey(listener.key, `"kid":"k1"`),
	} {
		w.log.take()
		res, err = w.present(func(nonce string) string {
			return signES256(t, listener.key, `{"alg":"ES256","kid":"k1",`+header+`}`, w.claims(nonce, nil))
		})
		w.invalid(t, res, err, audit.ReasonSignature)
	}
	if n := listener.fetched(); n != 0 {
		t.Errorf("%d requests to an address a token named", n)
	}

	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source was read: %v", err)
	}
	for _, name := range files {
		src, err := os.ReadFile(name) //nolint:gosec // G304: a file of this package
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []string{"HTTP.HTTP(", "http.DefaultClient", "oidc.NewProvider(", "oidc.NewRemoteKeySet(", "InsecureSkipSignatureCheck"} {
			if !strings.HasSuffix(name, "_test.go") && strings.Contains(string(src), call) {
				t.Errorf("%s uses %s", name, call)
			}
		}
	}
}
