//go:build interop

package interop_test

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

const goodbyeURL = "http://127.0.0.1:1/bye" // Hydra wants the origin of the redirect URI

// setting reads a variable of the third server. Without one the test fails.
func setting(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("set %s to the Ory Hydra whose issuer is https (docs/ci.md)", name)
	}
	return value
}

// relying is a relying party of the third server, which this test puts behind
// TLS: oidcrp speaks to nothing else.
type relying struct {
	t         *testing.T
	issuer    string // ends in a slash, as Hydra writes it
	admin     string
	client    *oidcrp.Client
	providers oidcrp.ProviderResolver
	provider  oidcrp.Provider
	flows     *flowtest.MemoryStore
	browser   *http.Client
}

func newRelying(t *testing.T, auth oidcrp.ClientAuth, method string) *relying {
	t.Helper()
	r := &relying{
		t: t, issuer: setting(t, "GOAUTH_TEST_HYDRA_OIDC_ISSUER"), flows: flowtest.NewMemoryStore(),
		admin: strings.TrimSuffix(setting(t, "GOAUTH_TEST_HYDRA_OIDC_ADMIN_URL"), "/"), browser: newBrowser(t),
	}
	at, err := url.Parse(r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	behind, err := url.Parse(setting(t, "GOAUTH_TEST_HYDRA_OIDC_PUBLIC_URL"))
	if err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", at.Host)
	if err != nil {
		t.Fatalf("the address of the issuer is taken: %v", err)
	}
	front := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(behind))
	if err = front.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	front.Listener, front.Config.ErrorLog = listener, log.New(io.Discard, "", 0)
	front.StartTLS()
	t.Cleanup(front.Close)
	roots := x509.NewCertPool()
	roots.AddCert(front.Certificate())
	r.browser.Transport = serial{&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	outbound, err := httpx.NewPinned(httpx.PinnedConfig{
		Config: httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1 << 20, RootCAs: roots}, Address: at.Host,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.client, err = oidcrp.New(oidcrp.Config{
		HTTP: outbound, Audit: audit.Discard(), Cookie: oidcrp.HostCookie(),
		FlowTTL: 10 * time.Minute, HandoffTTL: time.Minute, MetadataTTL: time.Hour, ClockSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	proof := rand.Text()
	body, err := json.Marshal(registration{ //nolint:gosec // G117: made for this run and sent to register the client
		Name: "interop " + rand.Text(), Secret: proof, AuthMethod: method, GrantTypes: []string{"authorization_code"},
		RedirectURIs: []string{callbackURL}, Scope: "openid", LogoutURIs: []string{goodbyeURL},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, answer := raw(t, http.MethodPost, r.admin+"/admin/clients", string(body))
	var made registered
	err = json.Unmarshal([]byte(answer), &made)
	if err != nil || status != http.StatusCreated {
		t.Fatalf("register a client: %d %s (%v)", status, answer, err)
	}
	r.provider = oidcrp.GenericOIDC(r.issuer)
	r.provider.ID, r.provider.Source, r.provider.RedirectURI = "hydra", oidcrp.Configured, callbackURL
	r.provider.ClientID, r.provider.ClientSecret, r.provider.ClientAuth = made.ID, keyring.NewSecret(proof), auth
	r.provider.Scopes = []string{"openid"}
	r.provider.ReturnTokens = true
	if r.providers, err = oidcrp.Static(r.provider); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *relying) begin() oidcrp.Begun {
	r.t.Helper()
	begun, err := r.client.Begin(r.t.Context(), r.flows, r.providers, oidcrp.BeginRequest{
		ProviderID: "hydra", Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn,
	}, time.Now())
	if err != nil {
		r.t.Fatalf("Begin: %v", err)
	}
	return begun
}

// visit takes the browser through login and to what consent decides, and returns
// the request that comes back.
func (r *relying) visit(to, subject string, binding *http.Cookie, consent func(*hydra.Client, string) (string, error)) *http.Request {
	r.t.Helper()
	c := admin(r.t, r.admin)
	next, err := c.AcceptLogin(r.t.Context(), follow(r.t, r.browser, to, "login_challenge"), hydra.AcceptLogin{Subject: subject, ACR: "urn:x", AMR: []string{"pwd"}})
	if err != nil {
		r.t.Fatalf("AcceptLogin: %v", err)
	}
	next, err = consent(c, follow(r.t, r.browser, next, "consent_challenge"))
	if err != nil {
		r.t.Fatalf("consent: %v", err)
	}
	back := httptest.NewRequest(http.MethodGet, callbackURL+"?"+redirected(r.t, r.browser, next).Encode(), http.NoBody)
	back.AddCookie(binding)
	return back
}

func (r *relying) grant(c *hydra.Client, challenge string) (string, error) {
	return c.AcceptConsent(r.t.Context(), challenge, hydra.AcceptConsent{GrantScope: []string{"openid"}})
}

func (r *relying) complete(back *http.Request) (oidcrp.Result, error) {
	return r.client.Complete(r.t.Context(), r.flows, r.providers, oidcrp.Callback{Request: back, Route: "hydra"}, time.Now())
}

// The four tests listen at the address of one issuer, so they run in turn.

func TestInterop_OIDCSignIn(t *testing.T) { //nolint:paralleltest // see above
	for method, auth := range map[string]oidcrp.ClientAuth{ //nolint:paralleltest // see above
		"client_secret_basic": oidcrp.ClientSecretBasic, "client_secret_post": oidcrp.ClientSecretPost,
	} {
		t.Run(method, func(t *testing.T) { //nolint:paralleltest // see above
			r, subject := newRelying(t, auth, method), rand.Text()
			begun := r.begin()
			back := r.visit(begun.RedirectURL, subject, begun.Binding, r.grant)
			// Measured with Hydra v26.2.0: it neither advertises nor sends iss.
			if back.URL.Query().Has("iss") {
				t.Errorf("Hydra sends iss now (%s): say so in the documents that say it does not", back.URL.Query().Get("iss"))
			}
			res, err := r.complete(back)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			v := res.Verified
			if v.Subject != subject || v.Issuer != r.issuer || v.Upstream.ACR != "urn:x" || v.AuthTime.IsZero() || v.Email != "" || res.Tokens.IDToken.IsZero() {
				t.Errorf("verified %+v", v)
			}
			if _, err = r.complete(back); !errors.Is(err, oidcrp.ErrInvalidCallback) {
				t.Errorf("a second use of the callback: %v", err)
			}
		})
	}
}

func TestInterop_OIDCDenied(t *testing.T) { //nolint:paralleltest // see above
	r := newRelying(t, oidcrp.ClientSecretBasic, "client_secret_basic")
	begun := r.begin()
	back := r.visit(begun.RedirectURL, rand.Text(), begun.Binding, func(c *hydra.Client, challenge string) (string, error) {
		return c.RejectConsent(t.Context(), challenge, hydra.Reject{Error: "access_denied", ErrorDescription: "no"})
	})
	_, err := r.complete(back)
	var denied *oidcrp.ProviderError
	if !errors.As(err, &denied) || denied.Code != "access_denied" {
		t.Errorf("a rejected consent: %v, want a *ProviderError with access_denied", err)
	}
}

func TestInterop_OIDCForeignNonce(t *testing.T) { //nolint:paralleltest // see above
	r := newRelying(t, oidcrp.ClientSecretBasic, "client_secret_basic")
	begun := r.begin()
	to, err := url.Parse(begun.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	q := to.Query()
	q.Set("nonce", rand.Text())
	to.RawQuery = q.Encode()
	res, err := r.complete(r.visit(to.String(), rand.Text(), begun.Binding, r.grant))
	if !errors.Is(err, oidcrp.ErrInvalidCallback) || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("an ID token for another nonce: %+v, %v", res.Verified, err)
	}
}

func TestInterop_OIDCLogoutURL(t *testing.T) { //nolint:paralleltest // see above
	r := newRelying(t, oidcrp.ClientSecretBasic, "client_secret_basic")
	begun := r.begin()
	res, err := r.complete(r.visit(begun.RedirectURL, rand.Text(), begun.Binding, r.grant))
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	to, err := r.client.LogoutURL(t.Context(), r.provider, res.Tokens.IDToken, goodbyeURL, time.Now())
	if err != nil {
		t.Fatalf("LogoutURL: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, to, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := r.browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	// Hydra kept no session for this browser, so it sends it on at once.
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, goodbyeURL) {
		t.Errorf("the end-session endpoint answered %d to %s", resp.StatusCode, loc)
	}
}
