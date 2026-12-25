//go:build interop

// Package interop_test runs hydra and oauthrs against a real Ory Hydra. The
// tests are behind the build tag interop and never skip: without a server they
// fail. docs/ci.md says how to start one.
package interop_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/oauthrs"
)

const (
	callbackURL = "http://127.0.0.1:1/callback" // never followed
	scopeRead   = "read"
	scopeWrite  = "write"
	offline     = "offline_access"
	loginPath   = "/admin/oauth2/auth/requests/login"
	consentPath = "/admin/oauth2/auth/requests/consent"
)

// adminURL and publicURL are the server's two addresses, without a final
// slash. Its issuer is configured as publicURL plus "/", and is never read
// from a token.
var adminURL, publicURL string

func TestMain(m *testing.M) {
	adminURL = strings.TrimSuffix(os.Getenv("GOAUTH_TEST_HYDRA_ADMIN_URL"), "/")
	publicURL = strings.TrimSuffix(os.Getenv("GOAUTH_TEST_HYDRA_PUBLIC_URL"), "/")
	if adminURL == "" || publicURL == "" {
		fmt.Fprintln(os.Stderr, "interop: set GOAUTH_TEST_HYDRA_ADMIN_URL and GOAUTH_TEST_HYDRA_PUBLIC_URL to a running Ory Hydra (docs/ci.md)")
		os.Exit(1)
	}
	if err := awaitReady(60 * time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "interop: Hydra is not ready: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func awaitReady(limit time.Duration) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	for deadline := time.Now().Add(limit); ; time.Sleep(250 * time.Millisecond) {
		status, _, err := exchange(context.Background(), client, http.MethodGet, adminURL+"/health/ready", "", "")
		if err == nil && status == http.StatusOK {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("status %d, %w", status, err)
		}
	}
}

// exchange makes one request and reads its answer whole.
func exchange(ctx context.Context, client *http.Client, method, target, contentType, body string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), errors.Join(err, resp.Body.Close())
}

// serial sends one request at a time across the whole run: the
// tests run in parallel, and the server keeps its data in memory.
type serial struct{ next http.RoundTripper }

var oneRequest sync.Mutex

func (s serial) RoundTrip(r *http.Request) (*http.Response, error) {
	oneRequest.Lock()
	defer oneRequest.Unlock()
	return s.next.RoundTrip(r)
}

// own is a client with a transport no other caller shares.
func own(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 30 * time.Second, Transport: serial{tr}}
}

// raw is what the server itself said, without the packages under test.
func raw(t *testing.T, method, target, body string) (status int, answer string) {
	t.Helper()
	contentType := ""
	if body != "" {
		contentType = "application/json"
	}
	status, answer, err := exchange(t.Context(), own(t), method, target, contentType, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	return status, answer
}

// admin is a hydra.Client for the admin API at base.
func admin(t *testing.T, base string) *hydra.Client {
	t.Helper()
	c, err := hydra.New(hydra.Config{AdminURL: base, HTTPClient: own(t)})
	if err != nil {
		t.Fatalf("hydra.New: %v", err)
	}
	return c
}

// introspector asks the server about every token: both caches are off. Unless
// edit changes it, it wants an access token, no audience, and a user.
func introspector(t *testing.T, edit func(*oauthrs.IntrospectorConfig)) *oauthrs.Introspector {
	t.Helper()
	cfg := oauthrs.IntrospectorConfig{
		Endpoint:        adminURL + "/admin/oauth2/introspect",
		Issuer:          publicURL + "/",
		HTTPClient:      own(t),
		Audience:        oauthrs.AudienceCheckedByCaller(),
		Auth:            oauthrs.NoIntrospectionAuth(),
		TokenUse:        oauthrs.RequireAccessTokenUse,
		ClientTokens:    oauthrs.RefuseSubjectIsClientID,
		MaxConcurrent:   4,
		RefusalCacheTTL: oauthrs.NoRefusalCache,
		Leeway:          oauthrs.NoLeeway,
	}
	if edit != nil {
		edit(&cfg)
	}
	in, err := oauthrs.NewIntrospector(cfg)
	if err != nil {
		t.Fatalf("NewIntrospector: %v", err)
	}
	return in
}

// registration is a client as POST /admin/clients takes it.
type registration struct {
	Name         string   `json:"client_name"`
	Secret       string   `json:"client_secret,omitempty"`
	AuthMethod   string   `json:"token_endpoint_auth_method"`
	GrantTypes   []string `json:"grant_types"`
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Scope        string   `json:"scope"`
	Audience     []string `json:"audience,omitempty"` // what the client may request
}

type registered struct {
	ID     string `json:"client_id"`
	Secret string `json:"-"`
}

func newClient(t *testing.T, r registration) registered {
	t.Helper()
	r.Name = "interop " + rand.Text()
	body, err := json.Marshal(r) //nolint:gosec // G117: the secret is made for this run and sent to register the client
	if err != nil {
		t.Fatal(err)
	}
	status, answer := raw(t, http.MethodPost, adminURL+"/admin/clients", string(body))
	c := registered{Secret: r.Secret}
	if err := json.Unmarshal([]byte(answer), &c); err != nil || status != http.StatusCreated || c.ID == "" {
		t.Fatalf("register a client: %d %s (%v)", status, answer, err)
	}
	return c
}

// publicClient registers a client for the authorization-code flow that may
// request audience.
func publicClient(t *testing.T, audience ...string) registered {
	t.Helper()
	return newClient(t, registration{
		AuthMethod: "none", GrantTypes: []string{"authorization_code", "refresh_token"},
		RedirectURIs: []string{callbackURL}, Scope: scopeRead + " " + scopeWrite + " " + offline, Audience: audience,
	})
}

// newBrowser keeps cookies and follows no redirect.
func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	b := own(t)
	b.Jar = jar
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return b
}

// redirected sends the browser to one URL and returns the query of the redirect
// it is answered with.
func redirected(t *testing.T, browser *http.Client, to string) url.Values {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, to, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("status %d without a redirect: %v", resp.StatusCode, err)
	}
	return loc.Query()
}

// follow is redirected for one parameter, which the redirect must carry.
func follow(t *testing.T, browser *http.Client, to, param string) string {
	t.Helper()
	q := redirected(t, browser, to)
	if q.Get(param) == "" {
		t.Fatalf("redirected with %v, want a %s", q, param)
	}
	return q.Get(param)
}

// begin starts an authorization-code flow with PKCE and returns its login
// challenge and code verifier. audience is what the client requests, "" for
// nothing.
func begin(t *testing.T, browser *http.Client, client registered, audience string) (challenge, verifier string) {
	t.Helper()
	verifier = rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {client.ID}, "response_type": {"code"}, "redirect_uri": {callbackURL}, "state": {rand.Text()},
		"scope":          {scopeRead + " " + scopeWrite + " " + offline},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	if audience != "" {
		q.Set("audience", audience)
	}
	return follow(t, browser, publicURL+"/oauth2/auth?"+q.Encode(), "login_challenge"), verifier
}

// tokens is the token endpoint's answer.
type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func token(t *testing.T, form url.Values) tokens {
	t.Helper()
	status, answer, err := exchange(t.Context(), own(t), http.MethodPost, publicURL+"/oauth2/token", "application/x-www-form-urlencoded", form.Encode())
	if err != nil {
		t.Fatal(err)
	}
	var out tokens
	if err := json.Unmarshal([]byte(answer), &out); err != nil || status != http.StatusOK || out.Access == "" {
		t.Fatalf("token endpoint: %d %s (%v)", status, answer, err)
	}
	return out
}

func redeem(t *testing.T, client registered, code, verifier string) tokens {
	t.Helper()
	return token(t, url.Values{"grant_type": {"authorization_code"}, "client_id": {client.ID}, "code": {code},
		"redirect_uri": {callbackURL}, "code_verifier": {verifier}})
}

// grant is one finished authorization-code flow.
type grant struct {
	client, subject, consentID string
	access, refresh            string
	browser                    *http.Client // still signed in at Hydra
}

// signIn is who answers a flow and with what.
type signIn struct {
	subject   string
	requested string   // the audience the client requests
	granted   []string // the audience the application grants
}

// authorize runs a whole flow, answering it through hydra.Client.
func authorize(t *testing.T, client registered, who signIn) grant {
	t.Helper()
	c, ctx := admin(t, adminURL), t.Context()
	browser := newBrowser(t)
	login, verifier := begin(t, browser, client, who.requested)
	to, err := c.AcceptLogin(ctx, login, hydra.AcceptLogin{Subject: who.subject, Remember: true})
	if err != nil {
		t.Fatalf("AcceptLogin: %v", err)
	}
	consent := follow(t, browser, to, "consent_challenge")
	req, err := c.ConsentRequest(ctx, consent)
	if err != nil || req.Subject != who.subject || req.Client.ClientID != client.ID {
		t.Fatalf("ConsentRequest = %+v, %v", req, err)
	}
	if want := strings.Fields(who.requested); !slices.Equal(req.RequestedAudience, want) {
		t.Fatalf("RequestedAudience = %q, want %q", req.RequestedAudience, want)
	}
	to, err = c.AcceptConsent(ctx, consent, hydra.AcceptConsent{GrantScope: []string{scopeRead, offline}, GrantAudience: who.granted})
	if err != nil {
		t.Fatalf("AcceptConsent: %v", err)
	}
	got := redeem(t, client, follow(t, browser, to, "code"), verifier)
	if got.Refresh == "" {
		t.Fatal("no refresh token for a granted offline_access")
	}
	return grant{client: client.ID, subject: who.subject, consentID: req.ConsentRequestID, access: got.Access, refresh: got.Refresh, browser: browser}
}

// verify fails the test unless in accepts token.
func verify(t *testing.T, in *oauthrs.Introspector, token string) oauthrs.Token {
	t.Helper()
	got, err := in.Verify(t.Context(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return got
}

// refused fails the test unless in refuses token as invalid, not for want of
// an answer.
func refused(t *testing.T, what string, in *oauthrs.Introspector, token string) {
	t.Helper()
	if _, err := in.Verify(t.Context(), token); !errors.Is(err, oauthrs.ErrInvalidToken) {
		t.Errorf("%s: err = %v, want ErrInvalidToken", what, err)
	}
}
