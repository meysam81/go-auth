//go:build interop

// Package interop_test runs hydra, oauthrs and oidcrp against a real Ory Hydra. The
// tests are behind the build tag interop and never skip: without a server they
// fail. docs/ci.md says how to start one.
package interop_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// server is where one Hydra answers: its admin API and its public port, each
// without a final slash.
type server struct{ admin, public string }

// adminURL and publicURL are the two addresses of the server that nearly every
// test talks to. Its challenges outlive the run, so that no result depends on how
// fast a flow goes. Its issuer is configured as publicURL plus "/", and is never
// read from a token.
var adminURL, publicURL string

// expiring is a second server, for the tests of expiry alone: there a challenge
// is refused once it is older than loginConsentTTL.
var expiring server

func TestMain(m *testing.M) {
	for name, to := range map[string]*string{
		"GOAUTH_TEST_HYDRA_ADMIN_URL": &adminURL, "GOAUTH_TEST_HYDRA_PUBLIC_URL": &publicURL,
		"GOAUTH_TEST_HYDRA_EXPIRING_ADMIN_URL": &expiring.admin, "GOAUTH_TEST_HYDRA_EXPIRING_PUBLIC_URL": &expiring.public,
	} {
		if *to = strings.TrimSuffix(os.Getenv(name), "/"); *to == "" {
			fmt.Fprintf(os.Stderr, "interop: set %s to a running Ory Hydra (docs/ci.md)\n", name)
			os.Exit(1)
		}
	}
	for _, base := range []string{adminURL, expiring.admin} {
		if err := awaitReady(base, 60*time.Second); err != nil {
			fmt.Fprintf(os.Stderr, "interop: Hydra at %s is not ready: %v\n", base, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func awaitReady(base string, limit time.Duration) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	for deadline := time.Now().Add(limit); ; time.Sleep(250 * time.Millisecond) {
		status, _, err := exchange(context.Background(), client, http.MethodGet, base+"/health/ready", "", "")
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

// own is a client with a transport no other caller shares. Its Timeout only ends
// a run that hangs: it also covers the wait for the requests of other tests.
func own(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 5 * time.Minute, Transport: serial{tr}}
}

// Hydra v26.2.0 gives up on a request whose body has not come after 5 seconds
// and on an answer it has not sent after 10 (measured). On a busy machine that
// ends a call about a record of megabytes, which says nothing about what the
// server would have answered: such a call is made again, at most cutLimit times
// in all.
const cutLimit = 20

// whole reads an answer of the admin API to its end, and asks again when the
// server cut it. Only a POST, which registers a client, may not be repeated: each
// answer to a challenge has a redirect of its own, and a removal that was done
// is done.
type whole struct{ next http.RoundTripper }

func (w whole) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost {
		return w.next.RoundTrip(r)
	}
	var cut error
	for range cutLimit {
		again := r.Clone(r.Context())
		if r.GetBody != nil {
			var err error
			if again.Body, err = r.GetBody(); err != nil {
				return nil, err
			}
		}
		resp, err := w.next.RoundTrip(again)
		if err == nil {
			var b []byte
			b, err = io.ReadAll(resp.Body)
			if err = errors.Join(err, resp.Body.Close()); err == nil {
				resp.Body = io.NopCloser(bytes.NewReader(b))
				return resp, nil
			}
		}
		cut = err
		if !isCut(err) || r.Context().Err() != nil {
			break
		}
	}
	return nil, cut
}

// isCut reports whether the server ended the connection before its answer did.
func isCut(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, net.ErrClosed)
}

// patient is own for the admin API: a cut answer is no answer.
func patient(t *testing.T) *http.Client {
	t.Helper()
	c := own(t)
	c.Transport = whole{c.Transport}
	return c
}

// raw is what the server itself said, without the packages under test.
func raw(t *testing.T, method, target, body string) (status int, answer string) {
	t.Helper()
	contentType := ""
	if body != "" {
		contentType = "application/json"
	}
	status, answer, err := exchange(t.Context(), patient(t), method, target, contentType, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	return status, answer
}

// admin is a hydra.Client for the admin API at base.
func admin(t *testing.T, base string) *hydra.Client {
	t.Helper()
	c, err := hydra.New(hydra.Config{AdminURL: base, HTTPClient: patient(t)})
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
	LogoutURIs   []string `json:"post_logout_redirect_uris,omitempty"`
}

type registered struct {
	ID     string `json:"client_id"`
	Secret string `json:"-"`
}

func newClient(t *testing.T, r registration) registered {
	t.Helper()
	return newClientAt(t, adminURL, r)
}

// newClientAt is newClient at the server whose admin API is at base.
func newClientAt(t *testing.T, base string, r registration) registered {
	t.Helper()
	r.Name = "interop " + rand.Text()
	body, err := json.Marshal(r) //nolint:gosec // G117: the secret is made for this run and sent to register the client
	if err != nil {
		t.Fatal(err)
	}
	status, answer := raw(t, http.MethodPost, base+"/admin/clients", string(body))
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
	return publicClientAt(t, adminURL, audience...)
}

// publicClientAt is publicClient at the server whose admin API is at base.
func publicClientAt(t *testing.T, base string, audience ...string) registered {
	t.Helper()
	return newClientAt(t, base, registration{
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
	q, err := tryRedirected(t.Context(), browser, to)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func tryRedirected(ctx context.Context, browser *http.Client, to string) (url.Values, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, to, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := browser.Do(req)
	if err != nil {
		return nil, err
	}
	if closeErr := resp.Body.Close(); closeErr != nil {
		return nil, closeErr
	}
	loc, err := resp.Location()
	if err != nil {
		return nil, fmt.Errorf("status %d without a redirect: %w", resp.StatusCode, err)
	}
	return loc.Query(), nil
}

// follow is redirected for one parameter, which the redirect must carry.
func follow(t *testing.T, browser *http.Client, to, param string) string {
	t.Helper()
	got, err := tryFollow(t.Context(), browser, to, param)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// errExpired is an answer or a redirect that says that the flow outlasted its
// challenge.
var errExpired = errors.New("the challenge has expired")

// saysExpired is in the error_description of both, for a login and a consent
// request. The error itself, request_unauthorized, does not name the reason.
const saysExpired = "request has expired"

func tryFollow(ctx context.Context, browser *http.Client, to, param string) (string, error) {
	q, err := tryRedirected(ctx, browser, to)
	switch {
	case err != nil:
		return "", err
	case q.Get("error") == "request_unauthorized" && strings.Contains(q.Get("error_description"), saysExpired):
		return "", fmt.Errorf("%w: redirected with %v, want a %s", errExpired, q, param)
	case q.Get(param) == "":
		return "", fmt.Errorf("redirected with %v, want a %s", q, param)
	}
	return q.Get(param), nil
}

// restarted returns what attempt returns, which runs a flow from its start. When
// it fails for a reason that says how slow the machine was, and nothing about the
// server's answers, a new flow starts, at most cutLimit in all.
func restarted[T any](t *testing.T, what string, slow func(error) bool, attempt func() (T, error)) T {
	t.Helper()
	var got T
	var err error
	for range cutLimit {
		if got, err = attempt(); err == nil {
			return got
		}
		if !slow(err) {
			t.Fatalf("the flow failed: %v", err)
		}
	}
	t.Fatalf("%s in every one of %d flows, the last one: %v", what, cutLimit, err)
	return got
}

// begin starts an authorization-code flow with PKCE and returns its login
// challenge and code verifier. audience is what the client requests, "" for
// nothing.
func begin(t *testing.T, browser *http.Client, client registered, audience string) (challenge, verifier string) {
	t.Helper()
	challenge, verifier, err := tryBegin(t.Context(), publicURL, browser, client, audience, "")
	if err != nil {
		t.Fatal(err)
	}
	return challenge, verifier
}

// tryBegin is begin at the server whose public port is at base, with extra at the
// end of the request's URL.
func tryBegin(ctx context.Context, base string, browser *http.Client, client registered, audience, extra string) (challenge, verifier string, err error) {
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
	challenge, err = tryFollow(ctx, browser, base+"/oauth2/auth?"+q.Encode()+extra, "login_challenge")
	return challenge, verifier, err
}

// tokens is the token endpoint's answer.
type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func token(t *testing.T, form url.Values) tokens {
	t.Helper()
	got, err := tryToken(t, form)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func tryToken(t *testing.T, form url.Values) (tokens, error) {
	t.Helper()
	status, answer, err := exchange(t.Context(), own(t), http.MethodPost, publicURL+"/oauth2/token", "application/x-www-form-urlencoded", form.Encode())
	if err != nil {
		return tokens{}, err
	}
	var out tokens
	if json.Unmarshal([]byte(answer), &out) != nil || status != http.StatusOK || out.Access == "" {
		return tokens{}, fmt.Errorf("token endpoint: %d %s", status, answer)
	}
	return out, nil
}

func redeem(t *testing.T, client registered, code, verifier string) tokens {
	t.Helper()
	got, err := tryRedeem(t, client, code, verifier)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func tryRedeem(t *testing.T, client registered, code, verifier string) (tokens, error) {
	t.Helper()
	return tryToken(t, url.Values{"grant_type": {"authorization_code"}, "client_id": {client.ID}, "code": {code},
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
