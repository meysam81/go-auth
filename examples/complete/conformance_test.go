//go:build conformance

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// These tests run the application against the conformance suite of the OpenID Foundation,
// which plays the provider and breaks one rule in each module. They need a suite and fail
// without one. docs/ci.md says how to start it.
const (
	suiteURL    = "COMPLETE_TEST_SUITE_URL"    // the https address the suite was told it has
	suiteBehind = "COMPLETE_TEST_SUITE_BEHIND" // where it listens, over plain HTTP
)

// suiteSubject is the one person of the suite.
const suiteSubject = "user-subject-1234531"

// What the application does with a module.
const (
	signsIn = "signs in"
	refuses = "refuses"
	faults  = "answers a fault"
	begins  = "begins" // the module is over then, and answers no browser
)

// The end of a module in the suite.
const (
	passed = "FINISHED PASSED"
	// skipped is how the suite calls a client that refuses what it may refuse.
	skipped = "FINISHED SKIPPED"
	// unasked is a module that ends only when the client asks for UserInfo. This application
	// takes the ID token and asks for nothing more, so the module waits, with every check until
	// then passed.
	unasked = "WAITING"
)

type module struct {
	app, suite string
	rounds     int // sign-ins, 0 is one
}

// The Basic RP plan. A module that a later suite adds is not here, and fails the test.
func TestConformance_BasicRP(t *testing.T) { //nolint:paralleltest // the suite has one address
	newSuite(t).run(t, "oidcc-client-basic-certification-test-plan", map[string]string{
		"client_registration": "static_client", "request_type": "plain_http_request",
	}, map[string]module{
		"oidcc-client-test":                          {app: signsIn, suite: unasked},
		"oidcc-client-test-invalid-iss":              {app: refuses, suite: passed},
		"oidcc-client-test-missing-sub":              {app: refuses, suite: passed},
		"oidcc-client-test-invalid-aud":              {app: refuses, suite: passed},
		"oidcc-client-test-missing-iat":              {app: refuses, suite: passed},
		"oidcc-client-test-kid-absent-single-jwks":   {app: signsIn, suite: unasked},
		"oidcc-client-test-kid-absent-multiple-jwks": {app: signsIn, suite: passed},
		"oidcc-client-test-idtoken-sig-rs256":        {app: signsIn, suite: unasked},
		"oidcc-client-test-idtoken-sig-none":         {app: refuses, suite: skipped},
		"oidcc-client-test-invalid-sig-rs256":        {app: refuses, suite: passed},
		"oidcc-client-test-userinfo-invalid-sub":     {app: signsIn, suite: unasked},
		"oidcc-client-test-nonce-invalid":            {app: refuses, suite: passed},
		"oidcc-client-test-scope-userinfo-claims":    {app: signsIn, suite: unasked},
		"oidcc-client-test-client-secret-basic":      {app: signsIn, suite: unasked},
	})
}

// The Config RP plan: discovery and the keys.
func TestConformance_ConfigRP(t *testing.T) { //nolint:paralleltest // as above
	newSuite(t).run(t, "oidcc-client-config-certification-test-plan", map[string]string{
		"client_registration": "static_client", "request_type": "plain_http_request", "client_auth_type": "client_secret_basic", "response_mode": "default",
	}, map[string]module{
		"oidcc-client-test-discovery-openid-config":                  {app: begins, suite: passed},
		"oidcc-client-test-discovery-jwks-uri-keys":                  {app: signsIn, suite: passed},
		"oidcc-client-test-discovery-issuer-mismatch":                {app: faults, suite: passed},
		"oidcc-client-test-idtoken-sig-none":                         {app: refuses, suite: skipped},
		"oidcc-client-test-signing-key-rotation-just-before-signing": {app: signsIn, suite: unasked},
		"oidcc-client-test-signing-key-rotation":                     {app: signsIn, suite: unasked, rounds: 2},
	})
}

// suite is a running conformance suite behind the TLS that this test puts before it.
type suite struct {
	base     string
	client   *http.Client
	outbound *httpx.Client
}

func newSuite(t *testing.T) *suite {
	t.Helper()
	base, behind := os.Getenv(suiteURL), os.Getenv(suiteBehind)
	if base == "" || behind == "" {
		t.Fatalf("set %s and %s to a conformance suite (docs/ci.md)", suiteURL, suiteBehind)
	}
	at, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	to, err := url.Parse(behind)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", at.Host)
	if err != nil {
		t.Fatalf("the address of the suite is taken: %v", err)
	}
	front := httptest.NewUnstartedServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(to)
		r.SetXForwarded()
		r.Out.Host = at.Host
		r.Out.Header.Set("X-Forwarded-Port", at.Port())
		r.Out.Header.Set("X-Ssl-Protocol", "TLSv1.3") // the suite looks for what its own proxy adds
		r.Out.Header.Set("X-Ssl-Cipher", tls.CipherSuiteName(r.In.TLS.CipherSuite))
	}})
	if err = front.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	front.Listener, front.Config.ErrorLog = ln, log.New(io.Discard, "", 0)
	front.StartTLS()
	t.Cleanup(front.Close)
	roots := x509.NewCertPool()
	roots.AddCert(front.Certificate())
	s := &suite{base: strings.TrimSuffix(base, "/"), client: front.Client()}
	s.client.Timeout = 30 * time.Second
	s.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.outbound, err = httpx.NewPinned(httpx.PinnedConfig{
		Config: httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1 << 20, RootCAs: roots}, Address: at.Host,
	})
	if err != nil {
		t.Fatal(err)
	}
	// It takes a while to start.
	for until := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		_, err = s.ask(t, http.MethodGet, "/api/runner/available", nil, nil, http.StatusOK)
		if err == nil {
			return s
		}
		if time.Now().After(until) {
			t.Fatalf("the suite does not answer: %v", err)
		}
	}
}

func (s *suite) ask(t *testing.T, method, path string, query url.Values, body []byte, want int) ([]byte, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, s.base+path+"?"+query.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(r)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(res.Body)
	err = errors.Join(err, res.Body.Close())
	if err == nil && res.StatusCode != want {
		err = fmt.Errorf("%s %s answers %d: %.300s", method, path, res.StatusCode, raw)
	}
	return raw, err
}

func call[T any](t *testing.T, s *suite, method, path string, query url.Values, body any, want int) T {
	t.Helper()
	var sent []byte
	if body != nil {
		var err error
		if sent, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := s.ask(t, method, path, query, sent, want)
	var out T
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type suiteClient struct {
	ID     string `json:"client_id"`
	Proof  string `json:"client_secret"`
	Target string `json:"redirect_uri"`
}

type suiteConfig struct {
	Alias  string      `json:"alias"`
	Client suiteClient `json:"client"`
	Wait   int         `json:"waitTimeoutSeconds"` // how long a module waits for what must not come
}

type suitePlan struct {
	ID      string `json:"id"`
	Modules []struct {
		Name    string            `json:"testModule"`
		Variant map[string]string `json:"variant"`
	} `json:"modules"`
}

type suiteRun struct {
	ID string `json:"id"`
}

type suiteState struct {
	Exposed map[string]string `json:"exposed"`
}

type suiteInfo struct {
	Status string `json:"status"`
	Result string `json:"result"`
}

type suiteLine struct {
	Result string `json:"result"`
	Text   string `json:"msg"`
	From   string `json:"src"`
}

// run drives every module of a plan, each against an application of its own.
func (s *suite) run(t *testing.T, plan string, variant map[string]string, want map[string]module) {
	t.Helper()
	cfg := suiteConfig{
		Alias:  "complete-" + strings.ToLower(rand.Text()),
		Client: suiteClient{ID: "client-" + rand.Text(), Proof: rand.Text() + rand.Text(), Target: testOrigin + callbackPath + providerID}, Wait: 3,
	}
	chosen, err := json.Marshal(variant)
	if err != nil {
		t.Fatal(err)
	}
	made := call[suitePlan](t, s, http.MethodPost, "/api/plan", url.Values{"planName": {plan}, "variant": {string(chosen)}}, cfg, http.StatusCreated)
	ran := make([]string, 0, len(made.Modules))
	for _, m := range made.Modules {
		ran = append(ran, m.Name)
		t.Run(m.Name, func(t *testing.T) {
			expected, known := want[m.Name]
			if !known {
				t.Fatal("this module is new: look at it, and say what the application must do")
			}
			with, err := json.Marshal(m.Variant)
			if err != nil {
				t.Fatal(err)
			}
			id := call[suiteRun](t, s, http.MethodPost, "/api/runner", url.Values{"test": {m.Name}, "plan": {made.ID}, "variant": {string(with)}}, nil, http.StatusCreated).ID
			s.await(t, id, "WAITING")
			issuer := call[suiteState](t, s, http.MethodGet, "/api/runner/"+id, nil, nil, http.StatusOK).Exposed["issuer"]
			if got := s.signIn(t, issuer, &cfg, &expected); got != expected.app {
				t.Errorf("the application %s, want that it %s", got, expected.app)
			}
			got := s.await(t, id, expected.suite)
			for _, line := range call[[]suiteLine](t, s, http.MethodGet, "/api/log/"+id, nil, nil, http.StatusOK) {
				if line.Result == "FAILURE" || line.Result == "WARNING" {
					t.Errorf("the suite notes %s in %s: %s", line.Result, line.From, line.Text)
				}
			}
			t.Logf("the application %s, and the suite says %s", expected.app, got)
		})
	}
	for name := range want {
		if !slices.Contains(ran, name) {
			t.Errorf("the plan has no module %s any more", name)
		}
	}
}

// await waits until a module is where it must be. One that ended elsewhere fails at once.
func (s *suite) await(t *testing.T, id, want string) string {
	t.Helper()
	for until := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		info := call[suiteInfo](t, s, http.MethodGet, "/api/info/"+id, nil, nil, http.StatusOK)
		got := info.Status
		if got == "FINISHED" || got == "INTERRUPTED" {
			got += " " + info.Result
		}
		if got == want {
			return got
		}
		if strings.Contains(got, " ") || time.Now().After(until) {
			t.Errorf("the suite says %s, want %s", got, want)
			return got
		}
	}
}

// signIn is a new application, an account that the person of the suite is linked to, and
// their sign-ins, one after another.
func (s *suite) signIn(t *testing.T, issuer string, cfg *suiteConfig, m *module) string {
	t.Helper()
	p := oidcrp.GenericOIDC(issuer)
	p.ID, p.Source, p.RedirectURI = providerID, oidcrp.Configured, cfg.Client.Target
	p.ClientID = cfg.Client.ID
	p.ClientSecret = keyring.NewSecret(cfg.Client.Proof)
	w := newWorld(t, func(o *options) {
		o.idp = &otherIDP{outbound: s.outbound, offered: []oidcrp.Provider{p}, visit: func(to string) string { return s.visit(t, to) }}
	})
	a := w.account()
	a.linked(providerID, suiteSubject)
	out := ""
	for range max(m.rounds, 1) {
		b := w.browser()
		begun := b.post("/federated/begin", providerBody{Provider: providerID})
		if begun.status == http.StatusInternalServerError {
			return faults
		}
		to := into[goTo](begun.want(http.StatusOK)).URL
		if m.app == begins {
			return begins
		}
		back := b.send(b.comeBack(to))
		switch to := back.header.Get("Location"); {
		case strings.Contains(to, "#"+backRefused+"="):
			out = refuses
		case back.status == http.StatusInternalServerError:
			t.Logf("log of the application:\n%s", w.shared.log.String())
			return faults
		default:
			b.redeem(back.told(backWithCode)).want(http.StatusOK)
			if b.me().Address != a.address {
				t.Fatal("somebody else is signed in")
			}
			out = signsIn
		}
		if (out == signsIn) != (a.sessionsLeft() > 0) {
			t.Fatalf("the application %s, with %d sessions", out, a.sessionsLeft())
		}
	}
	return out
}

func (s *suite) visit(t *testing.T, to string) string {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, to, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	if err = errors.Join(err, res.Body.Close()); err != nil || res.Header.Get("Location") == "" {
		t.Fatalf("the suite answers a browser with %d %.300s, %v", res.StatusCode, raw, err)
	}
	return res.Header.Get("Location")
}
