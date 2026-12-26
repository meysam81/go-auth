package oauthrs_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

const plainEndpoint = "http://hydra:4445/admin/oauth2/introspect"

// validConfig is a config NewIntrospector accepts, with every choice made; its
// client sends nothing until a test calls Verify.
func validConfig(endpoint string) oauthrs.IntrospectorConfig {
	return oauthrs.IntrospectorConfig{
		Endpoint: endpoint, Issuer: issuer, HTTPClient: &http.Client{Timeout: 5 * time.Second},
		Audience: oauthrs.AudienceCheckedByCaller(), Auth: oauthrs.NoIntrospectionAuth(),
		TokenUse: oauthrs.RequireAccessTokenUse, ClientTokens: oauthrs.RefuseSubjectIsClientID,
		MaxConcurrent: 16, RefusalCacheTTL: oauthrs.NoRefusalCache, Leeway: oauthrs.NoLeeway,
		Now: func() time.Time { return t0 },
	}
}

// build edits a valid config and returns what NewIntrospector says of it.
func build(edit func(*oauthrs.IntrospectorConfig)) (*oauthrs.Introspector, error) {
	cfg := validConfig(plainEndpoint)
	if edit != nil {
		edit(&cfg)
	}
	return oauthrs.NewIntrospector(cfg)
}

// CWE-532: a construction error reaches the start-up log, so it says what an
// Endpoint must be and never quotes the one given, which may hold a secret.
func TestNewIntrospector_EndpointErrorHoldsNoSecret(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	for _, endpoint := range []string{
		"https://id:" + secret + "@auth.example.test/x", "https://id:" + secret + " value@auth.example.test/x",
		"https://id:" + secret + "/x", "https://auth.example.test/x?client_secret=" + secret,
		"https://auth.example.test/x#" + secret, "https://auth.example.test/" + secret + "%zz", secret,
	} {
		_, err := build(func(c *oauthrs.IntrospectorConfig) { c.Endpoint = endpoint })
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "Endpoint must be") {
			t.Errorf("%s: err = %v; want what an Endpoint must be, without the value", endpoint, err)
		}
	}
}

// CWE-1188: a choice left at its zero value answers a security question nobody
// asked, so construction fails and names the field.
func TestNewIntrospector_ZeroChoicesRefused(t *testing.T) {
	t.Parallel()
	if _, err := build(nil); err != nil {
		t.Fatalf("the unedited config is refused: %v", err)
	}
	tests := map[string]func(*oauthrs.IntrospectorConfig){
		"Audience":        func(c *oauthrs.IntrospectorConfig) { c.Audience = oauthrs.AudienceRule{} },
		"Auth":            func(c *oauthrs.IntrospectorConfig) { c.Auth = oauthrs.IntrospectionAuth{} },
		"TokenUse":        func(c *oauthrs.IntrospectorConfig) { c.TokenUse = oauthrs.TokenUseUnset },
		"ClientTokens":    func(c *oauthrs.IntrospectorConfig) { c.ClientTokens = oauthrs.ClientTokensUnset },
		"MaxConcurrent":   func(c *oauthrs.IntrospectorConfig) { c.MaxConcurrent = 0 },
		"RefusalCacheTTL": func(c *oauthrs.IntrospectorConfig) { c.RefusalCacheTTL = 0 },
		"Leeway":          func(c *oauthrs.IntrospectorConfig) { c.Leeway = 0 },
		// A caller written before the choices existed.
		"Audience is required": func(c *oauthrs.IntrospectorConfig) {
			*c = oauthrs.IntrospectorConfig{Endpoint: c.Endpoint, Issuer: c.Issuer, HTTPClient: c.HTTPClient,
				CacheTTL: 30 * time.Second, CacheSize: 10, Now: c.Now}
		},
	}
	for field, edit := range tests {
		in, err := build(edit)
		if in != nil || err == nil || !strings.Contains(err.Error(), field) || errors.Is(err, oauthrs.ErrInvalidToken) {
			t.Errorf("%s left unset: NewIntrospector = %v, %v; want nil and an error naming it", field, in, err)
		}
	}
}

func TestNewIntrospector_ChoiceBoundaries(t *testing.T) {
	t.Parallel()
	type config = oauthrs.IntrospectorConfig
	tests := []struct {
		name string
		edit func(*config)
		ok   bool
	}{
		{"MaxConcurrent -1", func(c *config) { c.MaxConcurrent = -1 }, false},
		{"MaxConcurrent 0", func(c *config) { c.MaxConcurrent = 0 }, false},
		{"MaxConcurrent 1", func(c *config) { c.MaxConcurrent = 1 }, true},
		{"MaxConcurrent 1024", func(c *config) { c.MaxConcurrent = 1024 }, true},
		{"MaxConcurrent 1025", func(c *config) { c.MaxConcurrent = 1025 }, false},
		{"CacheTTL -1ns", func(c *config) { c.CacheTTL = -1 }, false},
		{"CacheTTL 0", func(c *config) { c.CacheTTL = 0 }, true},
		{"CacheTTL 60s", func(c *config) { c.CacheTTL = time.Minute }, true},
		{"CacheTTL 60s+1ns", func(c *config) { c.CacheTTL = time.Minute + 1 }, false},
		{"CacheSize -1", func(c *config) { c.CacheSize = -1 }, false},
		{"CacheSize 0", func(c *config) { c.CacheSize = 0 }, true},
		{"CacheSize 1<<20", func(c *config) { c.CacheSize = 1 << 20 }, true},
		{"CacheSize 1<<20+1", func(c *config) { c.CacheSize = 1<<20 + 1 }, false},
		{"TokenUse not reported", func(c *config) { c.TokenUse = oauthrs.TokenUseNotReported }, true},
		{"TokenUse 3", func(c *config) { c.TokenUse = 3 }, false},
		{"ClientTokens accepted", func(c *config) { c.ClientTokens = oauthrs.AcceptSubjectIsClientID }, true},
		{"ClientTokens 3", func(c *config) { c.ClientTokens = 3 }, false},
		{"RequireAudience", func(c *config) { c.Audience = oauthrs.RequireAudience("https://api.example.test") }, true},
		{"RequireAudience empty", func(c *config) { c.Audience = oauthrs.RequireAudience("") }, false},
	}
	for _, tt := range tests {
		if in, err := build(tt.edit); (err == nil) != tt.ok || (in != nil) != tt.ok {
			t.Errorf("%s: NewIntrospector = %v, %v; want accepted %v", tt.name, in, err, tt.ok)
		}
	}
	for name, d := range map[string]time.Duration{"NoRefusalCache": oauthrs.NoRefusalCache, "NoLeeway": oauthrs.NoLeeway} {
		if d != -1 {
			t.Errorf("%s = %d, want -1", name, d)
		}
	}
	for d, ok := range map[time.Duration]bool{-2: false, -1: true, 0: false, 1: true, time.Minute: true, time.Minute + 1: false} {
		if _, err := build(func(c *config) { c.RefusalCacheTTL = d }); (err == nil) != ok {
			t.Errorf("RefusalCacheTTL %s: err = %v, want accepted %v", d, err, ok)
		}
		if _, err := build(func(c *config) { c.Leeway = d }); (err == nil) != ok {
			t.Errorf("Leeway %s: err = %v, want accepted %v", d, err, ok)
		}
	}
}

// Without a Now the host's clock decides, or an expired token would pass.
func TestNewIntrospector_NilNowIsTheHostClock(t *testing.T) {
	t.Parallel()
	for ahead, accepted := range map[time.Duration]bool{-time.Hour: false, time.Hour: true} {
		body := answer(func(a *answerJSON) { a.Exp = time.Now().Add(ahead).Unix() })
		if _, err := judged(t, body, func(c *oauthrs.IntrospectorConfig) { c.Now = nil }); (err == nil) != accepted {
			t.Errorf("exp %s from now: err = %v, want accepted %v", ahead, err, accepted)
		}
	}
}

// RFC 7662 section 4 and CWE-319: a client credential never travels in clear.
// Plain http stays possible on a loopback host, or with no credential on a
// network the application controls.
func TestNewIntrospector_CredentialInClear(t *testing.T) {
	t.Parallel()
	auths := map[string]oauthrs.IntrospectionAuth{
		"basic":  oauthrs.BasicIntrospectionAuth("client", rand.Text()),
		"bearer": oauthrs.BearerIntrospectionAuth(rand.Text()),
	}
	endpoints := map[string]bool{
		"https://hydra/x":                    true,
		"http://localhost:1/x":               true,
		"http://127.0.0.1:1/x":               true,
		"http://[::1]:1/x":                   true,
		"http://hydra:4445/x":                false,
		"http://localhost.example.test/x":    false,
		"http://127.0.0.1.example.test/x":    false,
		"http://127.0.0.2/x":                 false,
		"http://example.test/localhost":      false,
		"http://[::ffff:10.0.0.1]/x":         false,
		"http://localhost./x":                false,
		"HTTP://hydra:4445/x":                false,
		"http://0.0.0.0:4445/x":              false,
		"http://hydra.localhost.internal./x": false,
	}
	for endpoint, ok := range endpoints {
		for name, auth := range auths {
			_, err := build(func(c *oauthrs.IntrospectorConfig) { c.Endpoint, c.Auth = endpoint, auth })
			if (err == nil) != ok {
				t.Errorf("%s to %s: err = %v, want accepted %v", name, endpoint, err, ok)
			}
		}
		if _, err := build(func(c *oauthrs.IntrospectorConfig) { c.Endpoint = endpoint }); err != nil {
			t.Errorf("no credential to %s: %v, want accepted", endpoint, err)
		}
	}
}

// sent verifies one token with auth and returns the request's Authorization
// header values and its body.
func sent(t *testing.T, auth oauthrs.IntrospectionAuth) (authorization []string, body string) {
	t.Helper()
	endpoint, _ := hydra(t, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read: %v", err)
		}
		authorization, body = r.Header.Values("Authorization"), string(b)
		respond(http.StatusOK, answer(nil))(w, r)
	})
	in := introspector(t, endpoint, func(c *oauthrs.IntrospectorConfig) { c.Auth = auth })
	if _, err := in.Verify(t.Context(), "tok"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return authorization, body
}

// RFC 6749 section 2.3.1: the id and the secret are form-encoded before
// base64, or a colon in the id moves the boundary between the two.
func TestIntrospectionAuth_BasicFormEncoded(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	got, body := sent(t, oauthrs.BasicIntrospectionAuth("client:1", "p:a%"+secret+" s"))
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("client%3A1:p%3Aa%25"+secret+"+s")); len(got) != 1 || got[0] != want || body != "token=tok" {
		t.Fatalf("Authorization %q, body %q; want %q and only the token", got, body, want)
	}
}

func TestIntrospectionAuth_BearerAndNone(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	if got, body := sent(t, oauthrs.BearerIntrospectionAuth(secret)); len(got) != 1 || got[0] != "Bearer "+secret || body != "token=tok" {
		t.Errorf("bearer: Authorization %q, body %q", got, body)
	}
	if got, body := sent(t, oauthrs.NoIntrospectionAuth()); len(got) != 0 || body != "token=tok" {
		t.Errorf("none: Authorization %q, body %q; want no header", got, body)
	}
}

// An empty credential authenticates as nobody, and CR or LF in one splits a
// header (CWE-93). The refusal never quotes what it refused (CWE-532).
func TestNewIntrospector_CredentialRefused(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	tests := map[string]oauthrs.IntrospectionAuth{
		"empty id":     oauthrs.BasicIntrospectionAuth("", secret),
		"empty secret": oauthrs.BasicIntrospectionAuth(secret, ""),
		"empty bearer": oauthrs.BearerIntrospectionAuth(""),
	}
	for name, br := range map[string]string{"CR": "\r", "LF": "\n", "CRLF": "\r\n"} {
		tests[name+" in the id"] = oauthrs.BasicIntrospectionAuth(secret+br+"x", "s")
		tests[name+" in the secret"] = oauthrs.BasicIntrospectionAuth("id", secret+br)
		tests[name+" in the bearer"] = oauthrs.BearerIntrospectionAuth(br + secret)
	}
	for name, auth := range tests {
		in, err := build(func(c *oauthrs.IntrospectorConfig) { c.Endpoint, c.Auth = "https://hydra.test/x", auth })
		if in != nil || err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: NewIntrospector = %v, %v; want a refusal that does not quote the credential", name, in, err)
		}
	}
}

// CWE-532: no way of printing the credential, the config or the introspector
// shows it. fmt does not call String under a numeric verb, nor for an
// unexported field under any verb, so a string the struct held would print.
func TestIntrospectionAuth_Redacted(t *testing.T) {
	t.Parallel()
	id, secret, bearer := rand.Text(), rand.Text(), rand.Text()
	hidden := make([]string, 0, 10)
	hidden = append(hidden, base64.StdEncoding.EncodeToString([]byte(id+":"+secret)))
	for _, s := range []string{id, secret, bearer} {
		hidden = append(hidden, s, hex.EncodeToString([]byte(s)), base64.StdEncoding.EncodeToString([]byte(s)))
	}
	for name, auth := range map[string]oauthrs.IntrospectionAuth{
		"basic": oauthrs.BasicIntrospectionAuth(id, secret), "bearer": oauthrs.BearerIntrospectionAuth(bearer),
	} {
		cfg := validConfig("https://hydra.test/x")
		cfg.Auth = auth
		in, err := oauthrs.NewIntrospector(cfg)
		if err != nil {
			t.Fatalf("NewIntrospector: %v", err)
		}
		out := map[string]string{"String": auth.String(), "GoString": auth.GoString()}
		for _, verb := range []string{"v", "+v", "#v", "s", "q", "x", "X", "d", "t", "o"} {
			for kind, v := range map[string]any{"value": auth, "pointer": &auth, "config": cfg, "config pointer": &cfg, "introspector": in} {
				out["%"+verb+" of the "+kind] = fmt.Sprintf("%"+verb, v)
			}
		}
		js, err := json.Marshal(auth) //nolint:staticcheck // SA9005: that nothing is encoded is the point
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		out["JSON"] = string(js)
		var log strings.Builder
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "auth", auth, "config", cfg, "in", in)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "auth", auth, "config", cfg, "in", in)
		out["slog"] = log.String()
		for how, s := range out {
			for _, h := range hidden {
				if strings.Contains(strings.ToLower(s), strings.ToLower(h)) {
					t.Errorf("%s, %s shows %q: %s", name, how, h, s)
				}
			}
		}
		if out["%v of the value"] != "IntrospectionAuth(redacted)" || out["%#v of the value"] != "oauthrs.IntrospectionAuth(redacted)" {
			t.Errorf("%s prints as %q and %q", name, out["%v of the value"], out["%#v of the value"])
		}
	}
}

// CWE-20: a bare "?" is an empty query (RFC 3986 section 3.4), and Endpoint has
// none.
func TestNewIntrospector_EmptyQueryRefused(t *testing.T) {
	t.Parallel()
	for _, end := range []string{"?", "#", "?#", "/?"} {
		if _, err := build(func(c *oauthrs.IntrospectorConfig) { c.Endpoint += end }); err == nil {
			t.Errorf("accepted an Endpoint that ends in %q", end)
		}
	}
}
