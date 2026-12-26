package oauthrs_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

func resourceConfig() oauthrs.ResourceConfig {
	return oauthrs.ResourceConfig{
		Resource:              "https://mcp.example.test/mcp",
		AuthorizationServers:  []string{"https://auth.example.test"},
		ScopesSupported:       []string{"read", "domains:add"},
		ResourceName:          "Example",
		ResourceDocumentation: "https://example.test/docs/mcp/",
	}
}

func newResource(t *testing.T) *oauthrs.Resource {
	t.Helper()
	r, err := oauthrs.NewResource(resourceConfig())
	if err != nil {
		t.Fatalf("NewResource: %v", err)
	}
	return r
}

func TestResource_MetadataDocument(t *testing.T) {
	t.Parallel()
	r := newResource(t)
	const want = `{"resource":"https://mcp.example.test/mcp",` +
		`"authorization_servers":["https://auth.example.test"],` +
		`"scopes_supported":["read","domains:add"],"bearer_methods_supported":["header"],` +
		`"resource_name":"Example","resource_documentation":"https://example.test/docs/mcp/"}`
	doc := r.Metadata()
	if string(doc) != want {
		t.Fatalf("Metadata =\n%s\nwant\n%s", doc, want)
	}
	doc[0] = 'X'
	if string(r.Metadata()) != want {
		t.Fatal("Metadata returned the resource's own buffer")
	}
}

// RFC 9728 section 3.1: the well-known segment goes between the host and the
// path, and a lone terminating slash is dropped first.
func TestResource_MetadataURL(t *testing.T) {
	t.Parallel()
	const wk = "/.well-known/oauth-protected-resource"
	for resource, want := range map[string]string{
		"https://mcp.example.test/mcp":   "https://mcp.example.test" + wk + "/mcp",
		"https://mcp.example.test/":      "https://mcp.example.test" + wk,
		"https://mcp.example.test":       "https://mcp.example.test" + wk,
		"https://mcp.example.test:8443/": "https://mcp.example.test:8443" + wk,
		"http://localhost:8080/mcp":      "http://localhost:8080" + wk + "/mcp",
	} {
		cfg := resourceConfig()
		cfg.Resource = resource
		r, err := oauthrs.NewResource(cfg)
		if err != nil {
			t.Fatalf("NewResource(%q): %v", resource, err)
		}
		if r.MetadataURL() != want || !strings.HasSuffix(want, r.MetadataPath()) || !strings.HasPrefix(r.MetadataPath(), wk) {
			t.Errorf("%q: MetadataURL %q, MetadataPath %q; want %q", resource, r.MetadataURL(), r.MetadataPath(), want)
		}
	}
}

func TestNewResource_Refuses(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*oauthrs.ResourceConfig){
		"http resource off loopback": func(c *oauthrs.ResourceConfig) { c.Resource = "http://mcp.example.test/mcp" },
		"fragment":                   func(c *oauthrs.ResourceConfig) { c.Resource = "https://mcp.example.test/mcp#x" },
		"query":                      func(c *oauthrs.ResourceConfig) { c.Resource = "https://mcp.example.test/mcp?x=1" },
		"empty query":                func(c *oauthrs.ResourceConfig) { c.Resource += "?" },
		"empty query, root":          func(c *oauthrs.ResourceConfig) { c.Resource = "https://mcp.example.test?" },
		"empty fragment":             func(c *oauthrs.ResourceConfig) { c.Resource += "#" },
		"relative":                   func(c *oauthrs.ResourceConfig) { c.Resource = "/mcp" },
		"uppercase host":             func(c *oauthrs.ResourceConfig) { c.Resource = "https://MCP.example.test/mcp" },
		"user info":                  func(c *oauthrs.ResourceConfig) { c.Resource = "https://u@mcp.example.test/mcp" },
		"quote in the path":          func(c *oauthrs.ResourceConfig) { c.Resource = `https://mcp.example.test/m"cp` },
		"unparsable":                 func(c *oauthrs.ResourceConfig) { c.Resource = "https://mcp.example.test/%zz" },
		"no authorization server":    func(c *oauthrs.ResourceConfig) { c.AuthorizationServers = nil },
		"authorization server http":  func(c *oauthrs.ResourceConfig) { c.AuthorizationServers = []string{"http://auth.example.test"} },
		"authorization server with an empty query": func(c *oauthrs.ResourceConfig) {
			c.AuthorizationServers = []string{"https://auth.example.test", "https://auth.example.test/x?"}
		},
		"no scopes":                         func(c *oauthrs.ResourceConfig) { c.ScopesSupported = nil },
		"scope with a quote":                func(c *oauthrs.ResourceConfig) { c.ScopesSupported = []string{`re"ad`} },
		"scope with a space":                func(c *oauthrs.ResourceConfig) { c.ScopesSupported = []string{"read write"} },
		"duplicate scope":                   func(c *oauthrs.ResourceConfig) { c.ScopesSupported = []string{"read", "read"} },
		"documentation with an empty query": func(c *oauthrs.ResourceConfig) { c.ResourceDocumentation = "https://docs.example.test/?" },
		"documentation over http":           func(c *oauthrs.ResourceConfig) { c.ResourceDocumentation = "http://example.test/docs" },
	}
	for name, edit := range tests {
		cfg := resourceConfig()
		edit(&cfg)
		if _, err := oauthrs.NewResource(cfg); err == nil {
			t.Errorf("%s: NewResource accepted %+v", name, cfg)
		}
	}
}

// A development authorization server on loopback (Hydra serve --dev) is
// accepted over http, like the resource itself; nothing else is.
func TestNewResource_AcceptsLoopbackHTTPForDevelopment(t *testing.T) {
	t.Parallel()
	cfg := resourceConfig()
	cfg.Resource, cfg.AuthorizationServers = "http://127.0.0.1:8080/mcp", []string{"http://127.0.0.1:4444/"}
	if _, err := oauthrs.NewResource(cfg); err != nil {
		t.Fatalf("NewResource: %v", err)
	}
}

// RFC 6749 section 3.3 names the bytes of a scope token: %x21, %x23-5B and
// %x5D-7E. Each one is accepted and every other byte is refused.
func TestNewResource_ScopeTokenAlphabet(t *testing.T) {
	t.Parallel()
	for c := range 256 {
		want := c == 0x21 || (0x23 <= c && c <= 0x5b) || (0x5d <= c && c <= 0x7e)
		cfg := resourceConfig()
		cfg.ScopesSupported = []string{string([]byte{byte(c)})}
		if _, err := oauthrs.NewResource(cfg); (err == nil) != want {
			t.Errorf("scope byte %#02x: err = %v, want accepted %v", c, err, want)
		}
	}
}

func TestResource_WriteChallenge(t *testing.T) {
	t.Parallel()
	const prm = `resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp"`
	tests := []struct {
		name   string
		code   oauthrs.ErrorCode
		scopes []string
		status int
		header string
	}{
		{"invalid token names every supported scope", oauthrs.InvalidToken, nil, http.StatusUnauthorized,
			`Bearer error="invalid_token", ` + prm + `, scope="read domains:add"`},
		{"insufficient scope names what the call needs", oauthrs.InsufficientScope, []string{"domains:add"}, http.StatusForbidden,
			`Bearer error="insufficient_scope", ` + prm + `, scope="domains:add"`},
	}
	r := newResource(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			if err := r.WriteChallenge(w, tt.code, tt.scopes...); err != nil {
				t.Fatalf("WriteChallenge: %v", err)
			}
			if w.Code != tt.status || w.Header().Get("WWW-Authenticate") != tt.header ||
				w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() != 0 {
				t.Fatalf("got %d %q %q body %q; want %d %q", w.Code, w.Header().Get("WWW-Authenticate"),
					w.Header().Get("Cache-Control"), w.Body.String(), tt.status, tt.header)
			}
		})
	}
}

// No error_description is ever written, and a code or scope outside the
// resource's own set writes nothing at all.
func TestResource_WriteChallengeRefusesUnknownCodeOrScope(t *testing.T) {
	t.Parallel()
	r := newResource(t)
	for name, write := range map[string]func(http.ResponseWriter) error{
		"unknown code": func(w http.ResponseWriter) error { return r.WriteChallenge(w, "invalid_request") },
		"unknown scope": func(w http.ResponseWriter) error {
			return r.WriteChallenge(w, oauthrs.InsufficientScope, "offline_access")
		},
		"injection": func(w http.ResponseWriter) error {
			return r.WriteChallenge(w, oauthrs.InvalidToken, `read", error_description="x`)
		},
		"zero value code": func(w http.ResponseWriter) error { return r.WriteChallenge(w, oauthrs.NoErrorCode) },
	} {
		w := httptest.NewRecorder()
		if err := write(w); err == nil || w.Header().Get("WWW-Authenticate") != "" || w.Body.Len() != 0 {
			t.Errorf("%s: err = %v, header %q; want an error and nothing written", name, err, w.Header().Get("WWW-Authenticate"))
		}
	}
}

// A request without a bearer token gets a challenge with no error code
// (RFC 6750 section 3.1); a scope outside the resource's set writes nothing.
func TestResource_WriteAuthRequired_NoErrorCode(t *testing.T) {
	t.Parallel()
	const prm = `resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp"`
	r := newResource(t)
	for name, tt := range map[string]struct {
		scopes []string
		header string
	}{
		"every supported scope by default": {nil, `Bearer ` + prm + `, scope="read domains:add"`},
		"the scopes named":                 {[]string{"read"}, `Bearer ` + prm + `, scope="read"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			if err := r.WriteAuthRequired(w, tt.scopes...); err != nil {
				t.Fatalf("WriteAuthRequired: %v", err)
			}
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != tt.header ||
				w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() != 0 {
				t.Fatalf("got %d %q %q body %q; want 401 %q", w.Code, w.Header().Get("WWW-Authenticate"),
					w.Header().Get("Cache-Control"), w.Body.String(), tt.header)
			}
		})
	}
	for name, scopes := range map[string][]string{
		"unknown scope": {"offline_access"},
		"injection":     {`read", error="invalid_token`},
	} {
		w := httptest.NewRecorder()
		if err := r.WriteAuthRequired(w, scopes...); err == nil || w.Header().Get("WWW-Authenticate") != "" || w.Code != http.StatusOK {
			t.Errorf("%s: err = %v, header %q; want an error and nothing written", name, err, w.Header().Get("WWW-Authenticate"))
		}
	}
}

// CWE-665: a value nobody constructed answers no security question, so it fails with a
// plain error, never with a refusal, a pass or a panic, and writes nothing.
func TestZeroValuesRefuse(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]*oauthrs.Introspector{"nil": nil, "zero": {}} {
		for _, token := range []string{"tok", "not a token"} {
			tok, err := in.Verify(t.Context(), token)
			noSentinel(t, name+" Introspector, "+token, tok, err)
		}
	}
	writes := map[string]func(http.ResponseWriter) error{
		"NoErrorCode": func(w http.ResponseWriter) error { return newResource(t).WriteChallenge(w, oauthrs.NoErrorCode) },
	}
	for name, r := range map[string]*oauthrs.Resource{"nil": nil, "zero": {}} {
		writes[name+" invalid_token"] = func(w http.ResponseWriter) error { return r.WriteChallenge(w, oauthrs.InvalidToken) }
		writes[name+" insufficient_scope"] = func(w http.ResponseWriter) error { return r.WriteChallenge(w, oauthrs.InsufficientScope) }
		writes[name+" auth required"] = func(w http.ResponseWriter) error { return r.WriteAuthRequired(w) }
	}
	for name, write := range writes {
		w := &untouched{}
		if err := write(w); err == nil || errors.Is(err, oauthrs.ErrInvalidToken) {
			t.Errorf("%s: err = %v, want a plain error", name, err)
		}
		if w.wrote || len(w.header) != 0 {
			t.Errorf("%s: wrote to the response (header %v)", name, w.header)
		}
	}
}

// untouched records whether anything was written to it.
type untouched struct {
	header http.Header
	wrote  bool
}

func (u *untouched) Header() http.Header {
	if u.header == nil {
		u.header = http.Header{}
	}
	return u.header
}

func (u *untouched) Write(p []byte) (int, error) {
	u.wrote = true
	return len(p), nil
}

func (u *untouched) WriteHeader(int) { u.wrote = true }
