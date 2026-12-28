package oidcrp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

type editRequest = func(*oidcrp.BeginRequest)

func external(r *oidcrp.BeginRequest) { r.Intent = oidcrp.ExternalEntry }

func linking(r *oidcrp.BeginRequest) {
	r.Purpose, r.Subject, r.Session = oidcrp.Link, "subject-9", "family-9"
}

// forbidden checks that a Begin was refused and did nothing.
func forbidden(t *testing.T, w *wire, name string, reason audit.Reason, edits ...editRequest) {
	t.Helper()
	before := w.seen("/.well-known/openid-configuration")
	b, err := w.tryBegin(edits...)
	if b.RedirectURL != "" || b.Binding != nil {
		t.Errorf("%s: returned %+v", name, b)
	}
	w.refused(t, oidcrp.Result{}, err, oidcrp.ErrRefused, reason)
	if w.flows.calls() != 0 || w.seen("/.well-known/openid-configuration") != before {
		t.Errorf("%s: %d store calls, or a fetch", name, w.flows.calls())
	}
}

// CWE-352: another site can start a sign-in only where the provider opted in.
func TestBegin_CrossSiteIntent(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	forbidden(t, w, "external entry without the opt-in", audit.ReasonInput, external)
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ExternalEntry = true })
	forbidden(t, w, "link from another site", audit.ReasonInput, linking, external)
	w.catalog.edit(providerID, chosen)
	forbidden(t, w, "a chosen provider that opted in", audit.ReasonProvider, external)
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ExternalEntry = false })
	forbidden(t, w, "a chosen provider", audit.ReasonInput, external)

	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Source, p.ExternalEntry = oidcrp.Configured, true })
	w.begin()
	w.begin(external)
	w.begin(linking)
}

func TestBegin_Refusals(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	bad := map[string]editRequest{
		"no intent":              func(r *oidcrp.BeginRequest) { r.Intent = oidcrp.IntentUnset },
		"intent past the last":   func(r *oidcrp.BeginRequest) { r.Intent = oidcrp.ExternalEntry + 1 },
		"no purpose":             func(r *oidcrp.BeginRequest) { r.Purpose = oidcrp.PurposeUnset },
		"purpose past the last":  func(r *oidcrp.BeginRequest) { r.Purpose = oidcrp.Link + 1 },
		"link, no subject":       func(r *oidcrp.BeginRequest) { linking(r); r.Subject = "" },
		"link, no session":       func(r *oidcrp.BeginRequest) { linking(r); r.Session = "" },
		"link, subject of 256":   func(r *oidcrp.BeginRequest) { linking(r); r.Subject = strings.Repeat("a", 256) },
		"link, session of 256":   func(r *oidcrp.BeginRequest) { linking(r); r.Session = strings.Repeat("a", 256) },
		"link, NUL":              func(r *oidcrp.BeginRequest) { linking(r); r.Subject = "a\x00" },
		"link, not UTF-8":        func(r *oidcrp.BeginRequest) { linking(r); r.Session = "a\xff" },
		"sign-in with a subject": func(r *oidcrp.BeginRequest) { r.Subject = "s" },
		"sign-in with a session": func(r *oidcrp.BeginRequest) { r.Session = "s" },
		"return to a host":       func(r *oidcrp.BeginRequest) { r.ReturnTo = "//evil.example.test" },
		"return path of 2049":    func(r *oidcrp.BeginRequest) { r.ReturnTo = "/" + strings.Repeat("a", 2048) },
		"hint of 255":            func(r *oidcrp.BeginRequest) { r.LoginHint = strings.Repeat("a", 255) },
		"hint with a control":    func(r *oidcrp.BeginRequest) { r.LoginHint = "a\nb" },
		"hint not UTF-8":         func(r *oidcrp.BeginRequest) { r.LoginHint = "a\xff" },
		"application data 2049":  func(r *oidcrp.BeginRequest) { r.AppData = make([]byte, 2049) },
	}
	for name, edit := range bad {
		forbidden(t, w, name, audit.ReasonInput, edit)
	}
	for _, id := range []string{"unknown", "", "a/b", "a\x00", strings.Repeat("a", 65)} {
		forbidden(t, w, "provider "+id, audit.ReasonProvider, func(r *oidcrp.BeginRequest) { r.ProviderID = id })
	}
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Algorithms = append(p.Algorithms, "none") })
	forbidden(t, w, "an invalid provider", audit.ReasonProvider)

	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Algorithms = []string{"ES256"} })
	for name, edit := range map[string]editRequest{
		"return path of 2048":   func(r *oidcrp.BeginRequest) { r.ReturnTo = "/" + strings.Repeat("a", 2047) },
		"hint of 254":           func(r *oidcrp.BeginRequest) { r.LoginHint = strings.Repeat("a", 254) },
		"application data 2048": func(r *oidcrp.BeginRequest) { r.AppData = make([]byte, 2048) },
		"link of 255": func(r *oidcrp.BeginRequest) {
			linking(r)
			r.Subject, r.Session = strings.Repeat("a", 255), strings.Repeat("b", 255)
		},
	} {
		if _, err := w.tryBegin(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The id enters identity keys, so an answer under another one is not believed.
func TestResolver_OtherID(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	b := w.begin()
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ID = "other" })
	w.log.take()
	res, err := w.finish(w.back(b))
	w.invalid(t, res, err, audit.ReasonProvider)

	w = newWire(t, oidcrp.OIDC)
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ID = "other" })
	forbidden(t, w, "a resolver that answers with another id", audit.ReasonProvider)
}

func TestBegin_UnknownProviderIsAnyRefusal(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	_, unknown := w.tryBegin(func(r *oidcrp.BeginRequest) { r.ProviderID = "canary" })
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ClientID = "" })
	_, invalid := w.tryBegin()
	if unknown == nil || invalid == nil || unknown.Error() != invalid.Error() {
		t.Errorf("an unknown provider: %v; an invalid one: %v", unknown, invalid)
	}
	for _, e := range w.log.take() {
		if r, ok := e.(audit.FederationRefused); !ok || r.Provider != "" {
			t.Errorf("recorded %+v; the id of a client is not logged", e)
		}
	}
}

func TestBegin_RedirectURL(t *testing.T) {
	t.Parallel()
	each(t, profiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		given := r.catalog.held[providerID]
		b := r.begin(func(q *oidcrp.BeginRequest) {
			linking(q)
			q.ReturnTo, q.AppData = "/canary-return", []byte("canary-data")
		})
		q := asked(t, b)
		want := []string{"client_id", "code_challenge", "code_challenge_method", "redirect_uri", "response_type", "scope", "state"}
		if p != oidcrptest.GitHubProfile {
			want = slices.Sorted(slices.Values(append(want, "nonce")))
		}
		if got := slices.Sorted(maps.Keys(q)); !slices.Equal(got, want) {
			t.Errorf("parameters %q, want %q", got, want)
		}
		if q.Get("response_type") != "code" || q.Get("client_id") != given.ClientID || q.Get("redirect_uri") != callbackURI ||
			q.Get("scope") != strings.Join(given.Scopes, " ") {
			t.Errorf("query %v", q)
		}
		for _, leak := range []string{"canary", "subject-9", "family-9"} {
			if strings.Contains(b.RedirectURL, leak) {
				t.Errorf("%q left the application: %s", leak, b.RedirectURL)
			}
		}
		if hint := asked(t, r.begin(func(q *oidcrp.BeginRequest) { q.LoginHint = "ada+1@b.test" })).Get("login_hint"); hint != "ada+1@b.test" {
			t.Errorf("login_hint %q", hint)
		}
		if raw := r.flows.last().flow.Payload; strings.Contains(string(raw), "b.test") { // no base64url holds a dot
			t.Errorf("the login hint is stored: %s", raw)
		}
	})

	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.Scopes = []string{"openid"} })
	own := `"` + w.server.URL + `/authorize?tenant=a%20b&state=x&client_id=x&redirect_uri=x&code_challenge=x&code_challenge_method=plain&login_hint=x&scope=x"`
	w.reply("/.well-known/openid-configuration", http.StatusOK, w.discovery(map[string]string{"authorization_endpoint": own}))
	q := asked(t, w.begin())
	if q.Get("tenant") != "a b" || q.Has("login_hint") || q.Get("code_challenge_method") != "S256" {
		t.Errorf("query %v", q)
	}
	// Whole values: a random value may begin with any letter.
	for name, values := range q {
		if len(values) != 1 || values[0] == "x" {
			t.Errorf("%s is %q: the value of the endpoint, or more than one", name, values)
		}
	}

	w = newWire(t, oidcrp.OAuth2)
	if q := asked(t, w.begin()); q.Has("scope") || q.Has("nonce") {
		t.Errorf("an OAuth 2.0 provider without scopes: %v", q)
	}
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Endpoints.Authorization += "?a=%zz" })
	w.log.take()
	_, err := w.tryBegin()
	w.broken(t, oidcrp.Result{}, err)
}

// RFC 9700 section 4.8.2: what a provider says it supports downgrades nothing.
func TestPKCE_AlwaysS256(t *testing.T) {
	t.Parallel()
	each(t, profiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		q := asked(t, b)
		var record struct {
			Verifier string `json:"verifier"`
		}
		if err := json.Unmarshal(r.flows.last().flow.Payload, &record); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(record.Verifier))
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) {
			t.Errorf("query %v for verifier of %d characters", q, len(record.Verifier))
		}
	})
	for _, methods := range []string{`["plain"]`, `[]`, `null`} {
		w := newWire(t, oidcrp.OIDC)
		w.reply("/.well-known/openid-configuration", http.StatusOK, w.discovery(map[string]string{"code_challenge_methods_supported": methods}))
		if got := asked(t, w.begin()).Get("code_challenge_method"); got != "S256" {
			t.Errorf("discovery lists %s: method %q", methods, got)
		}
	}
}

func TestBegin_CookieAttributes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mode   oidcrp.CookieMode
		prefix string
	}{"host": {oidcrp.HostCookie(), "__Host-"}, "loopback": {oidcrp.LoopbackCookie(), ""}} {
		w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) {
			c.Cookie, c.FlowTTL, c.HandoffTTL = tc.mode, time.Minute+time.Millisecond, 10*time.Second
		}, boundsOf(0, 0), func(p *oidcrp.Provider) { p.RedirectURI, p.ExternalEntry = "http://localhost:3000/cb", true })
		b := w.begin()
		c := b.Binding
		state := asked(t, b).Get("state")
		if c.Name != tc.prefix+"oidcrp-"+state[:16] || len(c.Value) != 43 || c.Value == state {
			t.Errorf("%s: cookie %s with %d characters", name, c.Name, len(c.Value))
		}
		if c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.Secure != (name == "host") || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 71 {
			t.Errorf("%s: cookie %+v", name, c)
		}
		if entry := w.begin(external).Binding; !strings.HasPrefix(entry.Name, tc.prefix+"oidcrp-entry-") || len(entry.Name) != len(tc.prefix)+29 {
			t.Errorf("%s: entry cookie %s", name, entry.Name)
		}
	}
}

// Max-Age is whole seconds, rounded up and not past the next one.
func TestBegin_CookieLife(t *testing.T) {
	t.Parallel()
	for life, want := range map[time.Duration]int{time.Minute: 70, time.Minute + 1: 71, time.Minute + time.Second: 71} {
		w := newWireWith(t, oidcrp.OAuth2, func(c *oidcrp.Config) { c.FlowTTL, c.HandoffTTL = life, 10*time.Second }, boundsOf(0, 0))
		if got := w.begin().Binding.MaxAge; got != want {
			t.Errorf("a flow of %v and a hand-off of 10s: Max-Age %d, want %d", life, got, want)
		}
	}
}

func TestBegin_DrawsAreIndependent(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	seen := map[string]bool{}
	for range 1000 {
		b := w.begin()
		q := asked(t, b)
		var record struct {
			Verifier string `json:"verifier"`
			Nonce    string `json:"nonce"`
		}
		if err := json.Unmarshal(w.flows.last().flow.Payload, &record); err != nil {
			t.Fatal(err)
		}
		if record.Nonce != q.Get("nonce") || w.flows.last().id != q.Get("state") {
			t.Fatal("the record is not that of the redirect")
		}
		for _, drawn := range []string{b.Binding.Value, q.Get("state"), record.Verifier, record.Nonce} {
			if seen[drawn] || len(drawn) != 43 {
				t.Fatalf("a value of %d characters, seen before: %v", len(drawn), seen[drawn])
			}
			seen[drawn] = true
		}
		if strings.Contains(string(w.flows.last().flow.Payload), b.Binding.Value) || strings.Contains(b.RedirectURL, record.Verifier) {
			t.Fatal("the store holds the cookie, or the redirect the verifier")
		}
	}
	if _, err := url.Parse(w.begin().RedirectURL); err != nil {
		t.Error(err)
	}
}

// countingResolver counts what it is asked.
type countingResolver struct {
	oidcrp.ProviderResolver
	asked int
}

func (c *countingResolver) Resolve(ctx context.Context, id string) (oidcrp.Provider, error) {
	c.asked++
	return c.ProviderResolver.Resolve(ctx, id)
}

// CWE-20: an id that no provider can have never reaches the resolver, which may put
// it into a query.
func TestBegin_MalformedIDNeverReachesTheResolver(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GenericOIDC)
	resolver := &countingResolver{ProviderResolver: r.catalog}
	for _, id := range []string{"", "a b", "a'--", "é", strings.Repeat("a", 65)} {
		_, err := r.client.Begin(t.Context(), r.flows, resolver,
			oidcrp.BeginRequest{ProviderID: id, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}, r.clock.read())
		if err == nil || resolver.asked != 0 {
			t.Errorf("%q: asked %d times, %v", id, resolver.asked, err)
		}
	}
}
