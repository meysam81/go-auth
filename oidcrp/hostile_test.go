package oidcrp_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// An empty query is a query: a path or a parameter that is appended to such a URL ends up
// in it. Each URL a provider, a document or an application names is refused with one.
func TestURLs_EmptyQueryRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		from func(*testing.T) oidcrp.Provider
		edit func(*oidcrp.Provider)
	}{
		"Issuer":        {generic, func(p *oidcrp.Provider) { p.Issuer += "?" }},
		"RedirectURI":   {generic, func(p *oidcrp.Provider) { p.RedirectURI += "?" }},
		"loopback":      {generic, func(p *oidcrp.Provider) { p.RedirectURI = "http://localhost/cb?" }},
		"DiscoveryURL":  {templated, func(p *oidcrp.Provider) { p.DiscoveryURL += "?" }},
		"Authorization": {plain, func(p *oidcrp.Provider) { p.Endpoints.Authorization += "?" }},
		"Token":         {plain, func(p *oidcrp.Provider) { exchangeAt(p.Endpoints.Token + "?")(p) }},
		"User":          {plain, func(p *oidcrp.Provider) { p.Endpoints.User += "?" }},
		"Emails":        {plain, func(p *oidcrp.Provider) { p.Endpoints.Emails += "?" }},
	} {
		p := tc.from(t)
		tc.edit(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s with an empty query is accepted", name)
		}
	}
	for _, member := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"} {
		w := newWire(t, oidcrp.OIDC)
		w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{member: strconv.Quote(w.server.URL + "/x?")}))
		_, err := w.tryBegin()
		w.broken(t, oidcrp.Result{}, err)
	}
	w := newWire(t, oidcrp.OIDC)
	w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{"end_session_endpoint": strconv.Quote(w.server.URL + "/logout")}))
	for _, uri := range []string{callbackURI + "?", "http://localhost/bye?"} {
		if to, err := w.client.LogoutURL(t.Context(), w.catalog.held[providerID], keyring.Secret{}, uri, start); err == nil || to != "" {
			t.Errorf("the post-logout URI %q: %q, %v", uri, to, err)
		}
	}
}

// Nothing in a zero configuration is a bound or a choice, so nothing is assumed for it.
func TestZeroConfiguration_Refuses(t *testing.T) {
	t.Parallel()
	if c, err := oidcrp.New(oidcrp.Config{}); err == nil || c != nil {
		t.Errorf("New = %v, %v; want nil and an error", c, err)
	}
	if err := (oidcrp.Provider{}).Validate(); err == nil {
		t.Error("a zero Provider is valid")
	}
	if r, err := oidcrp.Static(oidcrp.Provider{}); err == nil || r != nil {
		t.Errorf("Static = %v, %v; want nil and an error", r, err)
	}
	w := newWire(t, oidcrp.OIDC)
	_, err := w.client.Begin(t.Context(), w.flows, w.catalog, oidcrp.BeginRequest{}, start)
	w.refused(t, oidcrp.Result{}, err, oidcrp.ErrRefused, audit.ReasonInput)
	res, err := w.client.Complete(t.Context(), w.flows, w.catalog, oidcrp.Callback{}, start)
	w.invalid(t, res, err, audit.ReasonInput)
	res, err = w.client.Complete(t.Context(), w.flows, w.catalog, oidcrp.Callback{Request: &http.Request{}}, start)
	w.invalid(t, res, err, audit.ReasonInput)
	if n := w.flows.calls() + w.catalog.calls; n != 0 {
		t.Errorf("%d calls of the store or the resolver", n)
	}
}

// CWE-476: a store or a resolver that was never set is a fault of the application: an
// error, before anything is read, spent or sent.
func TestNilDependency_IsAnErrorAndNoPanic(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	w.prepare(w.honest(nil), "", nil)
	done, err := w.whole()
	w.accepted(t, done, err)
	code, browser := handed(t, w, nil)
	b := w.begin()
	w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
	request := w.back(b)
	w.log.take()
	req := oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}
	cb := oidcrp.Callback{Request: request, Route: providerID}
	before := w.flows.calls() + w.catalog.calls + w.fetched()
	for name, run := range map[string]func() error{
		"Begin without a store": func() error {
			_, fault := w.client.Begin(t.Context(), nil, w.catalog, req, start)
			return fault
		},
		"Begin without a resolver": func() error {
			_, fault := w.client.Begin(t.Context(), w.flows, nil, req, start)
			return fault
		},
		"Complete without a store": func() error {
			_, fault := w.client.Complete(t.Context(), nil, w.catalog, cb, start)
			return fault
		},
		"Complete without a resolver": func() error {
			_, fault := w.client.Complete(t.Context(), w.flows, nil, cb, start)
			return fault
		},
		"Handoff without a store": func() error {
			_, fault := w.client.Handoff(t.Context(), nil, done, nil, start)
			return fault
		},
		"Redeem without a store": func() error {
			_, _, fault := w.client.Redeem(t.Context(), nil, code, browser, start)
			return fault
		},
	} {
		fault := calm(t, name, run)
		if fault == nil {
			t.Errorf("%s: no error", name)
		}
		w.broken(t, oidcrp.Result{}, fault)
	}
	if n := w.flows.calls() + w.catalog.calls + w.fetched(); n != before {
		t.Errorf("%d calls of the store, the resolver or the provider", n-before)
	}
	res, err := w.finish(request)
	w.accepted(t, res, err) // nothing was spent
}

// calm runs f and reports a panic as a failure of the test.
func calm(t *testing.T, what string, f func() error) (err error) {
	t.Helper()
	defer func() {
		if v := recover(); v != nil {
			t.Errorf("%s panics: %v", what, v)
			err = errors.New("a panic")
		}
	}()
	return f()
}

// hostileStrings are values no caller should pass and one will.
func hostileStrings() []string {
	return []string{
		"", " ", "?", "#", "%", "%zz", "@", "/", "//", "/\\", "://", ".", "..", "\x00", "\xff\xfe", "\r\n", "{", "{}", "[]", "null", "{tenantid}",
		"{tenantid}{tenantid}", "https://", "https://[", "https://[::1%25]", "http://", "http://[::1", "http://localhost:x", "javascript:alert(1)",
		strings.Repeat("a", 43), strings.Repeat("a", 43) + "." + strings.Repeat("a", 43), strings.Repeat(".", 1<<12), strings.Repeat("[", 1<<12),
		strings.Repeat("{", 1<<12), strings.Repeat("%2e/", 1<<10), "https://" + strings.Repeat("a.", 1<<12), strings.Repeat("\u202e", 1<<10),
	}
}

// CWE-248: no exported function panics, whatever it is given.
func TestExported_NothingPanics(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	clients := map[string]*oidcrp.Client{"nil": nil, "zero": {}, "made": w.client}
	for _, s := range hostileStrings() {
		list := []string{s, s}
		p := oidcrp.Provider{
			ID: s, Source: oidcrp.Configured, Protocol: oidcrp.OIDC, Issuer: s, IssuerAliases: list, IssuerRule: oidcrp.TenantTemplate, DiscoveryURL: s,
			ClientID: s, ClientSecret: keyring.NewSecret(s), ClientAuth: oidcrp.ClientAuthDiscovered, RedirectURI: s, Scopes: list, Algorithms: list,
			EmailProof: oidcrp.ClaimEmailVerified, Authority: oidcrp.HostedDomainClaim, ProviderDomains: list, ResponseIssuer: oidcrp.ResponseIssuerRequired,
			ConsumerDomains: list, RefusedTenants: list, GrantErrors: list, Claims: list,
			Endpoints: oidcrp.Endpoints{Authorization: s, Token: s, User: s, Emails: s}, //nolint:gosec // G101: an endpoint
		}
		// One bad field at a time gets past the checks of the others.
		each := map[string]func(*oidcrp.Provider){
			"all":    func(q *oidcrp.Provider) { *q = p },
			"Issuer": func(q *oidcrp.Provider) { q.Issuer = s },
			"URI":    func(q *oidcrp.Provider) { q.RedirectURI = s },
			"lists": func(q *oidcrp.Provider) {
				q.IssuerAliases, q.RefusedTenants, q.GrantErrors, q.Claims = list, list, list, list
			},
			"client":  func(q *oidcrp.Provider) { q.ClientID, q.Scopes = s, []string{"openid", s} },
			"OAuth2":  func(q *oidcrp.Provider) { *q = plain(t); q.Endpoints.User, q.Endpoints.Emails = s, s },
			"domains": func(q *oidcrp.Provider) { q.Authority, q.ConsumerDomains = oidcrp.MemberOfIssuingTenant, list },
		}
		for field, edit := range each {
			q := generic(t)
			edit(&q)
			what := fmt.Sprintf("%s of %.40q", field, s)
			valid := calm(t, "Validate, "+what, q.Validate) == nil
			err := calm(t, "Static, "+what, func() error { _, err := oidcrp.Static(q); return err })
			if (err == nil) != valid {
				t.Errorf("Static, %s: %v, but valid is %v", what, err, valid)
			}
		}
		calm(t, fmt.Sprintf("SafeReturnPath(%.40q)", s), func() error { oidcrp.SafeReturnPath(s); return nil })            //nolint:errcheck,gosec // see calm
		calm(t, fmt.Sprintf("GenericOIDC(%.40q)", s), func() error { return filled(t, oidcrp.GenericOIDC(s)).Validate() }) //nolint:errcheck,gosec // see calm
		requests := map[string]*http.Request{
			"nil": nil, "zero": {}, "query": {Method: http.MethodGet, URL: &url.URL{RawQuery: s}},
			"state":  {Method: http.MethodGet, URL: &url.URL{RawQuery: url.Values{"state": {s}, "code": {s}, "iss": {s}}.Encode()}, Host: s},
			"cookie": {Method: http.MethodGet, URL: &url.URL{RawQuery: "state=" + strings.Repeat("a", 43)}, Header: http.Header{"Cookie": {s, "__Host-oidcrp-aaaaaaaaaaaaaaaa=" + s, "=" + s}}},
			"method": {Method: s, URL: &url.URL{Path: s}},
		}
		for who, c := range clients {
			for _, req := range []oidcrp.BeginRequest{
				{ProviderID: s, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn},
				{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.Link, Subject: s, Session: s, ReturnTo: s, LoginHint: s, AppData: []byte(s)},
				{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn, LoginHint: s},
				{ProviderID: providerID, Intent: 255, Purpose: 255},
			} {
				err := calm(t, fmt.Sprintf("Begin of the %s client, %+.80v", who, req), func() error {
					_, err := c.Begin(t.Context(), w.flows, w.catalog, req, start)
					return err
				})
				if who != "made" && err == nil {
					t.Errorf("the %s client began a flow", who)
				}
			}
			for name, r := range requests {
				what := fmt.Sprintf("the %s client, request %s, %.40q", who, name, s)
				if err := calm(t, "Complete of "+what, func() error {
					_, err := c.Complete(t.Context(), w.flows, w.catalog, oidcrp.Callback{Request: r, Route: s, Subject: s, Session: s}, start)
					return err
				}); err == nil {
					t.Errorf("Complete of %s: accepted", what)
				}
				for _, code := range []string{s, strings.Repeat("a", 43) + "." + strings.Repeat("a", 43)} {
					if err := calm(t, "Redeem of "+what, func() error {
						_, _, err := c.Redeem(t.Context(), w.flows, keyring.NewSecret(code), r, start)
						return err
					}); err == nil {
						t.Errorf("Redeem of %s: accepted", what)
					}
				}
			}
			if err := calm(t, "Handoff", func() error {
				_, err := c.Handoff(t.Context(), w.flows, oidcrp.Result{ReturnTo: s, AppData: []byte(s)}, []byte(s), start)
				return err
			}); err == nil {
				t.Errorf("the %s client hands off a Result of nobody", who)
			}
			if err := calm(t, "LogoutURL", func() error {
				_, err := c.LogoutURL(t.Context(), p, keyring.NewSecret(s), s, start)
				return err
			}); err == nil {
				t.Errorf("the %s client logs out at a provider of %.40q", who, s)
			}
		}
		calm(t, "ProviderError", func() error { //nolint:errcheck,gosec // see calm
			pe := &oidcrp.ProviderError{Code: s}
			_ = pe.Error() + fmt.Sprintf("%+v", pe) + (&oidcrp.ProviderError{}).Error()
			if !errors.Is(pe, oidcrp.ErrInvalidCallback) {
				t.Error("a ProviderError matches nothing")
			}
			return nil
		})
	}
}

// CWE-248 on the other side: a provider that answers with hostile bytes, on every fetch.
func TestFetch_HostileAnswersNeverPanicOrGrant(t *testing.T) {
	t.Parallel()
	for _, f := range fetches {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, f.protocol)
			honest := w.honest(nil)
			for _, s := range append(hostileStrings(), `{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`, `{"keys":[{"kty":"RSA","n":"","e":""}]}`,
				`{"keys":[{"kty":"RSA","n":"AQAB","e":"AAAA"}]}`, `{"keys":[{"kty":"oct","k":""}]}`, `{"keys":[null,1,"",[],{}]}`,
				`{"id_token":"..","access_token":"a"}`, `{"id_token":"e30.e30.","access_token":"a"}`, `[null]`, `[{}]`, `[{"primary":true}]`) {
				w.prepare(honest, f.path, func(string) string { return s })
				w.clock.move(2 * time.Hour)
				var res oidcrp.Result
				err := calm(t, fmt.Sprintf("an answer of %.40q", s), func() (err error) { res, err = w.whole(); return err })
				if f.path == "/emails" && err == nil && res.Verified.Email == "" {
					continue // an account without a proven address
				}
				if err == nil || !zero(res) {
					t.Errorf("an answer of %.60q: %+v, %v", s, res.Verified, err)
				}
			}
		})
	}
}

// CWE-400, CWE-407: what a refused request or answer costs does not grow faster than its
// size. It is not parallel, because it counts what the whole process allocates.
func TestParsers_CostGrowsWithTheInputAtMost(t *testing.T) { //nolint:paralleltest // see above
	const size, runs = 1 << 18, 3
	w := newWireWith(t, oidcrp.OIDC, nil, boundsOf(0, 4<<20))
	oauth := newWireWith(t, oidcrp.OAuth2, nil, boundsOf(0, 4<<20))
	fill := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	ids := func() string { // distinct names, so that nothing refuses the second
		var b strings.Builder
		for i := 0; b.Len() < size; i++ {
			fmt.Fprintf(&b, `"%d":0,`, i)
		}
		return b.String()
	}()
	callback := func(query string, cookies ...string) func() error {
		return func() error {
			r := &http.Request{Method: http.MethodGet, URL: &url.URL{RawQuery: query}, Header: http.Header{"Cookie": cookies}}
			_, err := w.finish(r)
			return err
		}
	}
	answered := func(w *wire, path, body string) func() error {
		return func() error {
			w.prepare(w.honest(nil), path, func(string) string { return body })
			w.clock.move(2 * time.Hour)
			_, err := w.whole()
			return err
		}
	}
	presented := func(raw string) string {
		return `{"access_token":"a","token_type":"bearer","id_token":` + strconv.Quote(raw) + `}`
	}
	rows := map[string]func() error{
		"a query of parameters":         callback("a=b&" + fill("a=b&")),
		"a query of states":             callback(fill("state=a&")),
		"a query of semicolons":         callback("state=" + fill(";")),
		"a query of escapes":            callback("state=" + fill("%41")),
		"cookies":                       callback("state="+strings.Repeat("a", 43), fill("__Host-oidcrp-entry-a=b; ")),
		"one cookie":                    callback("state="+strings.Repeat("a", 43), "__Host-oidcrp-aaaaaaaaaaaaaaaa="+fill("a")),
		"an ID token of dots":           answered(w, "/token", presented(fill("."))),
		"an ID token of one segment":    answered(w, "/token", presented(fill("A"))),
		"an ID token with a header":     answered(w, "/token", presented("e30."+fill("A")+".AA")),
		"a token answer of members":     answered(w, "/token", "{"+ids+`"a":0}`),
		"a token answer of brackets":    answered(w, "/token", `{"a":`+fill("[")),
		"a document of members":         answered(w, wellKnown, "{"+ids+`"a":0}`),
		"a document of methods":         answered(w, wellKnown, w.discovery(map[string]string{"token_endpoint_auth_methods_supported": "[" + fill(`"a",`) + "1]"})),
		"a key set of numbers":          answered(w, "/keys", `{"keys":[`+fill("1,")+"1]}"),
		"a key set of empty keys":       answered(w, "/keys", `{"keys":[`+fill("{},")+"{}]}"),
		"a key with a long modulus":     answered(w, "/keys", `{"keys":[{"kty":"RSA","e":"AQAB","n":"`+fill("A")+`"}]}`),
		"a key set of brackets":         answered(w, "/keys", `{"keys":`+fill("[")),
		"an account of members":         answered(oauth, "/user", "{"+ids+`"a":0}`),
		"addresses, none of them valid": answered(oauth, "/emails", "["+fill("{},")+"1]"),
		"a return path": func() error {
			if oidcrp.SafeReturnPath("/"+fill("a/")) || oidcrp.SafeReturnPath("/"+fill("%2e")) {
				return nil
			}
			return errors.New("refused")
		},
		"a login hint": func() error {
			_, err := w.tryBegin(func(r *oidcrp.BeginRequest) { r.LoginHint = fill("a") })
			return err
		},
		"a provider id": func() error {
			_, err := w.tryBegin(func(r *oidcrp.BeginRequest) { r.ProviderID = fill("a") })
			return err
		},
		"a hand-off code": func() error {
			_, _, err := w.redeem(keyring.NewSecret(fill(".")), httptest.NewRequest(http.MethodPost, "/", http.NoBody))
			return err
		},
	}
	most := map[string]uint64{ // times the size; 32 for the others
		"an ID token of dots":       22,  // 27 when every segment is looked at
		"a key with a long modulus": 128, // go-jose copies a number more often than this package a text
	}
	for name, run := range rows {
		var before, after runtime.MemStats
		began := time.Now()
		runtime.ReadMemStats(&before)
		for range runs {
			if err := run(); err == nil {
				t.Fatalf("%s is accepted", name)
			}
		}
		runtime.ReadMemStats(&after)
		each := (after.TotalAlloc - before.TotalAlloc) / runs
		t.Logf("%-32s %4d times its size in %v", name, each/size, time.Since(began)/runs)
		if each > cmp.Or(most[name], 32)*size {
			t.Errorf("%s: %d bytes allocated for %d", name, each, size)
		}
	}
}

// CWE-209, CWE-532: what a program prints when it stops or refuses a connection names the
// field and never what was in it, which may be a credential pasted into the wrong one.
func TestErrors_NeverQuoteTheConfiguration(t *testing.T) {
	t.Parallel()
	mark := "mark" + strings.ReplaceAll(strings.ReplaceAll(random(t), "-", ""), "_", "")
	w := newWire(t, oidcrp.OIDC)
	check := func(what string, err error) {
		if err == nil {
			t.Errorf("%s: no error", what)
			return
		}
		if text := chain(err); strings.Contains(strings.ToLower(text), strings.ToLower(mark)) {
			t.Errorf("%s: the error quotes it: %s", what, text)
		}
	}
	for _, form := range []string{" %s", "https://u:%s@h.test", "https://h.test/%%zz%s", "https://[%s", "https://h.test/?%s#", "http://h.test/%s", "%s\x00", "http://localhost:%s/"} {
		bad := fmt.Sprintf(form, mark)
		for field, edit := range map[string]func(*oidcrp.Provider){
			"ID":            func(p *oidcrp.Provider) { p.ID = bad },
			"Issuer":        func(p *oidcrp.Provider) { p.Issuer = bad },
			"RedirectURI":   func(p *oidcrp.Provider) { p.RedirectURI = bad },
			"DiscoveryURL":  func(p *oidcrp.Provider) { *p = templated(t); p.DiscoveryURL = bad },
			"Authorization": func(p *oidcrp.Provider) { *p = plain(t); p.Endpoints.Authorization = bad },
			"Token":         func(p *oidcrp.Provider) { *p = plain(t); exchangeAt(bad)(p) },
			"User":          func(p *oidcrp.Provider) { *p = plain(t); p.Endpoints.User = bad },
			"Emails":        func(p *oidcrp.Provider) { *p = plain(t); p.Endpoints.Emails = bad },
			"Scopes":        func(p *oidcrp.Provider) { p.Scopes = []string{bad} },
			"unread list":   func(p *oidcrp.Provider) { p.ConsumerDomains = []string{mark} },
		} {
			p := generic(t)
			edit(&p)
			check(field+", "+form, p.Validate())
			_, err := oidcrp.Static(p)
			check("Static, "+field+", "+form, err)
			_, err = w.client.LogoutURL(t.Context(), p, keyring.NewSecret(mark), callbackURI, start)
			check("LogoutURL, "+field+", "+form, err)
		}
		_, err := w.client.LogoutURL(t.Context(), w.catalog.held[providerID], keyring.NewSecret(mark), bad, start)
		check("the post-logout URI, "+form, err)
		for field, edit := range map[string]func(*oidcrp.BeginRequest){
			"ProviderID": func(r *oidcrp.BeginRequest) { r.ProviderID = bad },
			"Subject":    func(r *oidcrp.BeginRequest) { r.Subject = bad },
			"ReturnTo":   func(r *oidcrp.BeginRequest) { r.ReturnTo = bad },
			"LoginHint":  func(r *oidcrp.BeginRequest) { r.LoginHint = bad + "\n" },
		} {
			_, err := w.tryBegin(edit)
			check("Begin, "+field+", "+form, err)
		}
	}
}

// CWE-532: a provider, a result or a set of tokens that lands in a log shows no credential.
func TestPrinting_ShowsNoCredential(t *testing.T) {
	t.Parallel()
	proof := random(t)
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.ClientSecret, p.ReturnTokens = keyring.NewSecret(proof), true })
	w.prepare(w.honest(nil), "", nil)
	res, err := w.whole()
	w.accepted(t, res, err)
	canaries := []string{proof, res.Tokens.Access.Reveal(), res.Tokens.IDToken.Reveal()}
	for _, v := range []any{w.catalog.held[providerID], res, res.Tokens, *res.Tokens} {
		text := fmt.Sprintf("%v %+v %#v %s", v, v, v, v)
		if b, err := json.Marshal(v); err == nil {
			text += string(b)
		}
		for i, canary := range canaries {
			if canary == "" || strings.Contains(text, canary) {
				t.Errorf("canary %d of %T is empty or printed", i, v)
			}
		}
	}
}

// Sentences of the documentation that no other test holds: an alias is never fetched, and
// the Issuer of a Verified is never a template.
func TestIssuerAliases_NeverFetchedAndIssuerIsConcrete(t *testing.T) {
	t.Parallel()
	trap := newWire(t, oidcrp.OIDC)
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.IssuerAliases = []string{trap.server.URL} })
	res, err := w.signIn(map[string]string{"iss": strconv.Quote(trap.server.URL)})
	w.accepted(t, res, err)
	if n := trap.fetched(); n != 0 || res.Verified.Issuer != w.server.URL {
		t.Errorf("%d requests to an alias, issuer %q", n, res.Verified.Issuer)
	}
	w = newTemplated(t)
	res, err = w.signIn(w.of(tenant))
	w.accepted(t, res, err)
	if want := w.server.URL + "/" + tenant + "/v2.0"; res.Verified.Issuer != want {
		t.Errorf("issuer %q, want %q", res.Verified.Issuer, want)
	}
}

// Whoever has no binding cookie costs a computation: no store, no resolver, no request.
func TestComplete_UnboundReachesNothing(t *testing.T) {
	t.Parallel()
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		b := w.begin()
		before := w.flows.calls() + w.catalog.calls + w.fetched()
		for _, query := range []string{"code=c&state=" + asked(t, b).Get("state"), "error=x&state=" + asked(t, b).Get("state"), "code=c&state=" + random(t)} {
			w.log.take()
			res, err := w.finish(back(t, query))
			w.invalid(t, res, err, audit.ReasonBinding)
		}
		if n := w.flows.calls() + w.catalog.calls + w.fetched(); n != before {
			t.Errorf("%d calls of the store, the resolver or the provider", n-before)
		}
	})
}

// CWE-770: a list of a provider is counted before it is decoded, in an ID token and in a
// key too, where the signature library and the JOSE parser read what this package reads
// afterwards. What the test itself allocates to sign a token is not counted.
func TestParsers_CostOfListsReadByAVerifier(t *testing.T) { //nolint:paralleltest // it reads the allocations of the process
	const size, most = 1 << 18, 32
	list := func(unit string) string { return "[" + strings.Repeat(unit+",", size/(len(unit)+1)) + unit + "]" }
	full := func(unit string) string { return "[" + strings.Repeat(unit+",", 1023) + unit + "]" } // as long as a list may be
	w := newWireWith(t, oidcrp.OIDC, nil, boundsOf(0, 4<<20))
	allocated := func() uint64 {
		var at runtime.MemStats
		runtime.ReadMemStats(&at)
		return at.TotalAlloc
	}
	payload := func(change map[string]string) func(string) (string, string) {
		return func(nonce string) (string, string) { return headerES256, w.claims(nonce, change) }
	}
	header := func(more string) func(string) (string, string) {
		return func(nonce string) (string, string) {
			return `{"alg":"ES256","kid":"k1",` + more + `}`, w.claims(nonce, nil)
		}
	}
	for name, token := range map[string]func(nonce string) (string, string){
		"audiences of an ID token": payload(map[string]string{"aud": list("1")}),
		// encoding/json matches a name in any letter case, so a bound by exact name is not one.
		"audiences under another letter case": payload(map[string]string{"AUD": list("1")}),
		"certificates in a header":            header(`"x5c":` + list(`""`)),
		"lists of lists in a header":          header(`"more":[` + strings.Repeat(full("{}")+",", size/3074) + `0]`),
		"certificates of a key in a header":   header(`"jwk":` + publicKey(w.key, `"x5c":`+list(`""`))),
		// Each list is short enough. The name that repeats is what is refused.
		"audiences under one name again and again": func(nonce string) (string, string) {
			once := `"aud":` + full(`""`) + `,`
			return headerES256, "{" + strings.Repeat(once, size/len(once)) + strings.TrimPrefix(w.claims(nonce, nil), "{")
		},
	} {
		var served int
		var before uint64
		_, err := w.present(func(nonce string) string {
			head, claims := token(nonce)
			raw := signES256(t, w.key, head, claims)
			served, before = len(raw), allocated()
			return raw
		})
		cost := allocated() - before
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		t.Logf("%-42s %3d times its size", name, cost/uint64(served))
		if cost > most*uint64(served) {
			t.Errorf("%s: %d bytes allocated for a token of %d bytes", name, cost, served)
		}
	}

	for name, more := range map[string]string{"empty objects": list("{}"), "empty texts": list(`""`)} {
		published := publicKey(w.key, `"kid":"k1","x5c":`+more)
		w.reply("/keys", http.StatusOK, keySet(published))
		w.clock.move(2 * time.Hour)
		asked, before := w.seen("/keys"), allocated()
		if _, err := w.signIn(nil); err == nil {
			t.Errorf("a key with %s for certificates: accepted", name)
		}
		served := uint64(len(published) * (w.seen("/keys") - asked)) // no key fits, so the set is read again
		cost := allocated() - before
		t.Logf("%-42s %3d times its size", "certificates of a key, "+name, cost/served)
		if cost > most*served {
			t.Errorf("certificates of a key, %s: %d bytes allocated for %d", name, cost, served)
		}
	}
}
