package oidcrp_test

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// lastExchange is the last request to the token endpoint.
func lastExchange(t *testing.T, idp *oidcrptest.IdP) oidcrptest.Request {
	t.Helper()
	for i := len(idp.Requests()) - 1; i >= 0; i-- {
		if r := idp.Requests()[i]; r.Form.Has("grant_type") {
			return r
		}
	}
	t.Fatal("the token endpoint was not asked")
	return oidcrptest.Request{}
}

// RFC 6749 section 4.1.2: a code is presented once, whatever the answer.
func TestExchange_Once(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		for auth, basic := range map[oidcrp.ClientAuth]bool{
			oidcrp.ClientSecretBasic: true, oidcrp.ClientSecretPost: false, oidcrp.ClientAuthDiscovered: true,
		} {
			if p == oidcrptest.GitHubProfile && auth == oidcrp.ClientAuthDiscovered {
				continue
			}
			r := newRig(t, p, func(p *oidcrp.Provider) { p.ClientAuth = auth })
			res, err := r.complete()
			r.accepted(t, res, err)
			if n := exchanges(r.idp); n != 1 {
				t.Errorf("method %d: %d exchanges", auth, n)
			}
			got := lastExchange(t, r.idp)
			if got.BasicAuth != basic || got.Form.Has("client_secret") == basic || got.Form.Has("client_id") == basic || got.Method != http.MethodPost {
				t.Errorf("method %d: request %+v", auth, got)
			}

			r.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ClientSecret = keyring.NewSecret(random(t)) })
			res, err = r.complete()
			r.broken(t, res, err)
			if n := exchanges(r.idp); n != 2 {
				t.Errorf("method %d, invalid_client: %d exchanges, want one more", auth, n)
			}
		}
	})
}

func TestExchange_DiscoveredMethod(t *testing.T) {
	t.Parallel()
	const basic, post = "client_secret_basic", "client_secret_post"
	for name, tc := range map[string]struct {
		listed []string
		basic  bool
		fails  bool
	}{
		"basic": {listed: []string{basic}, basic: true}, "post": {listed: []string{post}},
		"both": {listed: []string{post, basic}, basic: true}, "neither": {listed: []string{"private_key_jwt"}, basic: true, fails: true},
	} {
		r := newRig(t, oidcrptest.GenericOIDC, func(p *oidcrp.Provider) { p.ClientAuth = oidcrp.ClientAuthDiscovered })
		r.idp.SetTokenAuthMethods(tc.listed...)
		res, err := r.complete()
		if tc.fails {
			r.broken(t, res, err)
		} else {
			r.accepted(t, res, err)
		}
		if got := lastExchange(t, r.idp); got.BasicAuth != tc.basic || exchanges(r.idp) != 1 {
			t.Errorf("%s: basic %v, %d exchanges", name, got.BasicAuth, exchanges(r.idp))
		}
	}
	// A document that lists nothing means basic (OIDC Discovery section 3), and a
	// fixed method does not look at the list.
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.ClientAuth = oidcrp.ClientAuthDiscovered })
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	if w.basic[0] != "client" {
		t.Errorf("no list: basic credentials of %q", w.basic[0])
	}
}

// RFC 6749 section 2.3.1.
func TestExchange_BasicEncodesCredentials(t *testing.T) {
	t.Parallel()
	const reserved = "a:b%c+d e&f"
	given := reserved + random(t)
	for _, protocol := range []oidcrp.Protocol{oidcrp.OIDC, oidcrp.OAuth2} {
		for auth := oidcrp.ClientSecretBasic; auth <= oidcrp.ClientSecretPost; auth++ {
			w := newWire(t, protocol, func(p *oidcrp.Provider) {
				p.ClientID, p.ClientSecret, p.ClientAuth = reserved, keyring.NewSecret(given), auth
			})
			b := w.begin()
			w.reply("/token", http.StatusBadRequest, `{"error":"invalid_grant"}`)
			w.log.take()
			res, err := w.finish(w.back(b))
			w.invalid(t, res, err, audit.ReasonProvider)
			got := []string{w.posted.Get("client_id"), w.posted.Get("client_secret")}
			if auth == oidcrp.ClientSecretBasic {
				for i := range w.basic {
					if got[i], err = url.QueryUnescape(w.basic[i]); err != nil {
						t.Fatal(err)
					}
				}
				if w.basic[0] == reserved {
					t.Error("the client id is not encoded")
				}
			}
			if got[0] != reserved || got[1] != given {
				t.Errorf("method %d: the client id arrives as %q, the proof intact %v", auth, got[0], got[1] == given)
			}
		}
	}
}

func TestExchange_Failures(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p, func(p *oidcrp.Provider) { p.GrantErrors = []string{"bad_verification_code"} })
		for _, attack := range []oidcrptest.Attack{oidcrptest.BadGrant, oidcrptest.ErrorInOKBody} {
			r.idp.Arm(attack)
			request := r.visit(r.begin())
			r.log.take()
			res, err := r.finish(request)
			r.invalid(t, res, err, audit.ReasonProvider)
		}
	})
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.GrantErrors = []string{"listed"} })
		w.reply("/user", http.StatusOK, `{"id":1}`)
		w.reply("/emails", http.StatusOK, `[]`)
		access := `"access_token":` + strconv.Quote(random(t)) + `,"token_type":"bearer"`
		for name, tc := range map[string]struct {
			status  int
			body    string
			refused bool
		}{
			"invalid_grant":                 {400, `{"error":"invalid_grant"}`, true},
			"invalid_grant in a 200":        {200, `{"error":"invalid_grant"}`, true},
			"listed":                        {400, `{"error":"listed"}`, true},
			"an error beside a token":       {200, `{"error":"invalid_grant",` + access + `}`, true},
			"another beside a token":        {200, `{"error":"server_error",` + access + `}`, false},
			"not listed":                    {400, `{"error":"unlisted"}`, false},
			"invalid_client":                {401, `{"error":"invalid_client"}`, false},
			"a 500 with invalid_grant":      {500, `{"error":"invalid_grant"}`, false},
			"a 503":                         {503, `{}`, false},
			"a null error":                  {200, `{"error":null,` + access + `}`, false},
			"an empty error":                {400, `{"error":""}`, false},
			"a 302":                         {302, `{` + access + `}`, false},
			"a 201":                         {201, `{` + access + `}`, false},
			"a 429":                         {429, `{}`, false},
			"empty":                         {200, ``, false},
			"HTML":                          {200, `<html>`, false},
			"an array":                      {200, `[]`, false},
			"a form":                        {200, `access_token=a&token_type=bearer`, false},
			"a repeated error":              {400, `{"error":"invalid_grant","error":"invalid_grant"}`, false},
			"an error in another case":      {400, `{"Error":"invalid_grant"}`, false},
			"a grant error in another case": {400, `{"error":"INVALID_GRANT"}`, false},
		} {
			b := w.begin()
			w.reply("/token", tc.status, tc.body)
			w.log.take()
			before := w.seen("/token")
			res, err := w.finish(w.back(b))
			if tc.refused {
				w.invalid(t, res, err, audit.ReasonProvider)
			} else {
				w.broken(t, res, err)
			}
			if w.seen("/token") != before+1 || w.seen("/user") != 0 {
				t.Errorf("%s: %d exchanges, %d reads of the account", name, w.seen("/token")-before, w.seen("/user"))
			}
		}
	})
}

func TestExchange_RedirectURIFromTheFlow(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b, _ := r.begin(), r.begin()
		request := r.visit(b)
		challenge := asked(t, b).Get("code_challenge")
		code := request.URL.Query().Get("code")
		res, err := r.finish(request)
		r.accepted(t, res, err) // the mock compares the verifier with the challenge
		got := lastExchange(t, r.idp).Form
		if got.Get("redirect_uri") != callbackURI || got.Get("code") != code || got.Get("grant_type") != "authorization_code" ||
			len(got.Get("code_verifier")) != 43 || got.Get("code_verifier") == challenge {
			t.Errorf("exchanged with %v", got)
		}
		for _, name := range []string{"state", "nonce", "code_challenge"} {
			if got.Has(name) {
				t.Errorf("%s went to the token endpoint", name)
			}
		}
	})
}

// A token endpoint may answer in another format unless it is asked for JSON, so every
// request asks. The mock answers JSON whatever is asked.
func TestFetch_AsksForJSON(t *testing.T) {
	t.Parallel()
	for _, protocol := range []oidcrp.Protocol{oidcrp.OIDC, oidcrp.OAuth2} {
		w := newWire(t, protocol)
		honest := w.honest(nil)
		w.prepare(honest, "", nil)
		asked := []string{"/token", "/user", "/emails"}
		if protocol == oidcrp.OIDC {
			asked = []string{wellKnown, "/keys", "/token"}
		}
		got := map[string]string{}
		for _, path := range asked {
			inner := w.routes[path]
			w.serve(path, func(rw http.ResponseWriter, r *http.Request) {
				got[r.URL.Path] = r.Header.Get("Accept")
				inner(rw, r)
			})
		}
		res, err := w.whole()
		w.accepted(t, res, err)
		for _, path := range asked {
			if got[path] != "application/json" {
				t.Errorf("protocol %d, %s: Accept = %q", protocol, path, got[path])
			}
		}
	}
}
