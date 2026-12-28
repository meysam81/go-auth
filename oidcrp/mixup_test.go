package oidcrp_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

const (
	honestID    = "honest"
	attackerID  = "attacker"
	attackerURI = "https://app.example.test/callback/attacker"
)

// mixUp is one application with a connection of an attacker and an honest one,
// each at an authorization server of its own.
type mixUp struct {
	*rig     // at the honest server
	attacker *oidcrptest.IdP
	own      oidcrp.Begun // the flow the attacker began at the honest provider
}

func newMixUp(t *testing.T, p oidcrptest.Profile, attackerAt string, honest, attacker func(*oidcrp.Provider)) *mixUp {
	t.Helper()
	m := &mixUp{rig: newRig(t, p)}
	m.attacker = m.idp.Peer("attacker", p)
	m.adopt(m.idp, honestID, callbackURI, p, honest)
	m.adopt(m.attacker, attackerID, attackerAt, p, attacker)
	return m
}

// play leads the victim, who began at the attacker's connection, to the honest
// server with the challenge and the nonce of the attacker's own flow. It returns
// the request the honest server sends back.
func (m *mixUp) play() (*http.Request, string) {
	m.t.Helper()
	victim := m.begin(func(q *oidcrp.BeginRequest) { q.ProviderID = attackerID })
	m.own = m.begin(func(q *oidcrp.BeginRequest) { q.ProviderID = honestID })
	to, err := url.Parse(m.own.RedirectURL)
	if err != nil {
		m.t.Fatal(err)
	}
	q := to.Query()
	q.Set("state", asked(m.t, victim).Get("state"))
	to.RawQuery = q.Encode()
	request, err := m.idp.Authorize(to.String(), victim.Binding)
	if err != nil {
		m.t.Fatal(err)
	}
	m.log.take()
	return request, request.URL.Query().Get("code")
}

// stolen reports whether the attacker's token endpoint received the code.
func (m *mixUp) stolen(code string) bool {
	for _, r := range m.attacker.Requests() {
		if r.Form.Get("code") == code {
			return true
		}
	}
	return false
}

func silent(p *oidcrp.Provider) { p.ResponseIssuer = oidcrp.ResponseIssuerIfAdvertised }

// RFC 9700 section 4.4: the honest server sends no iss, and a redirect URI per
// connection is what refuses the mix-up.
func TestMixUp_PerConnectionRedirect(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		m := newMixUp(t, p, attackerURI, silent, func(p *oidcrp.Provider) { silent(p); chosen(p) })
		m.idp.OmitResponseIssuer()
		m.attacker.OmitResponseIssuer()
		request, code := m.play()
		res, err := m.finish(request, route(honestID)) // the URI the honest server answers at
		m.invalid(t, res, err, audit.ReasonFlow)
		if m.stolen(code) {
			t.Error("the attacker received the code")
		}
	})
}

func TestMixUp_SharedRedirectWithResponseIssuer(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		m := newMixUp(t, p, callbackURI, sharing, sharing)
		request, code := m.play()
		res, err := m.finish(request, route(""))
		m.invalid(t, res, err, audit.ReasonProvider)
		if m.stolen(code) {
			t.Error("the attacker received the code")
		}
	})
}

// The mark accepts a mix-up by name. When this test sees the attack fail, the
// limit in the package comment is out of date.
func TestMixUp_SharedRedirectWithoutResponseIssuer(t *testing.T) {
	t.Parallel()
	marked := func(p *oidcrp.Provider) { silent(p); sharing(p); p.SharedRedirectWithoutIssuer = true }
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		for _, mark := range []bool{false, true} {
			attacker := func(p *oidcrp.Provider) { silent(p); sharing(p); p.SharedRedirectWithoutIssuer = mark }
			m := newMixUp(t, p, callbackURI, marked, attacker)
			m.idp.OmitResponseIssuer()
			m.attacker.OmitResponseIssuer()
			request, code := m.play()
			res, err := m.finish(request, route(""))
			m.invalid(t, res, err, audit.ReasonProvider)
			if m.stolen(code) != mark {
				t.Errorf("marked %v: the attacker received the code %v", mark, !mark)
			}
			if !mark {
				continue
			}
			// The attacker ends in his own browser as the victim.
			taken := back(t, url.Values{"state": {asked(t, m.own).Get("state")}, "code": {code}}.Encode(), m.own.Binding)
			res, err = m.finish(taken, route(""))
			m.accepted(t, res, err)
			if res.Verified.Subject != account(p).Subject || res.Verified.ProviderID != honestID {
				t.Errorf("the takeover ends as %+v", res.Verified)
			}
		}
	})
}

// RFC 9700 section 4.5: the code of one flow in another browser's flow.
func TestCodeInjection(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		victim, attacker := r.visit(r.begin()), r.begin()
		q := victim.URL.Query()
		q.Set("state", asked(t, attacker).Get("state"))
		r.log.take()
		res, err := r.finish(back(t, q.Encode(), attacker.Binding))
		r.invalid(t, res, err, audit.ReasonProvider)
		if exchanges(r.idp) != 1 {
			t.Errorf("%d exchanges, want the one the verifier fails", exchanges(r.idp))
		}
	})
}

// RFC 9700 sections 4.5 and 4.8.2: at a provider that does not check the verifier
// the nonce refuses.
func TestCodeInjection_WithoutPKCEAtTheProvider(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		victim, attacker := r.begin(), r.begin()
		to, err := url.Parse(attacker.RedirectURL)
		if err != nil {
			t.Fatal(err)
		}
		q := to.Query()
		q.Set("nonce", asked(t, victim).Get("nonce"))
		to.RawQuery = q.Encode()
		request, err := r.idp.Authorize(to.String(), attacker.Binding)
		if err != nil {
			t.Fatal(err)
		}
		r.log.take()
		res, err := r.finish(request)
		r.invalid(t, res, err, audit.ReasonClaims)
		if received(r.idp, "/keys") != 1 {
			t.Error("the ID token was not judged")
		}
	})
}

// RFC 6749 section 10.5.
func TestCodeForAnotherClient(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		peer := &rig{core: newCore(t, r.idp.Client(), nil), idp: r.idp.Peer("client", p)}
		peer.adopt(peer.idp, providerID, callbackURI, p)
		foreign := peer.visit(peer.begin()).URL.Query().Get("code")
		b := r.begin()
		q := r.visit(b).URL.Query()
		q.Set("code", foreign)
		r.log.take()
		res, err := r.finish(back(t, q.Encode(), b.Binding))
		r.invalid(t, res, err, audit.ReasonProvider)
	})
}

// The browser, the binding and the mix-up are the whole defense of the OAuth 2.0
// profile, so each of these tests is a table over both protocols.
func TestOAuth2_BrowserAndBindingCases(t *testing.T) {
	t.Parallel()
	if protocols["oauth2"] != oidcrptest.GitHubProfile {
		t.Fatal("the table has no OAuth 2.0 profile")
	}
	over := map[string]bool{}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if by, ok := call.Fun.(*ast.Ident); ok {
					table := by.Name == "wires"
					if by.Name == "each" && len(call.Args) == 3 {
						arg, named := call.Args[1].(*ast.Ident)
						table = named && (arg.Name == "protocols" || arg.Name == "profiles")
					}
					over[fn.Name.Name] = over[fn.Name.Name] || table
				}
				return true
			})
		}
	}
	for _, name := range []string{
		"TestComplete_LoginCSRF", "TestComplete_NoBindingMakesNoStoreCall", "TestTake_OtherCeremonyLeavesFlowUsable",
		"TestFinish_ApplicationFlowIDMakesNoStoreCall", "TestCookies_EntryAndCap", "TestLoopback_HostRefused",
		"TestComplete_RequestShape", "TestComplete_StateGrammar", "TestComplete_RouteMixUp", "TestComplete_ProviderEdited",
		"TestComplete_LinkMismatch", "TestComplete_ReplayedState", "TestComplete_ConcurrentOneWinner", "TestComplete_CodeAndErrorRefused",
		"TestResponseIssuer_EachCondition", "TestResponseIssuer_Refusals", "TestProviderDenied_ResponseIssuer",
		"TestMixUp_PerConnectionRedirect", "TestMixUp_SharedRedirectWithResponseIssuer", "TestMixUp_SharedRedirectWithoutResponseIssuer",
		"TestCodeInjection", "TestCodeForAnotherClient", "TestExchange_Once", "TestHandoff_OtherBrowserComposedReplayed",
	} {
		if !over[name] {
			t.Errorf("%s has no OAuth 2.0 row", name)
		}
	}
}
