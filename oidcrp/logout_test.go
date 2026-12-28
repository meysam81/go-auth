package oidcrp_test

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// OpenID Connect RP-Initiated Logout section 2.
func TestLogoutURL(t *testing.T) {
	t.Parallel()
	const home = "https://app.example.test/bye?a=b"
	r := newRig(t, oidcrptest.GenericOIDC)
	p := r.catalog.held[providerID]
	logout := func(p oidcrp.Provider, hint keyring.Secret, to string) (string, error) {
		return r.client.LogoutURL(t.Context(), p, hint, to, r.clock.read())
	}
	hint := random(t)
	for name, with := range map[string]bool{"with a hint": true, "without": false} {
		given := keyring.Secret{}
		if with {
			given = keyring.NewSecret(hint)
		}
		to, err := logout(p, given, home)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		u, err := url.Parse(to)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("client_id") != p.ClientID || q.Get("post_logout_redirect_uri") != home || q.Has("id_token_hint") != with ||
			(with && q.Get("id_token_hint") != hint) || len(q) != map[bool]int{true: 3, false: 2}[with] || !strings.HasSuffix(u.Path, "/logout") {
			t.Errorf("%s: %s", name, to)
		}
	}
	for _, uri := range []string{"", "http://app.example.test/bye", "javascript:alert(1)", "/bye", "https://u@app.example.test", home + "#f"} {
		if to, err := logout(p, keyring.Secret{}, uri); err == nil || to != "" {
			t.Errorf("post-logout URI %q: %q, %v", uri, to, err)
		}
	}
	if _, err := logout(p, keyring.Secret{}, "http://localhost:3000/bye"); err != nil {
		t.Errorf("a loopback URI: %v", err)
	}

	bad := p
	bad.Algorithms = []string{"none"}
	to, err := logout(bad, keyring.Secret{}, home)
	r.broken(t, oidcrp.Result{}, err)
	if to != "" {
		t.Errorf("an invalid provider: %s", to)
	}
	plain := newRig(t, oidcrptest.GitHubProfile)
	if _, err = logout(plain.catalog.held[providerID], keyring.Secret{}, home); !errors.Is(err, oidcrp.ErrNoEndSession) {
		t.Errorf("the OAuth 2.0 profile: %v", err)
	}
	r = newRig(t, oidcrptest.GenericOIDC)
	r.idp.OmitEndSession()
	if _, err = logout(r.catalog.held[providerID], keyring.Secret{}, home); !errors.Is(err, oidcrp.ErrNoEndSession) {
		t.Errorf("a provider without the endpoint: %v", err)
	}

	w := newWire(t, oidcrp.OIDC)
	w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{
		"end_session_endpoint": strconv.Quote(w.server.URL + "/logout?tenant=1&client_id=x&id_token_hint=x"),
	}))
	to, err = w.client.LogoutURL(t.Context(), w.catalog.held[providerID], keyring.Secret{}, home, start)
	u, parseErr := url.Parse(to)
	if err != nil || parseErr != nil || u.Query().Get("tenant") != "1" || u.Query().Get("client_id") != "client" || u.Query().Has("id_token_hint") {
		t.Errorf("an endpoint with a query of its own: %s, %v", to, err)
	}
	w = newWire(t, oidcrp.OIDC)
	w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{"end_session_endpoint": strconv.Quote(w.server.URL + "/logout?a=%zz")}))
	_, err = w.client.LogoutURL(t.Context(), w.catalog.held[providerID], keyring.Secret{}, home, start)
	w.broken(t, oidcrp.Result{}, err)
}
