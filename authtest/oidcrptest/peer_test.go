package oidcrptest_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
)

func TestPeer_OwnState(t *testing.T) {
	t.Parallel()
	first := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
	a := open(t, first, oidcrptest.GenericOIDC)
	b := open(t, first.Peer("b/", oidcrptest.GenericOIDC), oidcrptest.GenericOIDC)
	c := open(t, b.idp.Peer("c", oidcrptest.MicrosoftProfile), oidcrptest.MicrosoftProfile)
	if b.p.Issuer != a.p.Issuer+"/b/" || c.p.Issuer != a.p.Issuer+"/b/c/{tenantid}/v2.0" {
		t.Errorf("issuers %s, %s, %s", a.p.Issuer, b.p.Issuer, c.p.Issuer)
	}
	if a.p.ClientID == b.p.ClientID || a.p.ClientSecret.Reveal() == b.p.ClientSecret.Reveal() {
		t.Error("two peers share a client")
	}
	if first.Client() != b.idp.Client() {
		t.Error("a peer has a client of its own")
	}
	seen := map[string]bool{}
	for _, r := range []*party{a, b, c} {
		for _, k := range r.keys() {
			if n := modulus(k.Key).String(); seen[k.KeyID] || seen[n] {
				t.Error("two peers share a key")
			} else {
				seen[k.KeyID], seen[n] = true, true
			}
		}
	}
	first.SignIn(oidcrptest.Identity{Subject: "of a"})
	b.idp.Arm(oidcrptest.WrongAudience)
	if id := a.flow(); id.claims["sub"] != "of a" || id.claims["aud"] != a.p.ClientID || id.claims["iss"] != a.p.Issuer {
		t.Errorf("the first: %v", id.claims)
	}
	if id := b.flow(); id.claims["sub"] != "7" || id.claims["aud"] == b.p.ClientID || id.claims["iss"] != b.p.Issuer {
		t.Errorf("the second: %v", id.claims)
	}
	if status, got := b.redeem(b.form(a.come().Get("code")), nil); status != http.StatusBadRequest {
		t.Errorf("a code of a peer: %d %v", status, got)
	}
	for _, q := range first.Requests() {
		if strings.HasPrefix(q.Path, "/b/") {
			t.Errorf("a request of a peer is recorded: %+v", q)
		}
	}
	if status, _ := a.do(http.MethodGet, a.p.Issuer+"/nothing", nil, nil); status != http.StatusNotFound {
		t.Errorf("a path nobody has: %d", status)
	}
}
