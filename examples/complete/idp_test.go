package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// serveIDP starts the program's own provider on a port of its own.
func serveIDP(t testing.TB, now func() time.Time) *idp {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	own, err := newIDP(srv.Listener.Addr().String(), testOrigin, now)
	if err != nil {
		t.Fatal(err)
	}
	// The server of the program, with its limits and its certificate.
	srv.Config = own.server()
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = srv.Config.TLSConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return own
}

// visit is the browser at the program's own provider. It returns the address the provider
// sends it to.
func (i *idp) visit(t testing.TB, to string) string {
	t.Helper()
	outbound, err := i.outbound()
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, to, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	page, err := outbound.HTTP().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = page.Body.Close(); err != nil || page.StatusCode != http.StatusFound {
		t.Fatalf("the provider answers %d, %v", page.StatusCode, err)
	}
	return page.Header.Get("Location")
}

func TestIDP_SignsInItsOneIdentity(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	b := w.browser()
	b.signInWithProvider().want(http.StatusOK)
	got := b.me()
	if got.Address != w.shared.own.identity.Address || len(got.Identities) != 1 || got.Identities[0].Provider != providerID {
		t.Fatalf("the settings show %+v", got)
	}
}

// The stand-in checks nothing, so it must not become a way to send a browser, and a code,
// wherever a link says (CWE-601).
func TestIDP_NeverRedirectsWhereTheRequestSays(t *testing.T) {
	t.Parallel()
	own := serveIDP(t, time.Now)
	q := url.Values{"redirect_uri": {"https://evil.example/"}, "state": {"a&redirect_uri=https://evil.example/#x"}, "nonce": {"n"}}
	to, err := url.Parse(own.visit(t, own.issuer+idpAuthor+"?"+q.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	if to.Scheme+"://"+to.Host+to.Path != testOrigin+callbackPath+providerID || to.Query().Get("state") != q.Get("state") || to.Fragment != "" {
		t.Fatalf("the browser is sent to %s", to)
	}
}

// Its address is in the issuer, which every link holds: the issuer is the same at the next
// start, and the key is not.
func TestIDP_IssuerOutlivesAStart(t *testing.T) {
	t.Parallel()
	var made [2]*idp
	for i := range made {
		var err error
		if made[i], err = newIDP("127.0.0.1:8443", testOrigin, time.Now); err != nil {
			t.Fatal(err)
		}
	}
	if made[0].issuer != "https://127.0.0.1:8443" || made[0].issuer != made[1].issuer || made[0].key.Equal(made[1].key) {
		t.Fatalf("the issuers are %s and %s", made[0].issuer, made[1].issuer)
	}
	if _, err := newIDP("no port", testOrigin, time.Now); err == nil {
		t.Error("an address without a port is taken")
	}
	named, err := newIDP("localhost:8443", testOrigin, time.Now)
	if err != nil || named.cert.Leaf.VerifyHostname("localhost") != nil {
		t.Errorf("a name: %v", errors.Join(err, named.cert.Leaf.VerifyHostname("localhost")))
	}
}

func claimsOf(t testing.TB, signed string) idpClaims {
	t.Helper()
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c idpClaims
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIDP_SignsForTheNonceOfTheCode(t *testing.T) {
	t.Parallel()
	own := serveIDP(t, time.Now)
	signed, err := own.sign("the nonce")
	if err != nil {
		t.Fatal(err)
	}
	if c := claimsOf(t, signed); c.Nonce != "the nonce" || c.Issuer != own.issuer || c.Expires-c.IssuedAt != 300 {
		t.Fatalf("the claims are %+v", c)
	}
}
