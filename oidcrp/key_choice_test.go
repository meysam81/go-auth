package oidcrp_test

import (
	"crypto/ecdsa"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// What a token header and a published key say of themselves decides whether the key is
// tried: a key meant for something else verifies nothing, also when it signed the token.
func TestKeys_SelectionByHeaderAndKeyFields(t *testing.T) {
	t.Parallel()
	k := newKey(t)
	for name, tc := range map[string]struct {
		set    func(other *ecdsa.PrivateKey) string
		header string
		ok     bool
	}{
		"no kid, one key":           {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a"`)) }, unnamed, true},
		"unknown kid":               {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a"`)) }, `{"alg":"ES256","kid":"b"}`, false},
		"kid twice, second signed":  {func(o *ecdsa.PrivateKey) string { return keySet(publicKey(o, `"kid":"a"`), publicKey(k, `"kid":"a"`)) }, `{"alg":"ES256","kid":"a"}`, true},
		"empty kid, named key":      {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a"`)) }, `{"alg":"ES256","kid":""}`, false},
		"use enc":                   {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a","use":"enc"`)) }, `{"alg":"ES256","kid":"a"}`, false},
		"key_ops without verify":    {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a","key_ops":["sign"]`)) }, `{"alg":"ES256","kid":"a"}`, false},
		"alg of the key another":    {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a","alg":"ES384"`)) }, `{"alg":"ES256","kid":"a"}`, false},
		"header alg of another kty": {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":"a"`)) }, `{"alg":"RS256","kid":"a"}`, false},
		"kid not a string":          {func(*ecdsa.PrivateKey) string { return keySet(publicKey(k, `"kid":7`)) }, unnamed, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, oidcrp.OIDC)
			w.reply("/keys", http.StatusOK, tc.set(newKey(t)))
			res, err := w.signedBy(k, tc.header)
			if tc.ok {
				w.accepted(t, res, err)
			} else {
				w.invalid(t, res, err, audit.ReasonSignature)
			}
		})
	}
}

// One issuer with two client ids: a token for one never verifies for the other. And a
// key-set URL on a host the pinned client does not dial is a fault.
func TestKeys_IsolationBetweenProviders(t *testing.T) {
	t.Parallel()
	const second = "second"
	w := newWire(t, oidcrp.OIDC)
	w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) {
		p.ID, p.RedirectURI, p.ClientID = second, callbackURI+"/"+second, "other-client"
	}))
	b := w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = second })
	w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
	res, err := w.finish(w.back(b), route(second))
	w.invalid(t, res, err, audit.ReasonClaims)

	// Two issuers behind one key-set URL: a token of one is none of the other.
	w = newWire(t, oidcrp.OIDC)
	issuer := w.server.URL + "/b"
	w.reply("/b/.well-known/openid-configuration", http.StatusOK, w.discovery(map[string]string{"issuer": strconv.Quote(issuer)}))
	w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.Issuer, p.RedirectURI = second, issuer, callbackURI+"/"+second }))
	b = w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = second })
	w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
	res, err = w.finish(w.back(b), route(second))
	w.invalid(t, res, err, audit.ReasonClaims)

	w = newWire(t, oidcrp.OIDC)
	w.reply("/.well-known/openid-configuration", http.StatusOK, w.discovery(map[string]string{"jwks_uri": `"https://other.example/keys"`}))
	res, err = w.signIn(nil)
	w.broken(t, res, err)
}

// A clock that jumps ahead and is corrected refuses nothing for ever, and a floor set in
// the wrong time opens again.
func TestKeys_ClockJumpAndCorrection(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)
	w.clock.move(1000 * time.Hour)
	res, err = w.signedBy(newKey(t), `{"alg":"ES256","kid":"x"}`)
	w.invalid(t, res, err, audit.ReasonSignature)
	w.clock.move(-1000 * time.Hour)
	next := newKey(t)
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.accepted(t, res, err)
}

// 150 providers, each with documents near the body cap: what stays on the heap is what
// the documented bounds allow, whatever was thrown away while reading.
func TestKeys_HeapStaysBounded(t *testing.T) { //nolint:paralleltest // it reads the heap of the process
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	const providers = 150
	w := newWire(t, oidcrp.OIDC)
	long := strings.Repeat("m", 100<<10)
	pad := `"` + strings.Repeat("p", 800<<10) + `"`
	w.serve("/.well-known/openid-configuration", func(rw http.ResponseWriter, r *http.Request) {
		http.NotFound(rw, r)
	})
	live := func() uint64 {
		var m runtime.MemStats
		for range 3 {
			runtime.GC()
		}
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	for i := range providers {
		id := "p" + strconv.Itoa(i)
		issuer := w.server.URL + "/" + id
		w.serve("/"+id+"/.well-known/openid-configuration", func(rw http.ResponseWriter, _ *http.Request) {
			body := w.discovery(map[string]string{
				"issuer": strconv.Quote(issuer), "unused": pad,
				"token_endpoint_auth_methods_supported": `["` + long + `","` + long + `"]`,
			})
			if _, err := rw.Write([]byte(body)); err != nil {
				return
			}
		})
		w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) { p.ID, p.Issuer = id, issuer }))
	}
	before := live()
	for i := range providers {
		w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = "p" + strconv.Itoa(i) })
	}
	w.flows.set(func() { w.flows.puts = nil })
	w.log.take()
	w.server.CloseClientConnections()
	after := live()
	count, weight := w.client.Held()
	grown := int64(after) - int64(before)
	t.Logf("held %d documents weighing %d KiB; heap grew by %d KiB", count, weight>>10, grown>>10)
	if weight > oidcrp.MaxHeld || after > before+2*oidcrp.MaxHeld {
		t.Errorf("held %d bytes, and the heap grew by %d", weight, grown)
	}
}
