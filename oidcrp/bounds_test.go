package oidcrp_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// fetches are the five requests of the package, each with its path on a wire.
var fetches = []struct {
	name     string
	at       oidcrptest.Fetch
	profile  oidcrptest.Profile
	protocol oidcrp.Protocol
	path     string
}{
	{"discovery", oidcrptest.DiscoveryFetch, oidcrptest.GenericOIDC, oidcrp.OIDC, wellKnown},
	{"keys", oidcrptest.KeysFetch, oidcrptest.GenericOIDC, oidcrp.OIDC, "/keys"},
	{"token, OIDC", oidcrptest.TokenFetch, oidcrptest.GenericOIDC, oidcrp.OIDC, "/token"},
	{"token, OAuth 2.0", oidcrptest.TokenFetch, oidcrptest.GitHubProfile, oidcrp.OAuth2, "/token"},
	{"user", oidcrptest.UserFetch, oidcrptest.GitHubProfile, oidcrp.OAuth2, "/user"},
	{"emails", oidcrptest.EmailsFetch, oidcrptest.GitHubProfile, oidcrp.OAuth2, "/emails"},
}

// CWE-770, CWE-601: a body has a cap and a redirect is no answer, on every fetch.
// The bent answer holds the honest one, so ignoring the bend would succeed.
func TestBounds_EveryFetch(t *testing.T) {
	t.Parallel()
	for _, f := range fetches {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			for _, attack := range []oidcrptest.Attack{oidcrptest.OversizeResponse, oidcrptest.RedirectingResponse} {
				r := newRig(t, f.profile)
				r.idp.ArmAt(f.at, attack)
				b, err := r.tryBegin()
				if f.at == oidcrptest.DiscoveryFetch {
					r.broken(t, oidcrp.Result{}, err)
				} else {
					request := r.visit(b)
					r.log.take()
					res, err := r.finish(request)
					if f.at == oidcrptest.UserFetch && attack == oidcrptest.RedirectingResponse {
						r.invalid(t, res, err, audit.ReasonClaims) // any answer but a 200 is no account
					} else {
						r.broken(t, res, err)
					}
				}
				if n := received(r.idp, "/moved"); n != 0 {
					t.Errorf("attack %d: the target of the redirect received %d requests", attack, n)
				}
			}

			// Under a cap above 1 MiB too, whatever a decoder would stop at.
			const most = 3 << 20
			w := newWireWith(t, f.protocol, nil, boundsOf(0, most))
			honest := w.honest(nil)
			for size, ok := range map[int]bool{most: true, most + 1: false} {
				w.prepare(honest, f.path, func(body string) string { return body + strings.Repeat(" ", size-len(body)) })
				w.clock.move(2 * time.Hour)
				res, err := w.whole()
				if ok {
					w.accepted(t, res, err)
				} else {
					w.broken(t, res, err)
				}
			}
		})
	}
}

// honest are the bodies of the paths a flow asks, but the ID token.
func (w *wire) honest(discovery map[string]string) map[string]string {
	return map[string]string{
		wellKnown: w.discovery(discovery), "/keys": keySet(publicKey(w.key, `"kid":"k1"`)), "/token": "",
		"/user": `{"id":1}`, "/emails": `[{"email":"a@b.test","primary":true,"verified":true}]`,
	}
}

// prepare answers with the honest bodies, the one at bent changed by bend. The
// token endpoint answers for the newest flow.
func (w *wire) prepare(honest map[string]string, bent string, bend func(string) string) {
	for path, body := range honest {
		w.serve(path, func(rw http.ResponseWriter, _ *http.Request) {
			if path == "/token" {
				body = w.tokenBody()
			}
			if path == bent {
				body = bend(body)
			}
			if _, err := rw.Write([]byte(body)); err != nil {
				return
			}
		})
	}
}

// tokenBody answers for the flow that was put last.
func (w *wire) tokenBody() string {
	_, nonce, _ := strings.Cut(string(w.flows.last().flow.Payload), `"nonce":"`)
	nonce, _, _ = strings.Cut(nonce, `"`)
	raw := signES256(w.t, w.key, headerES256, w.claims(nonce, nil))
	return object(map[string]string{"access_token": strconv.Quote(random(w.t)), "token_type": `"bearer"`, "id_token": strconv.Quote(raw)}, nil)
}

// whole runs both legs, and returns the error of the first that fails.
func (w *wire) whole() (oidcrp.Result, error) {
	w.t.Helper()
	b, err := w.tryBegin()
	if err != nil {
		return oidcrp.Result{}, err
	}
	return w.finish(w.back(b))
}

// CWE-400: a provider that never answers costs the Timeout of the client.
func TestFetch_SlowProvider(t *testing.T) {
	t.Parallel()
	for _, f := range fetches {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			w := newWireWith(t, f.protocol, nil, boundsOf(3*time.Second, 0))
			w.prepare(w.honest(nil), "", nil)
			over := make(chan struct{})
			t.Cleanup(func() { close(over) })
			w.serve(f.path, func(http.ResponseWriter, *http.Request) { <-over })
			res, err := w.whole()
			w.broken(t, res, err)
			if w.seen(f.path) != 1 {
				t.Errorf("the slow endpoint was asked %d times (%v)", w.seen(f.path), err)
			}
		})
	}
}

// An answer that was cut, or encoded once more, is never read as an answer.
func TestFetch_TruncatedAndDoublyEncoded(t *testing.T) {
	t.Parallel()
	for _, f := range fetches {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, f.protocol)
			honest := w.honest(nil)
			w.prepare(honest, "", nil)
			res, err := w.whole()
			w.accepted(t, res, err)
			bends := map[string]func(string) string{
				"a JSON text": strconv.Quote,
				"a form":      func(s string) string { return url.Values{"json": {s}}.Encode() },
				"in a list":   func(s string) string { return "[" + s + "]" },
				"after a BOM": func(s string) string { return "\ufeff" + s },
			}
			for tenth := range 10 {
				bends[fmt.Sprintf("cut at %d tenths", tenth)] = func(s string) string { return s[:len(s)*tenth/10] }
			}
			for name, bend := range bends {
				w.prepare(honest, f.path, bend)
				w.clock.move(2 * time.Hour)
				before := w.seen(f.path)
				res, err := w.whole()
				if err == nil || !zero(res) {
					t.Errorf("%s: %+v, %v", name, res, err)
				}
				if w.seen(f.path) != before+1 {
					t.Errorf("%s: the endpoint was asked %d times", name, w.seen(f.path)-before)
				}
			}
		})
	}
}

// CWE-770: a list or an object of more than 1024 is refused, also where go-oidc or
// go-jose would decode it into a container of its own, and where nothing reads it.
func TestBounds_ListsTheLibrariesDecode(t *testing.T) {
	t.Parallel()
	objectOf := func(n int, value string) string {
		b := make([]string, n)
		for i := range b {
			b[i] = `"s` + strconv.Itoa(i) + `":` + value
		}
		return "{" + strings.Join(b, ",") + "}"
	}
	for name, claims := range map[string]map[string]string{
		"_claim_sources":           {"_claim_sources": objectOf(1025, "{}")},
		"_claim_sources, any case": {"_CLAIM_SOURCES": objectOf(1025, "{}")},
		"_claim_names": {
			"_claim_names": objectOf(1025, `"a"`), "_claim_sources": `{"a":{}}`,
		},
		"AUD beside aud":       {"AUD": `["client"` + strings.Repeat(`,""`, 1024) + `]`},
		"amr":                  {"amr": `["pwd"` + strings.Repeat(`,"otp"`, 1024) + `]`},
		"groups, read by none": {"groups": `[0` + strings.Repeat(`,0`, 1024) + `]`},
		"deep inside a claim":  {"a": `{"b":[{"c":[0` + strings.Repeat(`,0`, 1024) + `]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, oidcrp.OIDC)
			res, err := w.signIn(claims)
			w.invalid(t, res, err, audit.ReasonSignature)
		})
	}
	t.Run("1024 of each", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		res, err := w.signIn(map[string]string{
			"amr": `["pwd"` + strings.Repeat(`,"otp"`, 1023) + `]`, "groups": `[0` + strings.Repeat(`,0`, 1023) + `]`,
			"_claim_sources": objectOf(1024, "{}"),
		})
		w.accepted(t, res, err)
		if n := len(res.Verified.Upstream.AMR); n != 1024 {
			t.Errorf("%d methods, want 1024", n)
		}
	})
	t.Run("the header of an ID token", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		for n, ok := range map[int]bool{1023: true, 1024: false} {
			header := `{"alg":"ES256","kid":"k1","more":[0` + strings.Repeat(`,0`, n) + `]}`
			res, err := w.signedBy(w.key, header)
			if ok {
				w.accepted(t, res, err)
			} else {
				w.invalid(t, res, err, audit.ReasonSignature)
			}
		}
	})
	t.Run("a header of 64 KiB", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		const bare = `{"alg":"ES256","kid":"k1","pad":""}`
		for size, ok := range map[int]bool{64 << 10: true, 64<<10 + 1: false} {
			res, err := w.signedBy(w.key, strings.Replace(bare, `""`, `"`+strings.Repeat("a", size-len(bare))+`"`, 1))
			if ok {
				w.accepted(t, res, err)
			} else {
				w.invalid(t, res, err, audit.ReasonSignature)
			}
		}
	})
	t.Run("a document", func(t *testing.T) {
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		for n, ok := range map[int]bool{1023: true, 1024: false} {
			w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{"scopes_supported": `[""` + strings.Repeat(`,""`, n) + `]`}))
			w.clock.move(2 * time.Hour)
			_, err := w.tryBegin()
			if ok && err != nil {
				t.Errorf("1024 scopes: %v", err)
			} else if !ok {
				w.broken(t, oidcrp.Result{}, err)
			}
		}
	})
	t.Run("x5c of a key", func(t *testing.T) { // such a key is passed over, like any that does not parse
		t.Parallel()
		w := newWire(t, oidcrp.OIDC)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "k"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, w.key.Public(), w.key)
		if err != nil {
			t.Fatal(err)
		}
		entry := strconv.Quote(base64.StdEncoding.EncodeToString(der))
		x5c := `"x5c":[` + entry + strings.Repeat(","+entry, 1024) + `]`
		w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1","use":"sig",`+x5c)))
		res, err := w.signIn(nil)
		w.invalid(t, res, err, audit.ReasonSignature)
	})
}
