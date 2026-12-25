package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// The library accepts one spelling of an origin and one of every base64url member.
// These tests hold the two rules to what a browser does: each asserts a
// measurement, and logs the version of the browser that was measured.

// The base64url members of PublicKeyCredential.toJSON(), for each ceremony.
var base64Members = map[string][]string{
	"registration": {"attestationObject", "authenticatorData", "clientDataJSON", "id", "publicKey", "rawId"},
	"assertion":    {"authenticatorData", "clientDataJSON", "id", "rawId", "signature", "userHandle"},
}

func awaitPromise(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }

func logVersion(t *testing.T, ctx context.Context) {
	t.Helper()
	run(t, ctx, "ask for the version", chromedp.ActionFunc(func(ctx context.Context) error {
		_, product, _, _, _, err := browser.GetVersion().Do(ctx)
		t.Logf("measured with %s", product)
		return err
	}))
}

// publicKeyCredential is what the page posts, as the strings it holds.
type publicKeyCredential struct {
	ID       string                     `json:"id"`
	RawID    string                     `json:"rawId"`
	Response map[string]json.RawMessage `json:"response"`
}

// coverage records which members were seen at a length where padding would show: a
// value whose length is a multiple of 3 has none in any encoding.
type coverage map[string]bool

// check requires that credential, the toJSON() of a ceremony, holds exactly the
// known base64url members, each in the one spelling of its bytes, and names origin.
func (c coverage) check(t *testing.T, ceremony string, credential []byte, origin string) {
	t.Helper()
	var p publicKeyCredential
	if err := json.Unmarshal(credential, &p); err != nil {
		t.Fatalf("decode %s: %v", credential, err)
	}
	members := map[string]string{"id": p.ID, "rawId": p.RawID}
	for name, raw := range p.Response {
		var s string
		if json.Unmarshal(raw, &s) == nil { // not the transports or the algorithm
			members[name] = s
		}
	}
	if got := slices.Sorted(maps.Keys(members)); !slices.Equal(got, base64Members[ceremony]) {
		t.Errorf("%s has the string members %q, want %q", ceremony, got, base64Members[ceremony])
	}
	for name, s := range members {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
			t.Errorf("%s: %s is not canonical base64url: %q", ceremony, name, s)
			continue
		}
		if len(b)%3 != 0 {
			c[ceremony+" "+name] = true
		}
		if name != "clientDataJSON" {
			continue
		}
		var data struct {
			Origin string `json:"origin"`
		}
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatalf("decode the client data %s: %v", b, err)
		}
		if data.Origin != origin {
			t.Errorf("%s: origin %q, want %q", ceremony, data.Origin, origin)
		}
	}
}

func TestChromeSendsCanonicalBase64URL(t *testing.T) {
	chrome := chromePath(t)
	startExample(t, buildExample(t))
	origin := strings.TrimSuffix(exampleURL, "/")
	seen := coverage{}

	t.Run("through the page", func(t *testing.T) {
		ctx := newBrowser(t, chrome)
		logVersion(t, ctx)
		addAuthenticator(t, ctx, true)
		run(t, ctx, "open the page", chromedp.Navigate(exampleURL))
		watchStatus(t, ctx)
		run(t, ctx, "record what the page posts", chromedp.Evaluate(`(() => {
			window.__posted = {};
			const send = window.fetch;
			window.fetch = (path, init) => {
				if (init && init.body && !(path in window.__posted)) window.__posted[path] = init.body;
				return send(path, init);
			};
		})()`, nil))
		run(t, ctx, "register",
			chromedp.SendKeys("#register-name", "visitor", chromedp.ByQuery),
			chromedp.Click("#register-form button", chromedp.ByQuery),
		)
		waitStatus(t, ctx, "Signed in as visitor", 1, "autofill sign-in")
		var posted map[string]string
		run(t, ctx, "read what the page posted", chromedp.Evaluate(`window.__posted`, &posted))
		for ceremony, path := range map[string]string{"registration": "/register/finish", "assertion": "/signin/finish"} {
			var body struct {
				Credential json.RawMessage `json:"credential"`
			}
			if err := json.Unmarshal([]byte(posted[path]), &body); err != nil {
				t.Fatalf("the page posted %q to %s: %v", posted[path], path, err)
			}
			seen.check(t, ceremony, body.Credential, origin)
		}
	})

	// Three registrations and a sign-in with each, for both key types, called from a
	// page of the example's origin that has no script: its own page keeps a request
	// pending, and a browser runs one at a time. The virtual authenticator holds
	// three discoverable credentials and refuses a fourth with NotAllowedError, so
	// each key type has a new one. In base64url the three challenges have three
	// lengths modulo 3, so the client data does too, and one of them shows padding
	// even when Chrome adds its extra member to some of them.
	for name, alg := range map[string]int{"ES256": -7, "Ed25519": -8} {
		t.Run("called with "+name, func(t *testing.T) {
			ctx := newBrowser(t, chrome)
			logVersion(t, ctx)
			addAuthenticator(t, ctx, false)
			run(t, ctx, "open a page without a script", chromedp.Navigate(exampleURL+"none"))
			var out []string
			run(t, ctx, "call create and get", chromedp.Evaluate(fmt.Sprintf(`(async () => {
				const random = (n) => crypto.getRandomValues(new Uint8Array(n));
				const out = [];
				for (const [handle, challenge] of [[1, 32], [32, 33], [64, 36]]) {
					const created = await navigator.credentials.create({ publicKey: {
						rp: { id: "localhost", name: "x" },
						user: { id: random(handle), name: "user", displayName: "user" },
						challenge: random(challenge),
						pubKeyCredParams: [{ type: "public-key", alg: %d }],
						authenticatorSelection: { residentKey: "required", userVerification: "required" },
					}});
					out.push(JSON.stringify(created.toJSON()));
					const got = await navigator.credentials.get({ publicKey: {
						rpId: "localhost",
						challenge: random(challenge),
						allowCredentials: [{ type: "public-key", id: created.rawId }],
						userVerification: "required",
					}});
					out.push(JSON.stringify(got.toJSON()));
				}
				return out;
			})()`, alg), &out, chromedp.EvalAsValue, awaitPromise))
			if len(out) != 6 {
				t.Fatalf("%d responses, want 6", len(out))
			}
			for i, credential := range out {
				seen.check(t, []string{"registration", "assertion"}[i%2], []byte(credential), origin)
			}
		})
	}

	for ceremony, members := range base64Members {
		for _, member := range members {
			if !seen[ceremony+" "+member] {
				t.Errorf("%s: %s was never seen at a length where padding would show", ceremony, member)
			}
		}
	}
}

// What webauthn.New relies on: a browser leaves out the default port of a scheme
// and no other, keeps every character of a host that New accepts, and writes the
// client data of a page in that one spelling, however the page was opened.
func TestChromeSerialisesOrigins(t *testing.T) {
	chrome := chromePath(t)

	t.Run("URL", func(t *testing.T) {
		startExample(t, buildExample(t))
		ctx := newBrowser(t, chrome)
		logVersion(t, ctx)
		run(t, ctx, "open a page", chromedp.Navigate(exampleURL+"none"))
		want := map[string]string{
			"https://app.example.test:443":  "https://app.example.test",
			"http://localhost:80":           "http://localhost",
			"https://app.example.test:80":   "https://app.example.test:80",
			"http://localhost:443":          "http://localhost:443",
			"https://app.example.test:8443": "https://app.example.test:8443",
		}
		for _, c := range "abcdefghijklmnopqrstuvwxyz0123456789" + `!"$&'()+,-.;=_~` {
			host := "https://a" + string(c) + "b.example.test"
			want[host] = host
		}
		asked, err := json.Marshal(slices.Sorted(maps.Keys(want)))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]string
		run(t, ctx, "serialize origins", chromedp.Evaluate(
			`Object.fromEntries(`+string(asked)+`.map((o) => { try { return [o, new URL(o).origin]; } catch (e) { return [o, String(e)]; } }))`, &got))
		for o, w := range want {
			if got[o] != w {
				t.Errorf("new URL(%q).origin = %q, want %q", o, got[o], w)
			}
		}
		// What New refuses in a host although Go's parser takes it: Chrome escapes
		// the first and refuses the others.
		for c, want := range map[string]string{
			"*": "https://a%2Ab.example.test", "<": "refused", ">": "refused", "]": "refused", "%25": "refused",
		} {
			host := "https://a" + c + "b.example.test"
			var o string
			run(t, ctx, "serialize an origin", chromedp.Evaluate(fmt.Sprintf(`(() => { try { return new URL(%q).origin; } catch (e) { return "refused"; } })()`, host), &o))
			if o != want {
				t.Errorf("new URL(%q).origin = %q, want %q", host, o, want)
			}
		}
	})

	t.Run("client data", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		ctx := newBrowser(t, chrome,
			chromedp.Flag("ignore-certificate-errors", true),
			chromedp.Flag("host-resolver-rules", "MAP * "+server.Listener.Addr().String()))
		logVersion(t, ctx)
		addAuthenticator(t, ctx, false)
		run(t, ctx, "open the page by another spelling", chromedp.Navigate("HTTPS://user@APP.EXAMPLE.TEST:443/"))
		var credential string
		run(t, ctx, "register", chromedp.Evaluate(`(async () => {
			const created = await navigator.credentials.create({ publicKey: {
				rp: { id: "example.test", name: "x" },
				user: { id: new Uint8Array(4), name: "user", displayName: "user" },
				challenge: new Uint8Array(16),
				pubKeyCredParams: [{ type: "public-key", alg: -7 }],
			}});
			return JSON.stringify(created.toJSON());
		})()`, &credential, chromedp.EvalAsValue, awaitPromise))
		coverage{}.check(t, "registration", []byte(credential), "https://app.example.test")
	})
}
