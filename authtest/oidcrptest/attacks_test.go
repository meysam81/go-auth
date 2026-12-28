package oidcrptest_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
)

// forgedID checks one claim or header of the ID token of a flow under attack.
func forgedID(want func(r *party, id opened) bool) func(*testing.T, *party) {
	return func(t *testing.T, r *party) {
		t.Helper()
		if id := r.flow(); !want(r, id) {
			t.Errorf("header %v, claims %v, key %+v", id.header, id.claims, id.by)
		}
	}
}

// claim checks one claim of a token whose signature is good.
func claim(name string, want any) func(*testing.T, *party) {
	return forgedID(func(_ *party, id opened) bool { return id.by != nil && id.claims[name] == want })
}

// callbackWith checks the query the browser comes back with.
func callbackWith(want func(*party, url.Values) bool) func(*testing.T, *party) {
	return func(t *testing.T, r *party) {
		t.Helper()
		if q := r.come(); !want(r, q) {
			t.Errorf("came back with %v", q)
		}
	}
}

func unix(d time.Duration) any { return float64(now.Add(d).Unix()) }

func bearing(r *party) func(*http.Request) {
	_, got := r.redeem(r.form(r.come().Get("code")), nil)
	return func(q *http.Request) { q.Header.Set("Authorization", "Bearer "+got["access_token"].(string)) } //nolint:errcheck,forcetypeassert // a panic fails the test
}

func otherIssuer(id opened, r *party) bool { return id.claims["iss"] != r.p.Issuer }

// signedWith reports whether k verifies the RS256 signature of raw.
func signedWith(raw string, k published) bool {
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return false
	}
	_, err = jws.Verify(k.Key)
	return err == nil
}

func parties(id opened, r *party) bool {
	aud, ok := id.claims["aud"].([]any)
	return ok && len(aud) == 2 && slices.Contains(aud, any(r.p.ClientID))
}

// Every attack, read without oidcrp: the forged bytes are what the name says.
func TestIdP_AttacksChangeWhatTheyName(t *testing.T) {
	t.Parallel()
	type row struct {
		on    oidcrptest.Profile
		check func(*testing.T, *party)
	}
	const generic, microsoft, github = oidcrptest.GenericOIDC, oidcrptest.MicrosoftProfile, oidcrptest.GitHubProfile
	moved := func(t *testing.T, r *party) {
		t.Helper()
		status, body := r.do(http.MethodGet, r.p.Issuer+"/.well-known/openid-configuration", nil, nil)
		if status != http.StatusFound || !strings.Contains(string(body), `"issuer"`) {
			t.Errorf("answered %d %s, want a redirect with the honest body", status, body)
		}
	}
	rows := map[oidcrptest.Attack]row{
		oidcrptest.NoAttack: {generic, claim("sub", "7")},

		oidcrptest.AlgorithmNone: {generic, forgedID(func(_ *party, id opened) bool {
			return id.header["alg"] == "none" && strings.HasSuffix(id.raw, ".")
		})},
		oidcrptest.HMACWithPublicKey: {generic, forgedID(func(r *party, id opened) bool {
			input, signature := id.raw[:strings.LastIndexByte(id.raw, '.')], id.raw[strings.LastIndexByte(id.raw, '.')+1:]
			for _, k := range r.keys() {
				der, err := x509.MarshalPKIXPublicKey(k.Key)
				if err != nil {
					return false
				}
				mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
				mac.Write([]byte(input))
				if base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) == signature {
					return id.header["alg"] == "HS256"
				}
			}
			return false
		})},
		oidcrptest.UnknownKeyID: {generic, forgedID(func(r *party, id opened) bool {
			return id.by != nil && !slices.ContainsFunc(r.keys(), func(k published) bool { return k.KeyID == id.header["kid"] })
		})},
		oidcrptest.SwappedKeyID: {generic, forgedID(func(r *party, id opened) bool {
			return id.by != nil && id.by.KeyID != id.header["kid"] && slices.ContainsFunc(r.keys(), func(k published) bool { return k.KeyID == id.header["kid"] && k.Use == "sig" })
		})},
		oidcrptest.MultipleSignatures: {generic, func(t *testing.T, r *party) {
			_, got := r.redeem(r.form(r.come().Get("code")), nil)
			if raw, ok := got["id_token"].(string); !ok || strings.Count(raw, `"signature"`) != 2 || !strings.HasPrefix(raw, "{") {
				t.Errorf("ID token %v", got["id_token"])
			}
		}},
		oidcrptest.ForeignKeyIssuer: {microsoft, forgedID(func(r *party, id opened) bool {
			return id.by != nil && id.by.issuer != r.p.Issuer && id.by.issuer != id.claims["iss"] && id.by.issuer != ""
		})},
		oidcrptest.DisallowedAlgorithm: {generic, forgedID(func(_ *party, id opened) bool { return id.by != nil && id.header["alg"] == "RS512" })},
		oidcrptest.EncryptionKey: {generic, forgedID(func(_ *party, id opened) bool {
			return id.by != nil && id.by.Use == "enc" && id.by.KeyID == id.header["kid"]
		})},
		oidcrptest.SharedKeyID: {generic, func(t *testing.T, r *party) {
			t.Helper()
			id := r.flow()
			all := r.keys()
			same := func(k published) bool { return k.KeyID == id.header["kid"] && k.Use == "sig" }
			if id.header["kid"] == nil || len(all) != 128 || slices.ContainsFunc(all, func(k published) bool { return !same(k) }) {
				t.Errorf("header %v, %d keys", id.header, len(all))
			}
			signers := 0
			for _, k := range all {
				if signedWith(id.raw, k) {
					signers++
				}
			}
			if signers != 1 || !signedWith(id.raw, all[len(all)-1]) {
				t.Errorf("%d of the keys signed it, want the last alone", signers)
			}
			r.idp.OmitKeyID()
			id, all = r.flow(), r.keys()
			if _, named := id.header["kid"]; named || len(all) != 128 || slices.ContainsFunc(all, func(k published) bool { return k.KeyID != "" }) {
				t.Errorf("without ids: header %v, %d keys", id.header, len(all))
			}
		}},

		oidcrptest.ForeignTenant: {microsoft, forgedID(func(r *party, id opened) bool {
			return id.by != nil && id.claims["tid"] == tenant && !strings.Contains(id.claims["iss"].(string), tenant) && strings.HasSuffix(id.claims["iss"].(string), "/v2.0") //nolint:errcheck,forcetypeassert // a panic fails the test
		})},
		oidcrptest.ConsumerTenant: {microsoft, forgedID(func(_ *party, id opened) bool {
			const consumers = "9188040d-6c67-4c5b-b112-36a304b66dad"
			return id.by != nil && id.claims["tid"] == consumers && strings.Contains(id.claims["iss"].(string), consumers) //nolint:errcheck,forcetypeassert // a panic fails the test
		})},
		oidcrptest.WrongIssuer:          {generic, forgedID(func(r *party, id opened) bool { return id.by != nil && otherIssuer(id, r) })},
		oidcrptest.WrongAudience:        {generic, claim("aud", "another-client")},
		oidcrptest.WrongAuthorizedParty: {generic, claim("azp", "another-client")},
		oidcrptest.MissingAuthorizedParty: {generic, forgedID(func(r *party, id opened) bool {
			_, present := id.claims["azp"]
			return parties(id, r) && !present
		})},
		oidcrptest.NullAuthorizedParty: {generic, forgedID(func(r *party, id opened) bool {
			azp, present := id.claims["azp"]
			return parties(id, r) && present && azp == nil
		})},
		oidcrptest.NonStringAuthorizedParty: {generic, forgedID(func(r *party, id opened) bool {
			azp, ok := id.claims["azp"].([]any)
			return parties(id, r) && ok && slices.Equal(azp, []any{r.p.ClientID})
		})},
		oidcrptest.ExpiredIDToken:  {generic, claim("exp", unix(-time.Hour))},
		oidcrptest.MissingIssuedAt: {generic, claim("iat", nil)},
		oidcrptest.StaleIssuedAt:   {generic, claim("iat", unix(-time.Hour))},
		// Its exp lies later still, so that only iat can refuse it.
		oidcrptest.FutureIssuedAt: {generic, forgedID(func(_ *party, id opened) bool {
			return id.by != nil && id.claims["iat"] == unix(time.Hour) && id.claims["exp"] == unix(2*time.Hour)
		})},
		oidcrptest.FutureNotBefore: {generic, claim("nbf", unix(time.Hour))},
		oidcrptest.MissingNonce:    {generic, claim("nonce", nil)},
		oidcrptest.WrongNonce: {generic, forgedID(func(r *party, id opened) bool {
			return id.by != nil && id.claims["nonce"] != nil && id.claims["nonce"] != r.nonce
		})},
		oidcrptest.MissingSubject: {generic, claim("sub", nil)},
		oidcrptest.MissingIDToken: {generic, func(t *testing.T, r *party) {
			if status, got := r.redeem(r.form(r.come().Get("code")), nil); status != http.StatusOK || got["id_token"] != nil || got["access_token"] == nil {
				t.Errorf("token endpoint: %d %v", status, got)
			}
		}},

		oidcrptest.ResponseIssuerMixUp: {generic, callbackWith(func(r *party, q url.Values) bool {
			return strings.HasPrefix(q.Get("iss"), "https://") && !strings.HasPrefix(q.Get("iss"), r.p.Issuer+"//") && q.Get("iss") != r.p.Issuer
		})},
		oidcrptest.WrongResponseIssuer: {generic, callbackWith(func(r *party, q url.Values) bool { return q.Get("iss") == r.p.Issuer+"/" })},
		oidcrptest.MissingResponseIssuer: {generic, callbackWith(func(r *party, q url.Values) bool {
			return !q.Has("iss") && r.meta["authorization_response_iss_parameter_supported"] == true
		})},
		oidcrptest.DuplicatedParameter: {generic, callbackWith(func(_ *party, q url.Values) bool { return len(q["code"]) == 2 })},
		oidcrptest.CodeAndError:        {generic, callbackWith(func(_ *party, q url.Values) bool { return q.Get("code") != "" && q.Get("error") == "access_denied" })},
		oidcrptest.ProviderDenied: {generic, callbackWith(func(r *party, q url.Values) bool {
			return !q.Has("code") && q.Get("error") == "access_denied" && q.Get("iss") == r.p.Issuer && q.Get("state") == "state-1"
		})},
		oidcrptest.FormPostResponse: {generic, func(t *testing.T, r *party) {
			request, err := r.idp.Authorize(r.ask(func(q url.Values) { q.Set("state", `"<+&'`) }), &http.Cookie{Name: "a", Value: "b"}) //nolint:gosec // G124: a cookie of the test
			if err != nil {
				t.Fatal(err)
			}
			if err = request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if request.Method != http.MethodPost || request.PostForm.Get("code") == "" || request.PostForm.Get("state") != `"<+&'` || request.URL.RawQuery != "" || len(request.Cookies()) != 1 {
				t.Errorf("came back with %s %s %v", request.Method, request.URL, request.PostForm)
			}
		}},

		oidcrptest.DiscoveryIssuerMismatch: {generic, func(t *testing.T, r *party) {
			r.discover()
			if r.meta["issuer"] == r.p.Issuer || r.meta["issuer"] == nil {
				t.Errorf("discovery %v", r.meta)
			}
		}},
		oidcrptest.OversizeResponse: {generic, func(t *testing.T, r *party) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.p.Issuer+"/.well-known/openid-configuration", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := r.idp.Client().Do(req); err == nil {
				t.Errorf("a body of %d bytes fits the cap", resp.ContentLength)
				if err = resp.Body.Close(); err != nil {
					t.Error(err)
				}
			}
		}},
		oidcrptest.RedirectingResponse: {generic, moved},
		oidcrptest.RotatedKeys: {generic, func(t *testing.T, r *party) {
			first := r.flow()
			r.idp.Arm(oidcrptest.RotatedKeys)
			second := r.flow()
			if first.by == nil || second.by == nil || first.header["kid"] == second.header["kid"] || slices.ContainsFunc(r.keys(), func(k published) bool { return k.KeyID == first.header["kid"] }) {
				t.Errorf("signed by %v, then by %v", first.header, second.header)
			}
		}},
		oidcrptest.WithdrawnKey: {generic, forgedID(func(r *party, id opened) bool {
			return id.by == nil && id.header["alg"] == "RS256" && len(r.keys()) == 2
		})},

		oidcrptest.ErrorInOKBody: {github, func(t *testing.T, r *party) {
			if status, got := r.redeem(r.form(r.come().Get("code")), nil); status != http.StatusOK || got["error"] != "bad_verification_code" {
				t.Errorf("token endpoint: %d %v", status, got)
			}
		}},
		oidcrptest.BadGrant: {generic, func(t *testing.T, r *party) {
			if status, got := r.redeem(r.form(r.come().Get("code")), nil); status != http.StatusBadRequest || got["error"] != "invalid_grant" {
				t.Errorf("token endpoint: %d %v", status, got)
			}
		}},
		oidcrptest.UserWithoutID: {github, func(t *testing.T, r *party) {
			if status, body := r.do(http.MethodGet, r.p.Endpoints.User, nil, bearing(r)); status != http.StatusOK || strings.Contains(string(body), `"id"`) {
				t.Errorf("user: %d %s", status, body)
			}
		}},
		oidcrptest.UnavailableUser: {github, func(t *testing.T, r *party) {
			if status, _ := r.do(http.MethodGet, r.p.Endpoints.User, nil, bearing(r)); status != http.StatusServiceUnavailable {
				t.Errorf("user: %d", status)
			}
		}},
		oidcrptest.RateLimitedEmails: {github, func(t *testing.T, r *party) {
			if status, _ := r.do(http.MethodGet, r.p.Endpoints.Emails, nil, bearing(r)); status != http.StatusForbidden {
				t.Errorf("emails: %d", status)
			}
		}},
	}
	for a := oidcrptest.NoAttack; a <= oidcrptest.RateLimitedEmails; a++ {
		tc, ok := rows[a]
		if !ok {
			t.Errorf("attack %d has no row", a)
			continue
		}
		t.Run(attackName(a), func(t *testing.T) {
			t.Parallel()
			r := open(t, oidcrptest.NewIdP(t, tc.on), tc.on)
			r.idp.Arm(a)
			tc.check(t, r)
		})
	}

	// ArmAt bends one fetch and leaves the others.
	r := open(t, oidcrptest.NewIdP(t, generic), generic)
	r.idp.ArmAt(oidcrptest.DiscoveryFetch, oidcrptest.RedirectingResponse)
	moved(t, r)
	if id := r.flow(); id.by == nil {
		t.Error("ArmAt bent another fetch")
	}
	for _, q := range r.idp.Requests() {
		if strings.HasSuffix(q.Path, "/moved") {
			t.Error("a client of httpx followed the redirect")
		}
	}
	r.idp.Arm(oidcrptest.NoAttack)
	r.discover()
	if r.meta["issuer"] != r.p.Issuer {
		t.Errorf("after Arm(NoAttack): %v", r.meta)
	}

	// The last of the fetches can be bent too.
	r = open(t, oidcrptest.NewIdP(t, github), github)
	r.idp.ArmAt(oidcrptest.EmailsFetch, oidcrptest.RedirectingResponse)
	if status, _ := r.do(http.MethodGet, r.p.Endpoints.Emails, nil, bearing(r)); status != http.StatusFound {
		t.Errorf("emails: %d, want a redirect", status)
	}
}

func attackName(a oidcrptest.Attack) string {
	return "attack " + string(rune('A'+a/26)) + string(rune('a'+a%26))
}

const failing = "GOAUTH_TEST_OIDCRPTEST_FAILS"

// A value that names nothing fails the test it is given to. NewIdP takes a
// *testing.T, so each runs in a copy of this binary that must fail there.
func TestIdP_ZeroValuesFail(t *testing.T) {
	t.Parallel()
	misuses := map[string]func(*testing.T){
		"no profile":        func(t *testing.T) { oidcrptest.NewIdP(t, oidcrptest.ProfileUnset) },
		"profile past last": func(t *testing.T) { oidcrptest.NewIdP(t, oidcrptest.GitHubProfile+1) },
		"no fetch": func(t *testing.T) {
			oidcrptest.NewIdP(t, oidcrptest.GenericOIDC).ArmAt(oidcrptest.FetchUnset, oidcrptest.OversizeResponse)
		},
		"fetch past last": func(t *testing.T) {
			oidcrptest.NewIdP(t, oidcrptest.GenericOIDC).ArmAt(oidcrptest.EmailsFetch+1, oidcrptest.OversizeResponse)
		},
		"an attack that is not on a fetch": func(t *testing.T) {
			oidcrptest.NewIdP(t, oidcrptest.GenericOIDC).ArmAt(oidcrptest.TokenFetch, oidcrptest.BadGrant)
		},
		"attack past last": func(t *testing.T) {
			oidcrptest.NewIdP(t, oidcrptest.GenericOIDC).Arm(oidcrptest.RateLimitedEmails + 1)
		},
		"a path that is taken": func(t *testing.T) {
			idp := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
			idp.Peer("a", oidcrptest.GenericOIDC)
			idp.Peer("a", oidcrptest.GenericOIDC)
		},
	}
	if name := os.Getenv(failing); name != "" {
		misuses[name](t)
		return // passes, which fails the parent
	}
	for name := range misuses {
		copied := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIdP_ZeroValuesFail$", "-test.count=1") //nolint:gosec // G204, G702: this test binary
		copied.Env = append(os.Environ(), failing+"="+name)
		out, err := copied.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "--- FAIL: TestIdP_ZeroValuesFail") || !strings.Contains(string(out), "oidcrptest: ") || strings.Contains(string(out), "panic") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}
