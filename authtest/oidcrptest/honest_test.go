package oidcrptest_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

const (
	callback = "https://app.example.test/callback"
	tenant   = "11111111-2222-4333-8444-555555555555"
)

var (
	now      = time.Date(2041, time.March, 4, 5, 6, 7, 0, time.UTC)
	profiles = map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile,
		"microsoft": oidcrptest.MicrosoftProfile, "github": oidcrptest.GitHubProfile,
	}
)

// party is a relying party that speaks HTTP to the mock by hand. It shares no code
// with oidcrp but the data of the provider.
type party struct {
	t        *testing.T
	idp      *oidcrptest.IdP
	p        oidcrp.Provider
	meta     map[string]any
	verifier string
	nonce    string
}

func open(t *testing.T, idp *oidcrptest.IdP, profile oidcrptest.Profile) *party {
	t.Helper()
	idp.SetNow(func() time.Time { return now })
	who := oidcrptest.Identity{
		Subject: "7", Email: "a@b.test", EmailVerified: oidcrptest.True, SecondaryEmail: "c@d.test", Name: "Ada", PreferredUsername: "ada",
	}
	if profile == oidcrptest.MicrosoftProfile {
		who.Tenant, who.Membership = tenant, oidcrptest.Guest
	}
	idp.SignIn(who)
	r := &party{t: t, idp: idp, p: idp.Provider("idp", callback), verifier: rand.Text() + rand.Text(), nonce: rand.Text()}
	if profile == oidcrptest.GitHubProfile {
		r.meta = map[string]any{"authorization_endpoint": r.p.Endpoints.Authorization, "token_endpoint": r.p.Endpoints.Token}
		return r
	}
	r.discover()
	return r
}

func (r *party) discover() {
	r.t.Helper()
	from := r.p.DiscoveryURL
	if from == "" {
		from = strings.TrimSuffix(r.p.Issuer, "/") + "/.well-known/openid-configuration"
	}
	_, body := r.do(http.MethodGet, from, nil, nil)
	r.meta = map[string]any{}
	if err := json.Unmarshal(body, &r.meta); err != nil {
		r.t.Fatalf("discovery: %v", err)
	}
}

func (r *party) do(method, to string, form url.Values, edit func(*http.Request)) (int, []byte) {
	r.t.Helper()
	req, err := http.NewRequestWithContext(r.t.Context(), method, to, strings.NewReader(form.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if edit != nil {
		edit(req)
	}
	resp, err := r.idp.Client().Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil {
		r.t.Fatal(err)
	}
	return resp.StatusCode, body
}

func (r *party) text(name string) string {
	s, ok := r.meta[name].(string)
	if !ok {
		return ""
	}
	return s
}

// ask is the URL of an authorization request, changed by edit.
func (r *party) ask(edit func(url.Values)) string {
	sum := sha256.Sum256([]byte(r.verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {r.p.ClientID}, "redirect_uri": {callback}, "state": {"state-1"},
		"scope": {strings.Join(r.p.Scopes, " ")}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}, "nonce": {r.nonce},
	}
	if edit != nil {
		edit(q)
	}
	return r.text("authorization_endpoint") + "?" + q.Encode()
}

// come is the query the browser comes back with.
func (r *party) come() url.Values {
	r.t.Helper()
	request, err := r.idp.Authorize(r.ask(nil))
	if err != nil {
		r.t.Fatalf("Authorize: %v", err)
	}
	return request.URL.Query()
}

func (r *party) form(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {r.verifier},
		"client_id": {r.p.ClientID}, "client_secret": {r.p.ClientSecret.Reveal()},
	}
}

// redeem posts the form and returns the status and the members of the answer.
func (r *party) redeem(form url.Values, edit func(*http.Request)) (int, map[string]any) {
	r.t.Helper()
	status, body := r.do(http.MethodPost, r.text("token_endpoint"), form, edit)
	out := map[string]any{}
	if err := json.Unmarshal(body, &out); err != nil {
		r.t.Fatalf("token endpoint: %d %s", status, body)
	}
	return status, out
}

type published struct {
	jose.JSONWebKey
	issuer string
}

func (r *party) keys() []published {
	r.t.Helper()
	_, body := r.do(http.MethodGet, r.text("jwks_uri"), nil, nil)
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		r.t.Fatal(err)
	}
	out := make([]published, len(set.Keys))
	for i, raw := range set.Keys {
		var more struct {
			Issuer string `json:"issuer"`
		}
		if err := json.Unmarshal(raw, &more); err != nil {
			r.t.Fatal(err)
		}
		if err := out[i].UnmarshalJSON(raw); err != nil {
			r.t.Fatal(err)
		}
		out[i].issuer = more.Issuer
	}
	return out
}

// opened is an ID token whose signature was checked with one published key.
type opened struct {
	raw            string
	header, claims map[string]any
	by             *published // nil when no published key verifies it
}

func (r *party) open(raw string) opened {
	r.t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		r.t.Fatalf("not a compact token: %.80s", raw)
	}
	out := opened{raw: raw}
	for i, into := range []*map[string]any{&out.header, &out.claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			r.t.Fatal(err)
		}
		if err = json.Unmarshal(b, into); err != nil {
			r.t.Fatalf("%s: %v", b, err)
		}
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256, jose.RS512})
	if err != nil {
		return out
	}
	keys := r.keys()
	for i := range keys {
		if _, err := jws.Verify(keys[i].Key); err == nil {
			out.by = &keys[i]
		}
	}
	return out
}

// flow runs a whole flow and returns the ID token.
func (r *party) flow() opened {
	r.t.Helper()
	status, got := r.redeem(r.form(r.come().Get("code")), nil)
	raw, ok := got["id_token"].(string)
	if status != http.StatusOK || !ok {
		r.t.Fatalf("token endpoint: %d %v", status, got)
	}
	return r.open(raw)
}

func seconds(v any) time.Time {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}
	}
	return time.Unix(int64(f), 0)
}

func TestIdP_NoAttackCompletesEveryProfile(t *testing.T) {
	t.Parallel()
	for name, profile := range profiles {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := open(t, oidcrptest.NewIdP(t, profile), profile)
			back := r.come()
			if back.Get("state") != "state-1" || back.Get("code") == "" || back.Has("error") {
				t.Fatalf("came back with %v", back)
			}
			status, got := r.redeem(r.form(back.Get("code")), nil)
			access, ok := got["access_token"].(string)
			if status != http.StatusOK || !ok || !strings.EqualFold(got["token_type"].(string), "bearer") { //nolint:errcheck,forcetypeassert // a panic fails the test
				t.Fatalf("token endpoint: %d %v", status, got)
			}
			if profile == oidcrptest.GitHubProfile {
				bearer := func(q *http.Request) { q.Header.Set("Authorization", "Bearer "+access) }
				if status, body := r.do(http.MethodGet, r.p.Endpoints.User, nil, bearer); status != 200 || string(body) != `{"id":7,"login":"ada","name":"Ada"}` {
					t.Errorf("user: %d %s", status, body)
				}
				want := `[{"email":"c@d.test","primary":false,"verified":true},{"email":"a@b.test","primary":true,"verified":true}]`
				if status, body := r.do(http.MethodGet, r.p.Endpoints.Emails, nil, bearer); status != 200 || string(body) != want {
					t.Errorf("emails: %d %s", status, body)
				}
				return
			}
			raw, ok := got["id_token"].(string)
			if !ok {
				t.Fatalf("no ID token: %v", got)
			}
			id := r.open(raw)
			if id.by == nil || id.by.Use != "sig" || id.header["alg"] != "RS256" || id.header["kid"] != id.by.KeyID {
				t.Errorf("header %v verified by %+v", id.header, id.by)
			}
			// Or a relying party without an allow-list would refuse another algorithm by the key.
			if id.by.Algorithm != "" {
				t.Errorf("the key is published for %s alone", id.by.Algorithm)
			}
			issuer := strings.ReplaceAll(r.p.Issuer, "{tenantid}", tenant)
			if id.claims["iss"] != issuer || id.claims["aud"] != r.p.ClientID || id.claims["nonce"] != r.nonce || id.claims["sub"] != "7" || id.claims["email"] != "a@b.test" {
				t.Errorf("claims %v", id.claims)
			}
			if r.meta["issuer"] != r.p.Issuer {
				t.Errorf("discovery names %v, want %s", r.meta["issuer"], r.p.Issuer)
			}
		})
	}
}

func TestIdP_TokenTimes(t *testing.T) {
	t.Parallel()
	r := open(t, oidcrptest.NewIdP(t, oidcrptest.GenericOIDC), oidcrptest.GenericOIDC)
	id := r.flow()
	if !seconds(id.claims["iat"]).Equal(now) || !seconds(id.claims["exp"]).Equal(now.Add(5*time.Minute)) {
		t.Errorf("iat %v, exp %v", id.claims["iat"], id.claims["exp"])
	}
}

func TestIdP_ResponseIssuerPerProfile(t *testing.T) {
	t.Parallel()
	const member = "authorization_response_iss_parameter_supported"
	for name, profile := range profiles {
		r := open(t, oidcrptest.NewIdP(t, profile), profile)
		sends := profile != oidcrptest.MicrosoftProfile
		if got := r.come().Get("iss"); (got == r.p.Issuer) != sends || (got != "") != sends {
			t.Errorf("%s: iss %q", name, got)
		}
		if _, advertised := r.meta[member]; advertised != (sends && profile != oidcrptest.GitHubProfile) {
			t.Errorf("%s: advertised %v", name, advertised)
		}
		r.idp.OmitResponseIssuer()
		if r.come().Has("iss") {
			t.Errorf("%s: iss after OmitResponseIssuer", name)
		}
		if profile != oidcrptest.GitHubProfile {
			r.discover()
			if r.meta[member] != nil {
				t.Errorf("%s: advertised after OmitResponseIssuer", name)
			}
		}
	}
}

// Two profiles have paths of their own, and no profile answers on another's.
func TestIdP_EndpointPathsPerProfile(t *testing.T) {
	t.Parallel()
	for name, profile := range profiles {
		want := []string{"/authorize", "/token"}
		if profile == oidcrptest.GitHubProfile {
			want = []string{"/login/oauth/authorize", "/login/oauth/access_token"}
		}
		r := open(t, oidcrptest.NewIdP(t, profile), profile)
		for i, member := range []string{"authorization_endpoint", "token_endpoint"} {
			at, err := url.Parse(r.text(member))
			if err != nil || at.Path != want[i] {
				t.Errorf("%s: %s is %q, want the path %s (%v)", name, member, r.text(member), want[i], err)
			}
		}
	}
}

func TestIdP_AuthorizationRequestRules(t *testing.T) {
	t.Parallel()
	for name, profile := range profiles {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := open(t, oidcrptest.NewIdP(t, profile), profile)
			bad := map[string]func(url.Values){
				"no response_type": func(q url.Values) { q.Del("response_type") }, "token": func(q url.Values) { q.Set("response_type", "token") },
				"another client": func(q url.Values) { q.Set("client_id", "x") }, "another URI": func(q url.Values) { q.Set("redirect_uri", callback+"/x") },
				"no challenge": func(q url.Values) { q.Del("code_challenge") }, "plain": func(q url.Values) { q.Set("code_challenge_method", "plain") },
				"no method": func(q url.Values) { q.Del("code_challenge_method") },
			}
			if profile != oidcrptest.GitHubProfile {
				bad["no nonce"] = func(q url.Values) { q.Del("nonce") }
			}
			for name, edit := range bad {
				if request, err := r.idp.Authorize(r.ask(edit)); err == nil {
					t.Errorf("%s: came back with %v", name, request.URL)
				}
			}
			if _, err := r.idp.Authorize(r.ask(nil)); err != nil {
				t.Errorf("an honest request: %v", err)
			}
			if _, err := r.idp.Authorize("https://127.0.0.1:1/"); err == nil {
				t.Error("an address nobody listens at is no error")
			}
			if _, err := r.idp.Authorize("%"); err == nil {
				t.Error("a URL that does not parse is no error")
			}
		})
	}
	idp := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
	r := &party{t: t, idp: idp, p: idp.Provider("idp", callback), verifier: rand.Text(), nonce: rand.Text()}
	r.discover()
	if _, err := idp.Authorize(r.ask(nil)); err == nil || !strings.Contains(err.Error(), "SignIn") {
		t.Errorf("nobody is signed in: %v", err)
	}
}

func TestIdP_TokenRequestRules(t *testing.T) {
	t.Parallel()
	for name, profile := range profiles {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := oidcrptest.NewIdP(t, profile)
			r, peer := open(t, idp, profile), open(t, idp.Peer("peer", profile), profile)
			used := r.come().Get("code")
			if status, _ := r.redeem(r.form(used), nil); status != http.StatusOK {
				t.Fatalf("an honest exchange: %d", status)
			}
			set := func(name, value string) func(url.Values) { return func(f url.Values) { f.Set(name, value) } }
			for name, tc := range map[string]struct {
				edit func(url.Values)
				want string
			}{
				"an unknown code": {set("code", "x"), "invalid_grant"}, "a used code": {set("code", used), "invalid_grant"},
				"a code of another client": {set("code", peer.come().Get("code")), "invalid_grant"},
				"another redirect URI":     {set("redirect_uri", callback+"/x"), "invalid_grant"},
				"a wrong verifier":         {set("code_verifier", rand.Text()), "invalid_grant"},
				"no verifier":              {func(f url.Values) { f.Del("code_verifier") }, "invalid_grant"},
				"another grant type":       {set("grant_type", "client_credentials"), "invalid_grant"},
				"a wrong proof":            {set("client_secret", rand.Text()), "invalid_client"},
				"another client id":        {set("client_id", "x"), "invalid_client"},
				"no proof":                 {func(f url.Values) { f.Del("client_secret") }, "invalid_client"},
			} {
				form := r.form(r.come().Get("code"))
				tc.edit(form)
				if status, got := r.redeem(form, nil); got["error"] != tc.want || status < 400 {
					t.Errorf("%s: %d %v, want %s", name, status, got, tc.want)
				}
			}
			basic := func(q *http.Request) {
				q.SetBasicAuth(url.QueryEscape(r.p.ClientID), url.QueryEscape(r.p.ClientSecret.Reveal()))
			}
			bare := func() url.Values {
				f := r.form(r.come().Get("code"))
				f.Del("client_id")
				f.Del("client_secret")
				return f
			}
			if status, got := r.redeem(bare(), basic); status != http.StatusOK {
				t.Errorf("basic: %d %v", status, got)
			}
			if _, got := r.redeem(r.form(r.come().Get("code")), basic); got["error"] != "invalid_client" {
				t.Errorf("both methods at once: %v", got)
			}
			if _, got := r.redeem(bare(), func(q *http.Request) { q.SetBasicAuth("%zz", "%zz") }); got["error"] != "invalid_client" {
				t.Errorf("credentials that are not encoded: %v", got)
			}
			idp.SetTokenAuthMethods("client_secret_post")
			if _, got := r.redeem(bare(), basic); got["error"] != "invalid_client" {
				t.Errorf("a method that is not listed: %v", got)
			}
			idp.SetTokenAuthMethods("client_secret_basic")
			if _, got := r.redeem(r.form(r.come().Get("code")), nil); got["error"] != "invalid_client" {
				t.Errorf("post, not listed: %v", got)
			}
			if status, _ := r.do(http.MethodPost, r.text("token_endpoint"), nil, func(q *http.Request) {
				q.URL.RawQuery = "a=%zz"
			}); status != http.StatusBadRequest {
				t.Errorf("a form that does not parse: %d", status)
			}
		})
	}
}

func TestIdP_UserEndpointsNeedTokenAndScope(t *testing.T) {
	t.Parallel()
	r := open(t, oidcrptest.NewIdP(t, oidcrptest.GitHubProfile), oidcrptest.GitHubProfile)
	for _, to := range []string{r.p.Endpoints.User, r.p.Endpoints.Emails} {
		for name, edit := range map[string]func(*http.Request){
			"no token": nil, "an unknown one": func(q *http.Request) { q.Header.Set("Authorization", "Bearer x") },
			"in another scheme": func(q *http.Request) { q.Header.Set("Authorization", "token x") },
		} {
			if status, body := r.do(http.MethodGet, to, nil, edit); status != http.StatusUnauthorized {
				t.Errorf("%s, %s: %d %s", to, name, status, body)
			}
		}
	}
	r.p.Scopes = []string{"read:user"}
	_, got := r.redeem(r.form(r.come().Get("code")), nil)
	bearer := func(q *http.Request) { q.Header.Set("Authorization", "Bearer "+got["access_token"].(string)) } //nolint:errcheck,forcetypeassert // a panic fails the test
	if status, body := r.do(http.MethodGet, r.p.Endpoints.Emails, nil, bearer); status != http.StatusNotFound {
		t.Errorf("without the scope: %d %s", status, body)
	}
	r = open(t, oidcrptest.NewIdP(t, oidcrptest.GenericOIDC), oidcrptest.GenericOIDC)
	r.p.Scopes = []string{"openid"}
	if id := r.flow(); id.claims["email"] != nil || id.claims["email_verified"] != nil {
		t.Errorf("without the scope: %v", id.claims)
	}
}

func TestIdP_NumericSubjectVerbatim(t *testing.T) {
	t.Parallel()
	r := open(t, oidcrptest.NewIdP(t, oidcrptest.GitHubProfile), oidcrptest.GitHubProfile)
	for given, want := range map[string]string{
		"1e3": "1e3", "1.5": "1.5", "-1": "-1", "12345678901234567890": "12345678901234567890", "01": `"01"`, "ada": `"ada"`, "true": `"true"`,
	} {
		r.idp.SignIn(oidcrptest.Identity{Subject: given})
		_, got := r.redeem(r.form(r.come().Get("code")), nil)
		_, body := r.do(http.MethodGet, r.p.Endpoints.User, nil, func(q *http.Request) {
			q.Header.Set("Authorization", "Bearer "+got["access_token"].(string)) //nolint:errcheck,forcetypeassert // a panic fails the test
		})
		if string(body) != `{"id":`+want+`}` {
			t.Errorf("subject %s: %s", given, body)
		}
	}
}

func TestIdentity_EveryClaim(t *testing.T) {
	t.Parallel()
	r := open(t, oidcrptest.NewIdP(t, oidcrptest.GenericOIDC), oidcrptest.GenericOIDC)
	r.idp.SignIn(oidcrptest.Identity{
		Subject: "s", Tenant: "t", Email: "e@b.test", PreferredUsername: "p", HostedDomain: "h", EmailVerified: oidcrptest.StringTrue,
		DomainOwnerVerified: oidcrptest.StringFalse, Membership: oidcrptest.Member, IdentityProvider: "i", Name: "n", GivenName: "g",
		FamilyName: "f", AMR: []string{"pwd"}, ACR: "a", AuthTime: now, Extra: json.RawMessage(` {"nonce":null, "more":[1.0]} `),
	})
	got := r.flow().claims
	for name, want := range map[string]any{
		"sub": "s", "tid": "t", "email": "e@b.test", "preferred_username": "p", "hd": "h", "email_verified": "true", "xms_edov": "false",
		"acct": 0.0, "idp": "i", "name": "n", "given_name": "g", "family_name": "f", "acr": "a", "auth_time": float64(now.Unix()), "nonce": nil,
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
	if amr, ok := got["amr"].([]any); !ok || !slices.Equal(amr, []any{"pwd"}) || got["more"] == nil {
		t.Errorf("claims %v", got)
	}
	r.idp.SignIn(oidcrptest.Identity{Subject: "s", Extra: json.RawMessage(`{}`)})
	if got = r.flow().claims; got["sub"] != "s" {
		t.Errorf("an empty Extra: claims %v", got)
	}
	r.idp.SignIn(oidcrptest.Identity{Subject: "s", Extra: json.RawMessage(`{"sub":"1","sub":"2"}`)})
	raw := strings.Split(r.flow().raw, ".")[1]
	if b, err := base64.RawURLEncoding.DecodeString(raw); err != nil || strings.Count(string(b), `"sub"`) != 2 {
		t.Errorf("a repeated member is not sent as written: %s, %v", b, err)
	}
}

func TestIdP_SettersChangeWhatIsServed(t *testing.T) {
	t.Parallel()
	r := open(t, oidcrptest.NewIdP(t, oidcrptest.GoogleProfile), oidcrptest.GoogleProfile)
	if r.text("end_session_endpoint") == "" {
		t.Error("no end-session endpoint")
	}
	r.idp.OmitEndSession()
	r.idp.SetDiscovery("jwks_uri", "javascript:x")
	keys := r.text("jwks_uri")
	r.discover()
	if r.meta["end_session_endpoint"] != nil || r.text("jwks_uri") != "javascript:x" {
		t.Errorf("discovery %v", r.meta)
	}
	r.meta["jwks_uri"] = keys
	first := r.flow()
	r.idp.OmitKeyID()
	second := r.flow()
	if _, named := second.header["kid"]; named || second.by == nil || second.by.KeyID != "" || first.by == nil {
		t.Fatalf("after OmitKeyID: header %v, key %+v", second.header, second.by)
	}
	if modulus(first.by.Key).Cmp(modulus(second.by.Key)) == 0 {
		t.Error("the first published key signs a token without a kid")
	}
	if len(r.idp.Requests()) == 0 || r.idp.Requests()[0].Method != http.MethodGet || !strings.HasSuffix(r.idp.Requests()[0].Path, "configuration") {
		t.Errorf("requests %+v", r.idp.Requests())
	}
	if strconv.Itoa(len(r.keys())) != "3" {
		t.Error("the mock publishes three keys")
	}
}

func modulus(k any) *big.Int { return k.(*rsa.PublicKey).N } //nolint:errcheck,forcetypeassert // the mock has RSA keys
