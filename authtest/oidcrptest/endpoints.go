package oidcrptest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
)

const (
	tenantID            = "{tenantid}"
	badVerificationCode = "bad_verification_code"
	userPath            = "/user"
	emailsPath          = "/user/emails"
	jwksPath            = "/keys"
	movedPath           = "/moved" // where RedirectingResponse points
	oversize            = 33 << 20 // more than any cap of httpx
)

// grant is one authorization the browser came back with.
type grant struct {
	account     Identity
	redirectURI string
	challenge   string
	nonce       string
	scopes      []string
	used        bool
}

func (g *grant) emailAllowed() bool {
	return slices.Contains(g.scopes, "email") || slices.Contains(g.scopes, "user:email")
}

func discoveryPath(p Profile) string {
	const known = "/.well-known/openid-configuration"
	if p == MicrosoftProfile {
		return "/organizations/v2.0" + known
	}
	return known
}

func authorizePath(p Profile) string {
	if p == GitHubProfile {
		return "/login/oauth/authorize"
	}
	return "/authorize"
}

func tokenPath(p Profile) string {
	if p == GitHubProfile {
		return "/login/oauth/access_token"
	}
	return "/token"
}

func (i *IdP) handlers() map[string]http.HandlerFunc {
	out := map[string]http.HandlerFunc{
		authorizePath(i.profile): i.record(i.authorize),
		tokenPath(i.profile):     i.record(i.bend(TokenFetch, i.token)),
		movedPath:                i.record(func(w http.ResponseWriter, _ *http.Request) { send(w, http.StatusOK, []byte("{}")) }),
	}
	if i.profile == GitHubProfile {
		out[userPath] = i.record(i.bend(UserFetch, i.user))
		out[emailsPath] = i.record(i.bend(EmailsFetch, i.emails))
		return out
	}
	out[discoveryPath(i.profile)] = i.record(i.bend(DiscoveryFetch, func(w http.ResponseWriter, _ *http.Request) {
		send(w, http.StatusOK, i.discovery())
	}))
	out[jwksPath] = i.record(i.bend(KeysFetch, func(w http.ResponseWriter, _ *http.Request) {
		send(w, http.StatusOK, i.keySet())
	}))
	return out
}

// record notes the request and holds the lock while serve answers it.
func (i *IdP) record(serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "unreadable form", http.StatusBadRequest)
			return
		}
		_, _, basic := r.BasicAuth()
		i.mu.Lock()
		defer i.mu.Unlock()
		i.requests = append(i.requests, Request{Method: r.Method, Path: r.URL.Path, Form: r.Form, BasicAuth: basic})
		serve(w, r)
	}
}

// bend applies an attack on the transport to one fetch: the honest answer in a
// redirect, or followed by more bytes than any cap allows.
func (i *IdP) bend(f Fetch, serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		attack := i.under(f)
		if attack != OversizeResponse && attack != RedirectingResponse {
			serve(w, r)
			return
		}
		honest := httptest.NewRecorder()
		serve(honest, r)
		if attack == RedirectingResponse {
			w.Header().Set("Location", i.base+movedPath)
			send(w, http.StatusFound, honest.Body.Bytes())
			return
		}
		send(w, http.StatusOK, append(honest.Body.Bytes(), bytes.Repeat([]byte(" "), oversize)...))
	}
}

func send(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		return // the client hung up, as it does on an answer over its cap
	}
}

func oauthError(w http.ResponseWriter, status int, word string) {
	var o object
	o.add("error", word)
	o.add("error_description", "a text the relying party never repeats")
	send(w, status, o.render(nil))
}

func (i *IdP) discovery() []byte {
	var o object
	o.add("issuer", i.issuer)
	if i.attack == DiscoveryIssuerMismatch {
		o.set("issuer", i.base+"/another-issuer")
	}
	o.add("authorization_endpoint", i.base+authorizePath(i.profile))
	o.add("token_endpoint", i.base+tokenPath(i.profile))
	o.add("jwks_uri", i.base+jwksPath)
	if !i.omitEndSession {
		o.add("end_session_endpoint", i.base+"/logout")
	}
	o.add("token_endpoint_auth_methods_supported", i.methods)
	o.add("id_token_signing_alg_values_supported", []string{rs256})
	o.add("code_challenge_methods_supported", []string{"S256"})
	if i.sendsIssuer() {
		o.add("authorization_response_iss_parameter_supported", true)
	}
	for name, value := range i.overrides {
		o.set(name, value)
	}
	return o.render(nil)
}

func (i *IdP) sendsIssuer() bool { return !i.omitIssuer && i.profile != MicrosoftProfile }

// authorize is the authorization endpoint of a provider whose user is signed in.
func (i *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.Form
	refusal := ""
	switch {
	case q.Get("response_type") != "code":
		refusal = "response_type is not code"
	case q.Get("client_id") != i.clientID:
		refusal = "client_id is not registered"
	case !slices.Contains(i.redirects, q.Get("redirect_uri")):
		refusal = "redirect_uri is not registered"
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		refusal = "no S256 code_challenge"
	case i.profile != GitHubProfile && q.Get("nonce") == "":
		refusal = "no nonce"
	case i.account == nil:
		refusal = "nobody is signed in; call SignIn"
	}
	if refusal != "" {
		http.Error(w, refusal, http.StatusBadRequest)
		return
	}
	code := rand.Text() + rand.Text()
	i.codes[code] = &grant{
		account: *i.account, redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"),
		nonce: q.Get("nonce"), scopes: strings.Fields(q.Get("scope")),
	}
	answer := i.response(code, q.Get("state"))
	if i.attack == FormPostResponse {
		sendForm(w, q.Get("redirect_uri"), answer)
		return
	}
	to, err := url.Parse(q.Get("redirect_uri"))
	must(err)
	query := to.Query()
	for name, values := range answer {
		query[name] = values
	}
	to.RawQuery = query.Encode()
	w.Header().Set("Location", to.String())
	w.WriteHeader(http.StatusFound)
}

// response is the query the browser comes back with.
func (i *IdP) response(code, state string) url.Values {
	out := url.Values{"code": {code}, "state": {state}}
	if i.sendsIssuer() {
		out.Set("iss", i.issuer)
	}
	switch i.attack {
	case ResponseIssuerMixUp:
		out.Set("iss", i.base+"/another-issuer")
	case WrongResponseIssuer:
		out.Set("iss", i.issuer+"/")
	case MissingResponseIssuer:
		out.Del("iss")
	case DuplicatedParameter:
		out.Add("code", rand.Text())
	case CodeAndError:
		out.Set("error", "access_denied")
	case ProviderDenied:
		out.Del("code")
		out.Set("error", "access_denied")
		out.Set("error_description", "a text the relying party never repeats")
	default:
	}
	return out
}

// token is the token endpoint.
func (i *IdP) token(w http.ResponseWriter, r *http.Request) {
	if !i.authenticated(r) {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	switch i.attack {
	case BadGrant:
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	case ErrorInOKBody:
		oauthError(w, http.StatusOK, badVerificationCode)
		return
	default:
	}
	g := i.codes[r.PostForm.Get("code")]
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if g == nil || g.used || r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("redirect_uri") != g.redirectURI || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	g.used = true
	access := rand.Text() + rand.Text()
	i.accesses[access] = g
	var o object
	o.add("access_token", access)
	o.add("token_type", "Bearer")
	o.add("expires_in", 3600)
	o.add("refresh_token", rand.Text())
	if i.profile == GitHubProfile {
		o.add("refresh_token_expires_in", 7200)
	} else if i.attack != MissingIDToken {
		o.add("id_token", i.idToken(g))
	}
	send(w, http.StatusOK, o.render(nil))
}

// authenticated accepts one listed method, never two at once (RFC 6749 section
// 2.3).
func (i *IdP) authenticated(r *http.Request) bool {
	id, given, basic := r.BasicAuth()
	posted := r.PostForm.Has("client_secret")
	switch {
	case basic && !posted && slices.Contains(i.methods, basicAuth):
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		given, err2 = url.QueryUnescape(given)
		if err1 != nil || err2 != nil {
			return false
		}
	case posted && !basic && slices.Contains(i.methods, postAuth):
		id, given = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	default:
		return false
	}
	return id == i.clientID && given == i.proof.Reveal()
}

// granted returns the authorization behind the access token of r.
func (i *IdP) granted(r *http.Request) *grant {
	access, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil
	}
	return i.accesses[access]
}

// user is the user endpoint of GitHubProfile.
func (i *IdP) user(w http.ResponseWriter, r *http.Request) {
	g := i.granted(r)
	switch {
	case i.attack == UnavailableUser:
		oauthError(w, http.StatusServiceUnavailable, "unavailable")
		return
	case g == nil:
		oauthError(w, http.StatusUnauthorized, "bad credentials")
		return
	}
	var o object
	if number := json.Number(g.account.Subject); json.Valid([]byte(number)) && strings.Trim(string(number), "-0123456789.eE+") == "" {
		o = append(o, member{name: "id", raw: json.RawMessage(number)})
	} else {
		o.addText("id", g.account.Subject)
	}
	if i.attack == UserWithoutID {
		o.remove("id")
	}
	o.addText("login", g.account.PreferredUsername)
	o.addText("name", g.account.Name)
	send(w, http.StatusOK, o.render(g.account.Extra))
}

// emails is the emails endpoint of GitHubProfile.
func (i *IdP) emails(w http.ResponseWriter, r *http.Request) {
	g := i.granted(r)
	switch {
	case i.attack == RateLimitedEmails:
		w.Header().Set("X-RateLimit-Remaining", "0")
		oauthError(w, http.StatusForbidden, "rate limit")
		return
	case g == nil:
		oauthError(w, http.StatusUnauthorized, "bad credentials")
		return
	case !g.emailAllowed():
		oauthError(w, http.StatusNotFound, "not found")
		return
	}
	entries := []json.RawMessage{}
	if g.account.SecondaryEmail != "" {
		var o object
		o.add("email", g.account.SecondaryEmail)
		o.add("primary", false)
		o.add("verified", true)
		entries = append(entries, o.render(nil))
	}
	if g.account.Email != "" {
		var o object
		o.add("email", g.account.Email)
		o.add("primary", true)
		o.addClaim("verified", g.account.EmailVerified)
		entries = append(entries, o.render(nil))
	}
	send(w, http.StatusOK, encode(entries))
}
