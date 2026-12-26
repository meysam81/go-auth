package oauthrs_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

// FuzzBearerToken feeds attacker-controlled Authorization values and raw
// queries: a query naming access_token is always refused; a value is either
// refused with ErrInvalidToken alone or yields a bounded b64token that
// ends the header.
func FuzzBearerToken(f *testing.F) {
	for _, s := range []string{"Bearer tok", "bearer a.b-c_d~e+f/g==", "Basic x", "Bearer ", "Bearer a b", "Bearer =", "",
		"Bearer " + strings.Repeat("a", 4096), "Bearer " + strings.Repeat("a", 4097), "Bearer %41", "Bearer a, Bearer b", " Bearer a", "Bearer\ta"} {
		f.Add(s, "")
	}
	for _, q := range []string{"access_token=x;", "access_token=x%", "a=1;access_token=x", "access%5Ftoken=x", "q=access_token"} {
		f.Add("Bearer tok", q)
	}
	f.Fuzz(func(t *testing.T, h, q string) {
		r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		r.Header.Set("Authorization", h)
		r.URL.RawQuery = q
		tok, err := oauthrs.BearerToken(r)
		if err == nil && !oauthrs.HasBearer(r) {
			t.Fatalf("BearerToken accepted %q, which HasBearer says presented no bearer token", h)
		}
		bare := &http.Request{Header: http.Header{"Authorization": {strings.Trim(h, " \t")}}}
		if oauthrs.HasBearer(r) != oauthrs.HasBearer(bare) {
			t.Fatalf("HasBearer(%q) depends on the blanks around the value", h)
		}
		for _, pair := range strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' }) {
			if key, _, _ := strings.Cut(pair, "="); key == "access_token" && err == nil {
				t.Fatalf("BearerToken accepted the query token in %q", q)
			}
		}
		if err != nil {
			if tok != "" || !errors.Is(err, oauthrs.ErrInvalidToken) {
				t.Fatalf("BearerToken(%q) = %q, %v", h, tok, err)
			}
			return
		}
		if tok == "" || len(tok) > 4096 || strings.ContainsAny(tok, " \t\"\\,;") || !strings.HasSuffix(h, tok) {
			t.Fatalf("BearerToken(%q) accepted %q", h, tok)
		}
	})
}

// topLevel returns the raw values of every top-level member of body by its
// name, each spelling and each repetition apart.
func topLevel(t *testing.T, body []byte) map[string][]string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(body))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		t.Fatalf("accepted an answer that is no object: %v, %v", open, err)
	}
	found := map[string][]string{}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			t.Fatalf("accepted an answer that does not parse: %v", err)
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			t.Fatalf("accepted an answer that does not parse: %v", err)
		}
		s := fmt.Sprint(name)
		found[s] = append(found[s], string(raw))
	}
	return found
}

// saysWhatTheAnswerSays fails unless tok holds what the members of exactly
// those names say, each of them there once and in no other spelling.
func saysWhatTheAnswerSays(t *testing.T, tok *oauthrs.Token, body []byte) {
	t.Helper()
	found := topLevel(t, body)
	for _, name := range []string{"active", "token_use", "token_type", "client_id", "sub", "iss", "scope", "aud", "exp", "iat", "nbf", "cnf", "ext"} {
		for got, raws := range found {
			if strings.EqualFold(got, name) && (got != name || len(raws) != 1) {
				t.Fatalf("accepted an answer with %q %d times for %s", got, len(raws), name)
			}
		}
	}
	if a := found["active"]; len(a) != 1 || a[0] != "true" {
		t.Fatalf("accepted active %q", a)
	}
	if c := found["cnf"]; len(c) == 1 && c[0] != "null" {
		t.Fatalf("accepted a token bound to %s", c[0])
	}
	for name, got := range map[string]string{"sub": tok.Subject, "iss": tok.Issuer, "client_id": tok.ClientID} {
		var want string
		if raws := found[name]; len(raws) != 1 || json.Unmarshal([]byte(raws[0]), &want) != nil || got != want {
			t.Fatalf("%s = %q; the answer says %q", name, got, raws)
		}
	}
}

// FuzzVerify_IntrospectionAnswer feeds Verify any answer under the strictest
// and the most open choices. Whatever the server says, an error comes with the
// zero Token and does not name the token, a pass meets every rule and says what
// the exactly named members say, and the cache gives back what the endpoint
// gave.
func FuzzVerify_IntrospectionAnswer(f *testing.F) {
	const token = "tok-under-test"
	seed := func(body string) {
		f.Add([]byte(body), true)
		f.Add([]byte(body), false)
	}
	for _, body := range []string{
		answer(nil), `{}`, `null`, `[]`, ``, `<html>`, `{"active":false}`, `{"active":null}`,
		answer(func(a *answerJSON) { a.Subject = a.ClientID }), answer(func(a *answerJSON) { a.Issuer = "x" }),
		answer(func(a *answerJSON) { a.Exp = math.MaxInt64 }), answer(func(a *answerJSON) { a.Exp = -1 }),
		answer(func(a *answerJSON) { a.Nbf = math.MaxInt64 }), answer(func(a *answerJSON) { a.Nbf = t0.Unix() + 31 }),
		answer(func(a *answerJSON) { a.Scope = strings.Repeat("s ", 5000) }),
	} {
		seed(body)
	}
	for _, m := range [][2]string{
		{"aud", `"` + resource + `"`}, {"aud", `["` + resource + `"]`}, {"aud", `["a",7]`}, {"aud", `[null]`}, {"aud", `""`},
		{"token_use", ``}, {"token_use", `null`}, {"token_use", `""`}, {"token_use", `"refresh_token"`},
		{"cnf", `{"jkt":"x"}`}, {"cnf", `null`}, {"CNF", `{}`}, {"cnf", `false`}, {"token_type", `"DPoP"`}, {"token_type", `"dpop"`},
		{"nbf", `null`}, {"nbf", `1e400`}, {"exp", `1.5`}, {"scope", `["read"]`}, {"ext", `null`}, {"ext", `{"token":"tok-under-test"}`},
	} {
		seed(member(m[0], m[1]))
	}
	for _, r := range respellings {
		seed(r.body())
		seed(with(member(r.name, r.exact), r.name, r.raw))
	}
	f.Fuzz(func(t *testing.T, body []byte, strict bool) {
		cfg := validConfig(plainEndpoint)
		cfg.CacheTTL, cfg.RefusalCacheTTL, cfg.Leeway = time.Minute, time.Minute, 30*time.Second
		cfg.HTTPClient = always(string(body))
		if strict {
			cfg.Audience = oauthrs.RequireAudience(resource)
		} else {
			cfg.TokenUse, cfg.ClientTokens = oauthrs.TokenUseNotReported, oauthrs.AcceptSubjectIsClientID
		}
		in, err := oauthrs.NewIntrospector(cfg)
		if err != nil {
			t.Fatalf("NewIntrospector: %v", err)
		}
		tok, err := in.Verify(t.Context(), token)
		again, errAgain := in.Verify(t.Context(), token)
		if !reflect.DeepEqual(tok, again) || errors.Is(err, oauthrs.ErrInvalidToken) != errors.Is(errAgain, oauthrs.ErrInvalidToken) ||
			(err == nil) != (errAgain == nil) {
			t.Fatalf("a second call gives %+v, %v; the first gave %+v, %v", again, errAgain, tok, err)
		}
		if err != nil {
			if !reflect.DeepEqual(tok, oauthrs.Token{}) || strings.Contains(err.Error(), token) {
				t.Fatalf("Verify = %+v, %v; want the zero Token and an error that does not name the token", tok, err)
			}
			return
		}
		if tok.Subject == "" || tok.ClientID == "" || tok.Issuer != issuer || !tok.ExpiresAt.After(t0) || tok.NotBefore.After(t0.Add(30*time.Second)) {
			t.Fatalf("accepted %+v", tok)
		}
		if tok.TokenUse != "access_token" && (strict || tok.TokenUse != "") {
			t.Fatalf("accepted token_use %q (strict %v)", tok.TokenUse, strict)
		}
		if strict && (!slices.Contains(tok.Audience, resource) || tok.Subject == tok.ClientID) {
			t.Fatalf("the strict choices accepted %+v", tok)
		}
		saysWhatTheAnswerSays(t, &tok, body)
	})
}
