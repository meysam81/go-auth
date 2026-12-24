package oauthrs_test

import (
	"bytes"
	"encoding/json"
	"errors"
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
		"Bearer " + strings.Repeat("a", 4096), "Bearer " + strings.Repeat("a", 4097), "Bearer %41", "Bearer a, Bearer b"} {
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

// cnfMembers returns the raw values of every top-level member of body that
// encoding/json reads as cnf, which it matches without case.
func cnfMembers(body []byte) []string {
	d := json.NewDecoder(bytes.NewReader(body))
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return nil
	}
	var found []string
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return nil
		}
		if s, isName := name.(string); isName && strings.EqualFold(s, "cnf") {
			found = append(found, string(raw))
		}
	}
	return found
}

// FuzzVerify_IntrospectionAnswer feeds Verify any answer under the strictest
// and the most open choices. Whatever the server says, an error comes with the
// zero Token and does not name the token, a pass meets every rule, and the
// cache gives back what the endpoint gave.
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
		if c := cnfMembers(body); len(c) == 1 && c[0] != "null" {
			t.Fatalf("accepted a token bound to %s", c[0])
		}
	})
}
