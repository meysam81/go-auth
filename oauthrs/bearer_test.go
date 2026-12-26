package oauthrs_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

func TestBearerToken(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 4096)
	tests := []struct {
		name, target string
		headers      []string
		want         string // empty: refused with ErrInvalidToken
	}{
		{"b64token", "/mcp", []string{"Bearer ory_at_x.Y-_~+/=="}, "ory_at_x.Y-_~+/=="},
		{"scheme is case-insensitive (RFC 7235 section 2.1)", "/mcp", []string{"bEaReR tok"}, "tok"},
		{"several spaces", "/mcp", []string{"Bearer   tok"}, "tok"},
		{"4096 bytes", "/mcp", []string{"Bearer " + long}, long},
		{"no header", "/mcp", nil, ""},
		{"basic scheme", "/mcp", []string{"Basic dXNlcjpwYXNz"}, ""},
		{"scheme only", "/mcp", []string{"Bearer"}, ""},
		{"empty token", "/mcp", []string{"Bearer "}, ""},
		{"tab separator", "/mcp", []string{"Bearer\ttok"}, ""},
		{"space before the scheme", "/mcp", []string{" Bearer tok"}, ""},
		{"tab before the scheme", "/mcp", []string{"\tBearer tok"}, ""},
		{"token with a space", "/mcp", []string{"Bearer a b"}, ""},
		{"token with a quote", "/mcp", []string{`Bearer a"b`}, ""},
		{"padding inside the token", "/mcp", []string{"Bearer a=b"}, ""},
		{"padding only", "/mcp", []string{"Bearer =="}, ""},
		{"over 4096 bytes", "/mcp", []string{"Bearer " + long + "a"}, ""},
		{"two Authorization headers (RFC 6750 section 3.1)", "/mcp", []string{"Bearer a", "Bearer a"}, ""},
		{"query token without a header (RFC 6750 section 2.3)", "/mcp?access_token=tok", nil, ""},
		{"query token ending in a semicolon", "/mcp?access_token=x;", nil, ""},
		{"query token with a broken escape", "/mcp?access_token=x%", nil, ""},
		{"query token after a semicolon pair", "/mcp?a=1;access_token=x", []string{"Bearer tok"}, ""},
		{"query token with an escaped key", "/mcp?access%5Ftoken=x", nil, ""},
		{"query token with an escaped key beside a header", "/mcp?access%5Ftoken=x", []string{"Bearer tok"}, ""},
		{"query token with a broken escape beside a header", "/mcp?access_token=x%", []string{"Bearer tok"}, ""},
		{"query that merely mentions it in a value", "/mcp?q=access_token", []string{"Bearer tok"}, "tok"},
		{"query token beside a header", "/mcp?access_token=tok", []string{"Bearer tok"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodPost, tt.target, http.NoBody)
			for _, h := range tt.headers {
				r.Header.Add("Authorization", h)
			}
			got, err := oauthrs.BearerToken(r)
			if tt.want == "" {
				if got != "" || !errors.Is(err, oauthrs.ErrInvalidToken) {
					t.Fatalf("BearerToken = %q, %v; want a refusal matching ErrInvalidToken", got, err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("BearerToken = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// RFC 6750 section 2.2: a form-encoded body token is never read, so the body
// stays the application's and the request authenticates as nothing.
func TestBearerToken_FormBodyTokenIsNeverRead(t *testing.T) {
	t.Parallel()
	const form = "access_token=tok"
	body := strings.NewReader(form)
	r := httptest.NewRequest(http.MethodPost, "/mcp", body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := oauthrs.BearerToken(r); !errors.Is(err, oauthrs.ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
	if body.Len() != len(form) || r.PostForm != nil {
		t.Fatal("BearerToken read or parsed the body")
	}
}

// A request that presented no bearer token lacks authentication information,
// and RFC 6750 section 3.1 says its challenge SHOULD NOT carry an error code;
// a bearer token that is present but bad gets invalid_token.
func TestHasBearer_RFC6750Section3_1(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, target string
		headers      []string
		want         bool
	}{
		{"no header", "/mcp", nil, false},
		{"query token only (RFC 6750 section 2.3)", "/mcp?access_token=tok", nil, false},
		{"basic scheme", "/mcp", []string{"Basic dXNlcjpwYXNz"}, false},
		{"empty header", "/mcp", []string{""}, false},
		{"bearer token", "/mcp", []string{"Bearer tok"}, true},
		{"scheme is case-insensitive (RFC 7235 section 2.1)", "/mcp", []string{"bEaReR tok"}, true},
		{"scheme only", "/mcp", []string{"Bearer"}, true},
		{"malformed token", "/mcp", []string{"Bearer a b"}, true},
		{"second header is bearer", "/mcp", []string{"Basic x", "Bearer tok"}, true},
		{"tab after the scheme", "/mcp", []string{"Bearer\ttok"}, true},
		{"space before the scheme, as HTTP/2 hands it on", "/mcp", []string{" Bearer tok"}, true},
		{"tab before the scheme", "/mcp", []string{"\tBearer tok"}, true},
		{"blanks on both sides of the scheme", "/mcp", []string{" \t bearer\t tok"}, true},
		{"blanks only", "/mcp", []string{" \t"}, false},
		{"blanks before another scheme", "/mcp", []string{" Basic Bearer"}, false},
		{"another scheme that starts so", "/mcp", []string{"Bearerx tok"}, false},
		{"bearer in the credentials", "/mcp", []string{"Basic\tBearer tok"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodPost, tt.target, http.NoBody)
			for _, h := range tt.headers {
				r.Header.Add("Authorization", h)
			}
			if got := oauthrs.HasBearer(r); got != tt.want {
				t.Fatalf("HasBearer = %v, want %v", got, tt.want)
			}
		})
	}
}

// CWE-180: a token has one spelling and one length bound, so two parties that
// read the same header never disagree on the token or on its cache key.
func TestBearerToken_OneSpellingBounded(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		token string
		ok    bool
	}{
		"4096 bytes":             {strings.Repeat("a", 4096), true},
		"4097 bytes":             {strings.Repeat("a", 4097), false},
		"padding at the end":     {"ab==", true},
		"percent-encoded":        {"%41", false},
		"= inside":               {"a=b", false},
		"two joined by a comma":  {"a, Bearer b", false},
		"comma without a space":  {"a,b", false},
		"trailing space":         {"a ", false},
		"trailing tab":           {"a\t", false},
		"NUL":                    {"a\x00", false},
		"DEL":                    {"a\x7f", false},
		"a letter outside ASCII": {"a\u00e9", false},
		"a Cyrillic look-alike":  {"\u0430", false},
		"an invalid UTF-8 byte":  {"a\xff", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody)
		r.Header["Authorization"] = []string{"Bearer " + tt.token}
		got, err := oauthrs.BearerToken(r)
		if tt.ok && (err != nil || got != tt.token) {
			t.Errorf("%s: BearerToken = %.20q, %v; want it byte for byte", name, got, err)
		}
		if !tt.ok && (got != "" || !errors.Is(err, oauthrs.ErrInvalidToken)) {
			t.Errorf("%s: BearerToken = %.20q, %v; want a refusal", name, got, err)
		}
	}
}

// RFC 6750 section 2.1 names the bytes of a b64token; each one is accepted and
// every other byte is refused, "=" anywhere but at the end included.
func TestBearerToken_Alphabet(t *testing.T) {
	t.Parallel()
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/"
	for c := range 256 {
		token := "a" + string([]byte{byte(c)}) + "a"
		r := httptest.NewRequest(http.MethodPost, "/mcp", http.NoBody)
		r.Header["Authorization"] = []string{"Bearer " + token}
		got, err := oauthrs.BearerToken(r)
		if want := strings.IndexByte(alphabet, byte(c)) >= 0; (err == nil) != want || (want && got != token) {
			t.Errorf("byte %#02x: BearerToken = %q, %v; want accepted %v", c, got, err, want)
		}
	}
}
