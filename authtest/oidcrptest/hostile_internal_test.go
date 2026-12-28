package oidcrptest

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
)

// OversizeResponse proves a cap only while it is longer than the longest answer any
// client of httpx may take: under one that takes more it is an honest answer with white
// space behind it.
func TestOversize_IsOverEveryCapOfHTTPX(t *testing.T) {
	t.Parallel()
	if c, err := httpx.New(httpx.Config{Timeout: time.Second, MaxResponseBytes: oversize}); err == nil {
		t.Errorf("a client may read %d bytes (%v), and OversizeResponse has no more", oversize, c != nil)
	}
}

// CWE-248: a relying party under test sends the mock anything. A panic would end the
// connection, and the test that caused it would blame the relying party.
func TestIdP_HostileRequestsAreRefusedAndNeverPanic(t *testing.T) {
	t.Parallel()
	hostile := []string{"", " ", "\x00", "\xff", "%", "null", "..", strings.Repeat("a", 1<<12), "{tenantid}", "\"><script>", "Bearer", "Bearer ", "Basic !"}
	for _, p := range []Profile{GenericOIDC, GoogleProfile, MicrosoftProfile, GitHubProfile} {
		i := NewIdP(t, p)
		for path := range i.handlers() {
			for _, s := range hostile {
				form := url.Values{}
				for _, name := range []string{
					"response_type", "client_id", "client_secret", "redirect_uri", "state", "nonce", "scope", "code_challenge", "code_challenge_method",
					"grant_type", "code", "code_verifier",
				} {
					form[name] = []string{s, s}
				}
				for method, to := range map[string]string{http.MethodGet: i.base + path + "?" + form.Encode(), http.MethodPost: i.base + path} {
					req, err := http.NewRequestWithContext(t.Context(), method, to, strings.NewReader(form.Encode()))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					if !strings.ContainsAny(s, "\x00") {
						req.Header.Set("Authorization", s)
					}
					resp, err := i.Client().Do(req)
					if err != nil {
						t.Errorf("profile %d, %s %s with %.20q: %v", p, method, path, s, err)
						continue
					}
					if err = resp.Body.Close(); err != nil {
						t.Error(err)
					}
					if resp.StatusCode >= http.StatusInternalServerError || resp.StatusCode == http.StatusFound {
						t.Errorf("profile %d, %s %s with %.20q: status %d", p, method, path, s, resp.StatusCode)
					}
				}
			}
		}
	}
}

// RFC 6750 section 2.1: a relying party that leaves out the scheme fails against a
// provider, so it fails against the mock.
func TestIdP_AccessTokenNeedsTheBearerScheme(t *testing.T) {
	t.Parallel()
	i := NewIdP(t, GitHubProfile)
	issued := "one-grant"
	i.accesses[issued] = &grant{}
	for header, held := range map[string]bool{"Bearer " + issued: true, issued: false, "bearer" + issued: false} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, userPath, http.NoBody)
		r.Header.Set("Authorization", header)
		if got := i.granted(r) != nil; got != held {
			t.Errorf("%q: granted %v, want %v", header, got, held)
		}
	}
}
