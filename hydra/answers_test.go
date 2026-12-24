package hydra_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// What Ory Hydra v26.2.0 answers, with status 404, for a login or consent
// challenge and for a client it does not hold. internal/interop checks both
// against the real server.
const (
	unknownChallenge = `{"error":"Not Found","error_description":"Unable to locate the requested resource"}`
	unknownClient    = `{"error":"Unable to locate the resource","error_description":""}`
)

// foreignNotFound are 404 bodies that are not Hydra's own answer to any call.
var foreignNotFound = map[string]string{
	"empty":                          ``,
	"a router's plain text":          `404 page not found`,
	"an HTML page":                   `<!DOCTYPE html><html><body><h1>Not Found</h1></body></html>`,
	"null":                           `null`,
	"an array":                       `[]`,
	"an empty object":                `{}`,
	"another error":                  `{"error":"not_found"}`,
	"an error object":                `{"error":{"code":404,"message":"Not Found"}}`,
	"another server":                 `{"error":"Not Found","error_description":"no such route"}`,
	"the error alone":                `{"error":"Not Found"}`,
	"the description alone":          `{"error_description":"Unable to locate the requested resource"}`,
	"the error in lower case":        `{"error":"not found","error_description":"Unable to locate the requested resource"}`,
	"the description in lower case":  `{"error":"Not Found","error_description":"unable to locate the requested resource"}`,
	"the error with a space":         `{"error":"Not Found ","error_description":"Unable to locate the requested resource"}`,
	"the description with a space":   `{"error":"Not Found","error_description":"Unable to locate the requested resource "}`,
	"the client error in lower case": `{"error":"unable to locate the resource","error_description":""}`,
	"the client error with a space":  `{"error":"Unable to locate the resource ","error_description":""}`,
}

// roundTrip is an in-process transport, so each test has its own.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(r *http.Request, status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func over(t testing.TB, rt roundTrip) *hydra.Client {
	t.Helper()
	c, err := hydra.New(hydra.Config{AdminURL: "http://hydra.example.test:4445",
		HTTPClient: &http.Client{Timeout: 5 * time.Second, Transport: rt}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

// answering is a client whose every request is answered with status and body.
func answering(t testing.TB, status int, body string) *hydra.Client {
	t.Helper()
	return over(t, func(r *http.Request) (*http.Response, error) { return reply(r, status, nil, body), nil })
}

// removals are the three calls that end or delete something, with good
// arguments.
var removals = map[string]func(context.Context, *hydra.Client) error{
	"revoke consent": func(ctx context.Context, c *hydra.Client) error {
		return c.RevokeConsentSessions(ctx, hydra.RevokeConsent{ConsentRequestID: "cr1"})
	},
	"revoke login": func(ctx context.Context, c *hydra.Client) error {
		return c.RevokeLoginSessions(ctx, hydra.RevokeLogin{Subject: "u1"})
	},
	"delete client": func(ctx context.Context, c *hydra.Client) error { return c.DeleteClient(ctx, "c1") },
}

// plainFailure fails the test unless err is an error that matches no sentinel.
func plainFailure(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, hydra.ErrInvalidChallenge) {
		t.Errorf("%s: err = %v, want an error matching no sentinel", what, err)
	}
}

// CWE-754: a wrong base path, the public port or a proxy also answers 404.
// Only Hydra's own body says that the challenge is unknown; read any other way
// a wrong AdminURL would look like an expired challenge for ever.
func TestAnswer_RouterNotFoundIsNotInvalidChallenge(t *testing.T) {
	t.Parallel()
	for name, do := range challengeCalls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, body := range []string{unknownChallenge, unknownChallenge[:len(unknownChallenge)-1] + `,"error_hint":"x"}`} {
				if _, err := do(t.Context(), answering(t, http.StatusNotFound, body), "ch1"); !errors.Is(err, hydra.ErrInvalidChallenge) {
					t.Errorf("404 %s: err = %v, want ErrInvalidChallenge", body, err)
				}
			}
			refused := func(what string, status int, body string) {
				_, err := do(t.Context(), answering(t, status, body), "ch1")
				plainFailure(t, what, err)
			}
			for what, body := range foreignNotFound {
				refused(what, http.StatusNotFound, body)
			}
			refused("the deletion's body", http.StatusNotFound, unknownClient)
			refused("cut short", http.StatusNotFound, unknownChallenge[:len(unknownChallenge)-1])
			refused("a second value", http.StatusNotFound, unknownChallenge+`{}`)
			for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusInternalServerError} {
				refused(http.StatusText(status), status, unknownChallenge)
			}
		})
	}
}

// CWE-754: a 404 that is not Hydra's own answer about a client means nothing
// was deleted.
func TestDeleteClient_WrongBaseURLIsNotSuccess(t *testing.T) {
	t.Parallel()
	remove := func(status int, body string) error { return answering(t, status, body).DeleteClient(t.Context(), "c1") }
	if err := remove(http.StatusNoContent, ``); err != nil {
		t.Errorf("204: %v", err)
	}
	for _, body := range []string{unknownClient, `{"error":"Unable to locate the resource"}`,
		`{"error":"Unable to locate the resource","error_description":"another text"}`} {
		if err := remove(http.StatusNotFound, body); err != nil {
			t.Errorf("404 %s: %v, want nil: the client is gone", body, err)
		}
	}
	for what, body := range foreignNotFound {
		plainFailure(t, what, remove(http.StatusNotFound, body))
	}
	plainFailure(t, "the challenge calls' body", remove(http.StatusNotFound, unknownChallenge))
	plainFailure(t, "cut short", remove(http.StatusNotFound, unknownClient[:len(unknownClient)-1]))
	plainFailure(t, "a second value", remove(http.StatusNotFound, unknownClient+`{}`))
	plainFailure(t, "400", remove(http.StatusBadRequest, unknownClient))
	plainFailure(t, "500", remove(http.StatusInternalServerError, unknownClient))
}

// CWE-754: Hydra answers every removal 204, also when nothing matched. A
// server or proxy that answers 200 to everything removed nothing.
func TestRemoval_OtherSuccessStatusRefused(t *testing.T) {
	t.Parallel()
	for name, remove := range removals {
		if err := remove(t.Context(), answering(t, http.StatusNoContent, ``)); err != nil {
			t.Errorf("%s: 204: %v", name, err)
		}
		for _, body := range []string{``, `{}`, `<!DOCTYPE html><html></html>`} {
			plainFailure(t, name+": 200 "+body, remove(t.Context(), answering(t, http.StatusOK, body)))
		}
		for _, status := range []int{201, 202, 203, 205, 206, 299} {
			plainFailure(t, name+": "+strconv.Itoa(status), remove(t.Context(), answering(t, status, ``)))
		}
		if name == "delete client" {
			continue
		}
		for _, body := range []string{unknownChallenge, unknownClient} {
			plainFailure(t, name+": 404 "+body, remove(t.Context(), answering(t, http.StatusNotFound, body)))
		}
	}
}

// RFC 8707: the audience granted at consent becomes the token's, so nothing but
// the application's own choice is sent: not what the client requested, and no
// empty list.
func TestAcceptConsent_GrantsAudienceOnlyWhenGiven(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		audience []string
		want     string
	}{
		"nil":                     {nil, `{"grant_scope":["read"],"remember":false,"session":{}}`},
		"empty":                   {[]string{}, `{"grant_scope":["read"],"remember":false,"session":{}}`},
		"one":                     {[]string{"https://api.example.test"}, `{"grant_scope":["read"],"grant_access_token_audience":["https://api.example.test"],"remember":false,"session":{}}`},
		"two, in the order given": {[]string{"b", "a"}, `{"grant_scope":["read"],"grant_access_token_audience":["b","a"],"remember":false,"session":{}}`},
	} {
		var sent string
		c := over(t, func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				return reply(r, http.StatusOK, nil, `{"challenge":"cc1","requested_access_token_audience":["https://requested.example.test"]}`), nil
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			sent = string(b)
			return reply(r, http.StatusOK, nil, redirectJSON), nil
		})
		req, err := c.ConsentRequest(t.Context(), "cc1")
		if err != nil || !slices.Equal(req.RequestedAudience, []string{"https://requested.example.test"}) {
			t.Fatalf("%s: ConsentRequest = %+v, %v", name, req, err)
		}
		if _, err := c.AcceptConsent(t.Context(), "cc1", hydra.AcceptConsent{GrantScope: []string{"read"}, GrantAudience: tt.audience}); err != nil {
			t.Fatalf("%s: AcceptConsent: %v", name, err)
		}
		if sent != tt.want {
			t.Errorf("%s: sent %s, want %s", name, sent, tt.want)
		}
	}
}

// CWE-601: the browser is sent to redirect_to, so a script, a local file or a
// relative target is refused, and the error never quotes it: a real one carries
// a verifier.
func TestAnswer_ScriptRedirectRefused(t *testing.T) {
	t.Parallel()
	refused := []string{
		`{}`, `{"redirect_to":null}`, `{"redirect_to":""}`,
		`{"redirect_to":"javascript:alert(1)"}`,
		`{"redirect_to":"javascript://auth.example.test/%0aalert(1)"}`,
		`{"redirect_to":"JavaScript:alert(1)"}`,
		`{"redirect_to":"data:text/html,x"}`,
		`{"redirect_to":"file:///etc/passwd"}`,
		`{"redirect_to":"ftp://auth.example.test/"}`,
		`{"redirect_to":"//auth.example.test/x"}`,
		`{"redirect_to":"/oauth2/auth?x=1"}`,
		`{"redirect_to":"oauth2/auth"}`,
		`{"redirect_to":"http:auth.example.test"}`,
		`{"redirect_to":"http:///x"}`,
		`{"redirect_to":"https://"}`,
		`{"redirect_to":"https://:443/x"}`,
		`{"redirect_to":"https://auth.example.test/%zz"}`,
		`{"redirect_to":"https://auth.example.test/\nx"}`,
		`{"redirect_to":" https://auth.example.test/"}`,
	}
	kept := []string{
		redirectTo, "http://127.0.0.1:4444/oauth2/auth?consent_verifier=v&x=%2F", "https://[::1]:8443/x",
		"https://auth.example.test/x#y", "HTTPS://auth.example.test/",
	}
	for name, do := range challengeCalls {
		if name == "login" || name == "consent" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, body := range refused {
				got, err := do(t.Context(), answering(t, http.StatusOK, body), "ch1")
				plainFailure(t, body, err)
				if got != "" {
					t.Errorf("%s: returned %q beside the error", body, got)
				}
				for _, part := range []string{"alert", "example.test", "passwd", "text/html", "x=1", "443", "oauth2/auth\""} {
					if err != nil && strings.Contains(err.Error(), part) {
						t.Errorf("%s: the error quotes the value: %v", body, err)
					}
				}
			}
			for _, to := range kept {
				if got, err := do(t.Context(), answering(t, http.StatusOK, `{"redirect_to":"`+to+`"}`), "ch1"); err != nil || got != to {
					t.Errorf("%s: returned %q, %v; want it unchanged", to, got, err)
				}
			}
		})
	}
}

// Skip says that Hydra already knows the subject, and the application checks
// its account again when it is true: a lost Skip would skip that check.
func TestRequests_SkipDecoded(t *testing.T) {
	t.Parallel()
	for member, want := range map[string]bool{`"skip":true,`: true, `"skip":false,`: false, ``: false} {
		c := answering(t, http.StatusOK, `{`+member+`"subject":"u1"}`)
		login, err := c.LoginRequest(t.Context(), "lc1")
		if err != nil || login.Skip != want || login.Subject != "u1" {
			t.Errorf("login %s: Skip %v, Subject %q, err %v; want Skip %v", member, login.Skip, login.Subject, err, want)
		}
		consent, err := c.ConsentRequest(t.Context(), "cc1")
		if err != nil || consent.Skip != want || consent.Subject != "u1" {
			t.Errorf("consent %s: Skip %v, Subject %q, err %v; want Skip %v", member, consent.Skip, consent.Subject, err, want)
		}
	}
}

// A list is read from any 2xx answer and from no other status.
func TestClient_SuccessStatusRange(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]bool{199: false, 200: true, 299: true, 300: false} {
		if _, err := answering(t, status, `[]`).ListClients(t.Context(), ""); (err == nil) != want {
			t.Errorf("status %d: err = %v, want success %v", status, err, want)
		}
	}
}

// linked answers page_token from next, which names the token of the page after
// it, and counts the requests.
func linked(t *testing.T, next map[string]string) (*hydra.Client, *int) {
	t.Helper()
	requests := 0
	return over(t, func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.ForceQuery {
			t.Errorf("%s: a bare ? for a request without a query", r.URL)
		}
		h := http.Header{}
		if to := next[r.URL.Query().Get("page_token")]; to != "" {
			h.Set("Link", nextLink(to))
		}
		return reply(r, http.StatusOK, h, `[{}]`), nil
	}), &requests
}

// CWE-835: a page that names itself as the next one would hold a caller's loop
// for ever.
func TestListClients_RepeatedTokenRefused(t *testing.T) {
	t.Parallel()
	c, _ := linked(t, map[string]string{"": "t1", "t2": "t2", "t3": "t4"})
	if page, err := c.ListClients(t.Context(), "t2"); err == nil || page.Clients != nil || page.NextPageToken != "" {
		t.Errorf("t2 to t2: %+v, %v; want an error and no page", page, err)
	} else {
		plainFailure(t, "t2 to t2", err)
	}
	for asked, want := range map[string]string{"": "t1", "t3": "t4", "t4": ""} {
		if page, err := c.ListClients(t.Context(), asked); err != nil || page.NextPageToken != want || len(page.Clients) != 1 {
			t.Errorf("%q: %+v, %v; want next %q", asked, page, err, want)
		}
	}
	last, _ := linked(t, nil)
	if page, err := last.ListClients(t.Context(), ""); err != nil || page.NextPageToken != "" {
		t.Errorf("one page: %+v, %v", page, err)
	}
}

// CWE-835: a cycle is refused at the first token seen twice, not after 50
// requests, and never read as a complete list.
func TestListConsentSessions_CycleRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		next  map[string]string
		pages int
	}{
		"t1 to itself":    {map[string]string{"": "t1", "t1": "t1"}, 2},
		"t1, t2, t1":      {map[string]string{"": "t1", "t1": "t2", "t2": "t1"}, 3},
		"t1 to t4, to t2": {map[string]string{"": "t1", "t1": "t2", "t2": "t3", "t3": "t4", "t4": "t2"}, 5},
	} {
		c, requests := linked(t, tt.next)
		got, err := c.ListConsentSessions(t.Context(), "u1")
		plainFailure(t, name, err)
		if got != nil || *requests != tt.pages {
			t.Errorf("%s: %d sessions after %d requests, want none after %d", name, len(got), *requests, tt.pages)
		}
	}
}

// CWE-835: the 50-page stop, from both sides.
func TestListConsentSessions_FiftyPagesBoundary(t *testing.T) {
	t.Parallel()
	next := map[string]string{"": "2"}
	for i := 2; i < 50; i++ {
		next[strconv.Itoa(i)] = strconv.Itoa(i + 1)
	}
	c, requests := linked(t, next)
	if got, err := c.ListConsentSessions(t.Context(), "u1"); err != nil || len(got) != 50 || *requests != 50 {
		t.Errorf("50 pages: %d sessions after %d requests, err %v", len(got), *requests, err)
	}
	next["50"] = "51"
	c, requests = linked(t, next)
	got, err := c.ListConsentSessions(t.Context(), "u1")
	plainFailure(t, "a link on the 50th page", err)
	if got != nil || *requests != 50 {
		t.Errorf("a link on the 50th page: %d sessions after %d requests", len(got), *requests)
	}
}

// CWE-476: a client nobody built, with New's error ignored, is an error on
// every call and never a panic, an answer about a challenge or a done removal.
func TestZeroClientRefuses(t *testing.T) {
	t.Parallel()
	calls := map[string]func(*hydra.Client) (any, error){
		"list clients":          func(c *hydra.Client) (any, error) { return c.ListClients(t.Context(), "") },
		"list consent sessions": func(c *hydra.Client) (any, error) { return c.ListConsentSessions(t.Context(), "u1") },
	}
	for name, do := range challengeCalls {
		calls[name] = func(c *hydra.Client) (any, error) { return do(t.Context(), c, "ch1") }
		calls[name+", empty challenge"] = func(c *hydra.Client) (any, error) { return do(t.Context(), c, "") }
	}
	for name, remove := range removals {
		calls[name] = func(c *hydra.Client) (any, error) { return nil, remove(t.Context(), c) }
	}
	if len(calls) != 11+len(challengeCalls) {
		t.Fatalf("%d calls, want every method", len(calls))
	}
	for name, do := range calls {
		for kind, c := range map[string]*hydra.Client{"nil": nil, "zero": {}} {
			got, err := do(c)
			plainFailure(t, kind+" client: "+name, err)
			if got != nil && !reflect.ValueOf(got).IsZero() {
				t.Errorf("%s client: %s: returned %+v beside the error", kind, name, got)
			}
		}
	}
}

// CWE-532: an error names the call and the status, and never the challenge or
// what the server said: both end up in logs.
func TestAnswer_ErrorHoldsNoChallengeOrBody(t *testing.T) {
	t.Parallel()
	for name, do := range challengeCalls {
		for body, status := range map[string]int{
			`{"error":"request_unauthorized","error_description":"s3cret"}`: http.StatusUnauthorized,
			`{"error":"s3cret"}`: http.StatusInternalServerError,
		} {
			_, err := do(t.Context(), answering(t, status, body), "ch4llenge")
			if err == nil {
				t.Fatalf("%s: %d accepted", name, status)
			}
			if text := err.Error(); strings.Contains(text, "s3cret") || strings.Contains(text, "ch4llenge") ||
				!strings.Contains(text, "status "+strconv.Itoa(status)) {
				t.Errorf("%s: err = %q, want the status and neither the challenge nor the answer", name, text)
			}
		}
	}
}

// CWE-532: the parts of a URL that New refuses are where a password or a key
// is written, so its error names the field and never the value.
func TestNew_ErrorHoldsNoSecret(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	for _, raw := range []string{"http://user:" + secret + "@hydra:4445", "http://hydra:4445?key=" + secret, "http://hydra:4445#" + secret,
		"http://hydra:4445/%zz" + secret} {
		c, err := hydra.New(hydra.Config{AdminURL: raw, HTTPClient: &http.Client{Timeout: time.Second}})
		if err == nil || c != nil {
			t.Errorf("%s: accepted", raw)
		} else if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "AdminURL") {
			t.Errorf("err = %v, want one that names AdminURL and holds no part of it", err)
		}
	}
}
