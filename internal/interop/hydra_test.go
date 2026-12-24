//go:build interop

package interop_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// challengeCall is one of the six calls about a challenge, as the package
// makes it and as the server takes it.
type challengeCall struct {
	name, method, path, param, body string
	do                              func(context.Context, *hydra.Client, string) error
}

func (c challengeCall) target(challenge string) string {
	return adminURL + c.path + "?" + url.Values{c.param: {challenge}}.Encode()
}

var challengeCalls = []challengeCall{
	{"read login", http.MethodGet, loginPath, "login_challenge", ``,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.LoginRequest(ctx, ch)
			return err
		}},
	{"accept login", http.MethodPut, loginPath + "/accept", "login_challenge", `{"subject":"u1"}`,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.AcceptLogin(ctx, ch, hydra.AcceptLogin{Subject: "u1"})
			return err
		}},
	{"reject login", http.MethodPut, loginPath + "/reject", "login_challenge", `{"error":"access_denied"}`,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.RejectLogin(ctx, ch, hydra.Reject{Error: "access_denied"})
			return err
		}},
	{"read consent", http.MethodGet, consentPath, "consent_challenge", ``,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.ConsentRequest(ctx, ch)
			return err
		}},
	{"accept consent", http.MethodPut, consentPath + "/accept", "consent_challenge", `{"grant_scope":[]}`,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.AcceptConsent(ctx, ch, hydra.AcceptConsent{})
			return err
		}},
	{"reject consent", http.MethodPut, consentPath + "/reject", "consent_challenge", `{"error":"access_denied"}`,
		func(ctx context.Context, c *hydra.Client, ch string) error {
			_, err := c.RejectConsent(ctx, ch, hydra.Reject{Error: "access_denied"})
			return err
		}},
}

// listed reports whether id is among the registered clients.
func listed(t *testing.T, id string) bool {
	t.Helper()
	c, next := admin(t, adminURL), ""
	for range 100 {
		page, err := c.ListClients(t.Context(), next)
		if err != nil {
			t.Fatalf("ListClients: %v", err)
		}
		if slices.ContainsFunc(page.Clients, func(o hydra.OAuthClient) bool { return o.ClientID == id }) {
			return true
		}
		if next = page.NextPageToken; next == "" {
			return false
		}
	}
	t.Fatal("over 100 pages of clients")
	return false
}

// consents are the ids of the consents subject granted.
func consents(t *testing.T, subject string) []string {
	t.Helper()
	sessions, err := admin(t, adminURL).ListConsentSessions(t.Context(), subject)
	if err != nil {
		t.Fatalf("ListConsentSessions: %v", err)
	}
	ids := make([]string, 0, len(sessions))
	for _, s := range sessions {
		ids = append(ids, s.ConsentRequestID)
	}
	return ids
}

// The two 404 bodies the package compares, as the server sends them today.
func TestInterop_Hydra_NotFoundBodies(t *testing.T) {
	t.Parallel()
	c := admin(t, adminURL)
	for _, call := range challengeCalls {
		status, answer := raw(t, call.method, call.target(rand.Text()), call.body)
		if status != http.StatusNotFound || strings.TrimSpace(answer) != `{"error":"Not Found","error_description":"Unable to locate the requested resource"}` {
			t.Errorf("%s: the server answered %d %s", call.name, status, answer)
		}
		if err := call.do(t.Context(), c, rand.Text()); !errors.Is(err, hydra.ErrInvalidChallenge) {
			t.Errorf("%s: err = %v, want ErrInvalidChallenge", call.name, err)
		}
	}
	status, answer := raw(t, http.MethodDelete, adminURL+"/admin/clients/"+rand.Text(), ``)
	if status != http.StatusNotFound || strings.TrimSpace(answer) != `{"error":"Unable to locate the resource","error_description":""}` {
		t.Errorf("delete an unknown client: the server answered %d %s", status, answer)
	}
	if err := c.DeleteClient(t.Context(), rand.Text()); err != nil {
		t.Errorf("DeleteClient of an unknown client: %v", err)
	}
}

// CWE-754: at the public port or below a wrong path, nothing reads as an
// expired challenge or a done removal.
func TestInterop_Hydra_WrongBaseURL(t *testing.T) {
	t.Parallel()
	client := publicClient(t)
	for name, base := range map[string]string{"the public port": publicURL, "a wrong prefix": adminURL + "/x"} {
		c, ctx := admin(t, base), t.Context()
		for _, call := range challengeCalls {
			if err := call.do(ctx, c, rand.Text()); err == nil || errors.Is(err, hydra.ErrInvalidChallenge) {
				t.Errorf("%s: %s: err = %v, want an error matching no sentinel", name, call.name, err)
			}
		}
		for what, err := range map[string]error{
			"DeleteClient":          c.DeleteClient(ctx, client.ID),
			"RevokeConsentSessions": c.RevokeConsentSessions(ctx, hydra.RevokeConsent{Subject: "u1", All: true}),
			"RevokeLoginSessions":   c.RevokeLoginSessions(ctx, hydra.RevokeLogin{Subject: "u1"}),
		} {
			if err == nil || errors.Is(err, hydra.ErrInvalidChallenge) {
				t.Errorf("%s: %s: err = %v, want an error matching no sentinel", name, what, err)
			}
		}
	}
	if !listed(t, client.ID) {
		t.Error("the client is gone")
	}
	if err := admin(t, adminURL).DeleteClient(t.Context(), client.ID); err != nil || listed(t, client.ID) {
		t.Errorf("at the right address: %v, and the client must be gone", err)
	}
}

// Every removal answers 204, also when nothing matched, and removes what it
// names and no more.
func TestInterop_Hydra_RemovalsAnswer204(t *testing.T) {
	t.Parallel()
	sessions := adminURL + "/admin/oauth2/auth/sessions/"
	for _, target := range []string{
		sessions + "consent?consent_request_id=" + rand.Text(),
		sessions + "consent?all=true&subject=" + rand.Text(),
		sessions + "consent?client=" + rand.Text() + "&subject=" + rand.Text(),
		sessions + "login?subject=" + rand.Text(),
		sessions + "login?sid=" + rand.Text(),
		adminURL + "/admin/clients/" + publicClient(t).ID,
	} {
		if status, answer := raw(t, http.MethodDelete, target, ``); status != http.StatusNoContent || answer != "" {
			t.Errorf("DELETE %s: the server answered %d %q", target, status, answer)
		}
	}

	t.Run("consent", func(t *testing.T) {
		t.Parallel()
		for name, tt := range map[string]struct {
			selects func(grant) hydra.RevokeConsent
			all     bool
		}{
			"by id":                 {func(g grant) hydra.RevokeConsent { return hydra.RevokeConsent{ConsentRequestID: g.consentID} }, false},
			"by subject and client": {func(g grant) hydra.RevokeConsent { return hydra.RevokeConsent{Subject: g.subject, Client: g.client} }, false},
			"by subject, every one": {func(g grant) hydra.RevokeConsent { return hydra.RevokeConsent{Subject: g.subject, All: true} }, true},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				subject, shared := rand.Text(), publicClient(t)
				gone := authorize(t, shared, signIn{subject: subject})
				otherClient := authorize(t, publicClient(t), signIn{subject: subject})
				otherSubject := authorize(t, shared, signIn{subject: rand.Text()})
				if got := consents(t, subject); len(got) != 2 || !slices.Contains(got, gone.consentID) || !slices.Contains(got, otherClient.consentID) {
					t.Fatalf("before: %q", got)
				}
				if err := admin(t, adminURL).RevokeConsentSessions(t.Context(), tt.selects(gone)); err != nil {
					t.Fatalf("RevokeConsentSessions: %v", err)
				}
				want := []string{otherClient.consentID}
				if tt.all {
					want = nil
				}
				if got := consents(t, subject); !slices.Equal(got, want) {
					t.Errorf("after: %q, want %q", got, want)
				}
				if got := consents(t, otherSubject.subject); !slices.Equal(got, []string{otherSubject.consentID}) {
					t.Errorf("another subject has %q", got)
				}
			})
		}
	})

	t.Run("login", func(t *testing.T) {
		t.Parallel()
		for name, selects := range map[string]func(hydra.LoginRequest) hydra.RevokeLogin{
			"by subject":    func(r hydra.LoginRequest) hydra.RevokeLogin { return hydra.RevokeLogin{Subject: r.Subject} },
			"by session id": func(r hydra.LoginRequest) hydra.RevokeLogin { return hydra.RevokeLogin{SessionID: r.SessionID} },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c, client := admin(t, adminURL), publicClient(t)
				g := authorize(t, client, signIn{subject: rand.Text()})
				again := func() hydra.LoginRequest {
					challenge, _ := begin(t, g.browser, client, "")
					req, err := c.LoginRequest(t.Context(), challenge)
					if err != nil {
						t.Fatalf("LoginRequest: %v", err)
					}
					return req
				}
				before := again()
				if !before.Skip || before.Subject != g.subject || before.SessionID == "" {
					t.Fatalf("before: Skip %v, Subject %q, SessionID %q; want the remembered sign-in", before.Skip, before.Subject, before.SessionID)
				}
				if err := c.RevokeLoginSessions(t.Context(), selects(before)); err != nil {
					t.Fatalf("RevokeLoginSessions: %v", err)
				}
				if after := again(); after.Skip || after.Subject != "" {
					t.Errorf("after: Skip %v, Subject %q; want a new sign-in", after.Skip, after.Subject)
				}
				// Ending a sign-in ends no delegated access.
				if _, err := introspector(t, nil).Verify(t.Context(), g.access); err != nil {
					t.Errorf("after: the access token is refused: %v", err)
				}
				if on, use := active(t, g.refresh); !on || use != "refresh_token" {
					t.Errorf("after: the refresh token has active %v, token_use %q; want it active", on, use)
				}
				if got := consents(t, g.subject); !slices.Equal(got, []string{g.consentID}) {
					t.Errorf("after: consents %q, want %q", got, g.consentID)
				}
			})
		}
	})

	t.Run("client", func(t *testing.T) {
		t.Parallel()
		gone, kept := publicClient(t), publicClient(t)
		if !listed(t, gone.ID) {
			t.Fatal("the registered client is not listed")
		}
		if err := admin(t, adminURL).DeleteClient(t.Context(), gone.ID); err != nil {
			t.Fatalf("DeleteClient: %v", err)
		}
		if listed(t, gone.ID) || !listed(t, kept.ID) {
			t.Error("want the deleted client gone and the other one kept")
		}
	})
}

// RFC 8707: the token's audience is what the application granted, not what the
// client requested, and nothing when it granted nothing.
func TestInterop_Hydra_GrantedAudience(t *testing.T) {
	t.Parallel()
	in, resource := introspector(t, nil), newResource()
	g := authorize(t, publicClient(t), signIn{subject: rand.Text(), granted: []string{resource}})
	if got := verify(t, in, g.access); !slices.Equal(got.Audience, []string{resource}) {
		t.Errorf("granted, never requested: Audience = %q, want %q", got.Audience, resource)
	}
	// authorize checks that RequestedAudience holds what was requested.
	g = authorize(t, publicClient(t, resource), signIn{subject: rand.Text(), requested: resource})
	if got := verify(t, in, g.access); len(got.Audience) != 0 {
		t.Errorf("requested, never granted: Audience = %q, want none", got.Audience)
	}
}

// Each answer to a challenge has a redirect of its own, and the one the browser
// follows counts, whichever came first. An accept is final once issued, so an
// application runs every check before it.
func TestInterop_Hydra_FollowedAnswerWins(t *testing.T) {
	t.Parallel()
	const accept, reject = "accept", "reject"
	for _, stage := range []string{"login", "consent"} {
		for _, kinds := range [][2]string{{accept, accept}, {accept, reject}, {reject, accept}} {
			for followed, place := range []string{"first", "second"} {
				t.Run(stage+": "+kinds[0]+" then "+kinds[1]+", the "+place+" followed", func(t *testing.T) {
					t.Parallel()
					f := newTwoAnswers(t, stage == "consent")
					var to [2]string
					for i, kind := range kinds {
						to[i] = f.answer(t, i, kind == accept)
					}
					want := followed
					if kinds[want] == accept {
						f.leadsOn(t, want, to[followed])
						return
					}
					q := redirected(t, f.browser, to[followed])
					if q.Get("error") != f.refusal.Error || q.Get("error_description") != f.refusal.ErrorDescription {
						t.Fatalf("the client was told %v, want %+v", q, f.refusal)
					}
					f.leadsOn(t, 1-want, to[1-followed])
				})
			}
		}
	}
}

// twoAnswers is one flow whose login or consent challenge is answered twice,
// each time with a subject or a grant of its own.
type twoAnswers struct {
	admin                    *hydra.Client
	client                   registered
	browser                  *http.Client
	login, verifier, consent string // consent is "" while the login is the one answered
	subjects                 [2]string
	grants                   [2]hydra.AcceptConsent
	refusal                  hydra.Reject
}

func newTwoAnswers(t *testing.T, atConsent bool) twoAnswers {
	t.Helper()
	f := twoAnswers{
		admin: admin(t, adminURL), client: publicClient(t), browser: newBrowser(t),
		subjects: [2]string{rand.Text(), rand.Text()},
		grants: [2]hydra.AcceptConsent{
			{GrantScope: []string{scopeRead}, GrantAudience: []string{newResource()}},
			{GrantScope: []string{scopeWrite}, GrantAudience: []string{newResource()}},
		},
		refusal: hydra.Reject{Error: "access_denied", ErrorDescription: "Request " + rand.Text() + " was refused, and this says why."},
	}
	f.login, f.verifier = begin(t, f.browser, f.client, "")
	if atConsent {
		f.consent = follow(t, f.browser, f.answer(t, 0, true), "consent_challenge")
	}
	return f
}

// answer gives the flow's challenge answer i, and returns its redirect.
func (f twoAnswers) answer(t *testing.T, i int, accept bool) string {
	t.Helper()
	var to string
	var err error
	switch ctx := t.Context(); {
	case f.consent == "" && accept:
		to, err = f.admin.AcceptLogin(ctx, f.login, hydra.AcceptLogin{Subject: f.subjects[i]})
	case f.consent == "":
		to, err = f.admin.RejectLogin(ctx, f.login, f.refusal)
	case accept:
		to, err = f.admin.AcceptConsent(ctx, f.consent, f.grants[i])
	default:
		to, err = f.admin.RejectConsent(ctx, f.consent, f.refusal)
	}
	if err != nil {
		t.Fatalf("answer %d (accept %v): %v", i+1, accept, err)
	}
	return to
}

// leadsOn fails the test unless the redirect to brings the browser on with
// accept i: to a consent request for its subject, or to a token with its grant.
func (f twoAnswers) leadsOn(t *testing.T, i int, to string) {
	t.Helper()
	if f.consent == "" {
		req, err := f.admin.ConsentRequest(t.Context(), follow(t, f.browser, to, "consent_challenge"))
		if err != nil || req.Subject != f.subjects[i] {
			t.Errorf("the consent request names %q (%v), want %q", req.Subject, err, f.subjects[i])
		}
		return
	}
	got := verify(t, introspector(t, nil), redeem(t, f.client, follow(t, f.browser, to, "code"), f.verifier).Access)
	if !slices.Equal(got.Scopes, f.grants[i].GrantScope) || !slices.Equal(got.Audience, f.grants[i].GrantAudience) {
		t.Errorf("token = %+v, want %+v", got, f.grants[i])
	}
}

// A challenge older than the server's ttl.login_consent_request, 15 s in this
// run, is answered 401 request_unauthorized.
func TestInterop_Hydra_ExpiredChallenge(t *testing.T) {
	t.Parallel()
	c := admin(t, adminURL)
	challenge, _ := begin(t, newBrowser(t), publicClient(t), "")
	if _, err := c.LoginRequest(t.Context(), challenge); err != nil {
		t.Fatalf("a fresh challenge: %v", err)
	}
	expire(t, challengeCalls[:3], challenge)
}

// A consent challenge expires like a login challenge.
func TestInterop_Hydra_ExpiredConsentChallenge(t *testing.T) {
	t.Parallel()
	a := acceptedLogin(t)
	expire(t, challengeCalls[3:], follow(t, a.browser, a.next, "consent_challenge"))
}

// expire waits until the server refuses challenge as too old, and requires
// ErrInvalidChallenge of every call about it. The first call reads it.
func expire(t *testing.T, calls []challengeCall, challenge string) {
	t.Helper()
	read := calls[0]
	status, answer := raw(t, read.method, read.target(challenge), ``)
	for deadline := time.Now().Add(40 * time.Second); status == http.StatusOK && time.Now().Before(deadline); {
		time.Sleep(time.Second)
		status, answer = raw(t, read.method, read.target(challenge), ``)
	}
	if status != http.StatusUnauthorized || !strings.Contains(answer, `"error":"request_unauthorized"`) {
		t.Fatalf("the server answered %d %s; does it run with TTL_LOGIN_CONSENT_REQUEST=15s?", status, answer)
	}
	for _, call := range calls {
		if err := call.do(t.Context(), admin(t, adminURL), challenge); !errors.Is(err, hydra.ErrInvalidChallenge) {
			t.Errorf("%s: err = %v, want ErrInvalidChallenge", call.name, err)
		}
	}
}

// The package maps 409 and 410 defensively: the server sends neither, also once
// a challenge's redirect was followed.
func TestInterop_Hydra_FollowedChallengeStillAnswered(t *testing.T) {
	t.Parallel()
	c := admin(t, adminURL)
	still := func(calls []challengeCall, challenge string) {
		for _, call := range calls {
			if err := call.do(t.Context(), c, challenge); err != nil {
				t.Errorf("%s after its redirect was followed: %v", call.name, err)
			}
		}
	}
	browser := newBrowser(t)
	login, _ := begin(t, browser, publicClient(t), "")
	to, err := c.AcceptLogin(t.Context(), login, hydra.AcceptLogin{Subject: "u1"})
	if err != nil {
		t.Fatalf("AcceptLogin: %v", err)
	}
	consent := follow(t, browser, to, "consent_challenge")
	still(challengeCalls[:3], login)
	if to, err = c.AcceptConsent(t.Context(), consent, hydra.AcceptConsent{}); err != nil {
		t.Fatalf("AcceptConsent: %v", err)
	}
	follow(t, browser, to, "code")
	still(challengeCalls[3:], consent)
}
