//go:build interop

package interop_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// CWE-613: the server lists no grant that was answered from a remembered
// consent (Skip), as any returning user's is, though its tokens are live. A
// sweep by the listed ids leaves it; one by the subject does not.
func TestInterop_Hydra_ListOmitsSkippedConsent(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		selects func(client registered, subject, first, skipped string) hydra.RevokeConsent
		live    [2]bool // the first grant and the skipped one, afterwards
	}{
		"the listed id": {func(_ registered, _, first, _ string) hydra.RevokeConsent {
			return hydra.RevokeConsent{ConsentRequestID: first}
		}, [2]bool{false, true}},
		"the skipped grant's own id": {func(_ registered, _, _, skipped string) hydra.RevokeConsent {
			return hydra.RevokeConsent{ConsentRequestID: skipped}
		}, [2]bool{true, false}},
		"the subject and the client": {func(client registered, subject, _, _ string) hydra.RevokeConsent {
			return hydra.RevokeConsent{Subject: subject, Client: client.ID}
		}, [2]bool{}},
		"the subject, every grant": {func(_ registered, subject, _, _ string) hydra.RevokeConsent {
			return hydra.RevokeConsent{Subject: subject, All: true}
		}, [2]bool{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, client, subject, browser := admin(t, adminURL), publicClient(t), rand.Text(), newBrowser(t)
			var ids, refresh [2]string
			for i := range ids {
				login, verifier := begin(t, browser, client, "")
				to, err := c.AcceptLogin(t.Context(), login, hydra.AcceptLogin{Subject: subject, Remember: true})
				if err != nil {
					t.Fatalf("AcceptLogin: %v", err)
				}
				consent := follow(t, browser, to, "consent_challenge")
				req, err := c.ConsentRequest(t.Context(), consent)
				if err != nil || req.Skip != (i == 1) {
					t.Fatalf("flow %d: Skip = %v (%v)", i, req.Skip, err)
				}
				to, err = c.AcceptConsent(t.Context(), consent, hydra.AcceptConsent{GrantScope: req.RequestedScope, Remember: true})
				if err != nil {
					t.Fatalf("AcceptConsent: %v", err)
				}
				ids[i], refresh[i] = req.ConsentRequestID, redeem(t, client, follow(t, browser, to, "code"), verifier).Refresh
				if on, _ := active(t, refresh[i]); !on {
					t.Fatalf("flow %d: the refresh token is not active", i)
				}
			}
			if got := consents(t, subject); !slices.Equal(got, ids[:1]) {
				t.Errorf("listed %q, want the first grant alone: %q", got, ids[:1])
			}
			if err := c.RevokeConsentSessions(t.Context(), tt.selects(client, subject, ids[0], ids[1])); err != nil {
				t.Fatalf("RevokeConsentSessions: %v", err)
			}
			for i, want := range tt.live {
				if on, _ := active(t, refresh[i]); on != want {
					t.Errorf("after: the refresh token of flow %d has active %v, want %v", i, on, want)
				}
			}
		})
	}
}

// CWE-613: the server also stops listing a grant whose remember_for has run
// out, remembered or not, though its tokens are live. The package sends no
// remember_for, so the server's own API accepts here.
func TestInterop_Hydra_ListOmitsGrantPastRememberFor(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		remember bool
		selects  func(client registered, subject string) hydra.RevokeConsent
	}{
		"remembered, ended by the subject": {true, func(_ registered, subject string) hydra.RevokeConsent {
			return hydra.RevokeConsent{Subject: subject, All: true}
		}},
		"not remembered, ended by the subject and the client": {false, func(client registered, subject string) hydra.RevokeConsent {
			return hydra.RevokeConsent{Subject: subject, Client: client.ID}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, client, subject := admin(t, adminURL), publicClient(t), rand.Text()
			var ids, refresh [2]string
			for i, seconds := range []int{3600, 1} { // the first is the control: it stays listed
				browser := newBrowser(t)
				login, verifier := begin(t, browser, client, "")
				to, err := c.AcceptLogin(t.Context(), login, hydra.AcceptLogin{Subject: subject})
				if err != nil {
					t.Fatalf("AcceptLogin: %v", err)
				}
				challenge := follow(t, browser, to, "consent_challenge")
				req, err := c.ConsentRequest(t.Context(), challenge)
				if err != nil || req.Skip {
					t.Fatalf("flow %d: Skip = %v (%v)", i, req.Skip, err)
				}
				status, answer := raw(t, http.MethodPut, adminURL+consentPath+"/accept?consent_challenge="+url.QueryEscape(challenge),
					`{"grant_scope":["`+scopeRead+`","`+offline+`"],"remember":`+strconv.FormatBool(tt.remember)+`,"remember_for":`+strconv.Itoa(seconds)+`}`)
				var accepted struct {
					To string `json:"redirect_to"`
				}
				if err := json.Unmarshal([]byte(answer), &accepted); err != nil || status != http.StatusOK {
					t.Fatalf("accept with remember_for: %d %s (%v)", status, answer, err)
				}
				ids[i], refresh[i] = req.ConsentRequestID, redeem(t, client, follow(t, browser, accepted.To, "code"), verifier).Refresh
			}
			got := consents(t, subject)
			for limit := time.Now().Add(time.Minute); slices.Contains(got, ids[1]); {
				last := time.Now().After(limit) // asked now, the answer cannot be early
				if got = consents(t, subject); last {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !slices.Equal(got, ids[:1]) {
				t.Errorf("listed %q, want the grant whose remember_for still runs, alone: %q", got, ids[:1])
			}
			for i := range refresh {
				if on, _ := active(t, refresh[i]); !on {
					t.Fatalf("flow %d: the refresh token is not active: the omission would not matter", i)
				}
			}
			if err := c.RevokeConsentSessions(t.Context(), tt.selects(client, subject)); err != nil {
				t.Fatalf("RevokeConsentSessions: %v", err)
			}
			for i := range refresh {
				if on, _ := active(t, refresh[i]); on {
					t.Errorf("flow %d: the refresh token outlives the revocation", i)
				}
			}
		})
	}
}

// selfRegistered is a client that anyone made through dynamic registration,
// with a name of n bytes. It is gone when the test ends, so only a test that is
// not parallel may use it: nothing else can then list what it broke.
func selfRegistered(t *testing.T, n int) registered {
	t.Helper()
	body, err := json.Marshal(registration{ //nolint:gosec // G117: a public client, which has no secret
		Name: strings.Repeat("a", n), AuthMethod: "none", GrantTypes: []string{"authorization_code", "refresh_token"},
		RedirectURIs: []string{callbackURL}, Scope: scopeRead + " " + scopeWrite + " " + offline,
	})
	if err != nil {
		t.Fatal(err)
	}
	remover := admin(t, adminURL)
	var status int
	var answer string
	for range cutLimit {
		status, answer, err = exchange(t.Context(), own(t), http.MethodPost, publicURL+"/oauth2/register", "application/json", string(body))
		if status != statusBodyLate && !isCut(err) {
			break
		}
		removeOversized(t, remover) // the server may have stored it and cut its answer
	}
	if err != nil {
		t.Fatalf("dynamic registration: %v", err)
	}
	var c registered
	if err := json.Unmarshal([]byte(answer), &c); err != nil || status != http.StatusCreated {
		t.Fatalf("dynamic registration: %d %.200s (%v); does the server run with OIDC_DYNAMIC_CLIENT_REGISTRATION_ENABLED=true?", status, answer, err)
	}
	t.Cleanup(func() { // t.Context is done by now
		if err := remover.DeleteClient(context.Background(), c.ID); err != nil {
			t.Errorf("remove the registration: %v", err)
		}
	})
	return c
}

// statusBodyLate is Hydra's status for a body it gave up waiting for.
const statusBodyLate = 499

// removeOversized deletes every client whose record is over what a page may
// hold: left behind, one would fail each later test that lists the clients.
func removeOversized(t *testing.T, c *hydra.Client) {
	t.Helper()
	next := ""
	for range 1000 {
		page, err := c.ListClients(t.Context(), next)
		next = page.NextPageToken
		var tooLarge *hydra.OversizedRecordError
		if errors.As(err, &tooLarge) {
			next, err = tooLarge.NextPageToken, c.DeleteClient(t.Context(), tooLarge.ID)
		}
		if err != nil {
			t.Fatalf("remove what a cut registration left: %v", err)
		}
		if next == "" {
			return
		}
	}
	t.Fatal("over 1000 pages of clients")
}

// consentTo takes subject through a flow for client whose request URL ends in
// extra, and returns the id of the grant. When the server cuts an answer to the
// browser or the client, the flow ends there and another starts.
func consentTo(t *testing.T, client registered, subject, extra string) string {
	t.Helper()
	c := admin(t, adminURL)
	return restarted(t, "the server cut an answer", isCut, func() (id string, err error) {
		browser := newBrowser(t)
		login, verifier, err := tryBegin(t.Context(), publicURL, browser, client, "", extra)
		if err != nil {
			return "", err
		}
		to, err := c.AcceptLogin(t.Context(), login, hydra.AcceptLogin{Subject: subject})
		if err != nil {
			return "", err
		}
		challenge, err := tryFollow(t.Context(), browser, to, "consent_challenge")
		if err != nil {
			return "", err
		}
		// Not ConsentRequest: this answer repeats the client too, and that stops at 1 MiB.
		status, answer := raw(t, http.MethodGet, challengeCalls[3].target(adminURL, challenge), "")
		var req struct {
			ID string `json:"consent_request_id"`
		}
		if json.Unmarshal([]byte(answer), &req) != nil || status != http.StatusOK || req.ID == "" {
			return "", fmt.Errorf("the consent request: %d %.200s", status, answer)
		}
		if to, err = c.AcceptConsent(t.Context(), challenge, hydra.AcceptConsent{GrantScope: []string{scopeRead, offline}}); err != nil {
			return "", err
		}
		code, err := tryFollow(t.Context(), browser, to, "code")
		if err == nil {
			_, err = tryRedeem(t, client, code, verifier)
		}
		if err != nil { // the grant may have begun all the same, and would be listed
			return "", errors.Join(err, c.RevokeConsentSessions(t.Context(), hydra.RevokeConsent{ConsentRequestID: req.ID}))
		}
		return req.ID, nil
	})
}

// CWE-400: a registration of 1 MiB, which needs no credential, and a grant to
// that client leave both lists whole.
//
//nolint:paralleltest // see selfRegistered
func TestInterop_Hydra_LargeRegistrationIsListed(t *testing.T) {
	large, subject := selfRegistered(t, 1<<20), rand.Text()
	want := []string{consentTo(t, publicClient(t), subject, ""), consentTo(t, large, subject, "")}
	if !listed(t, large.ID) {
		t.Error("the client is not listed")
	}
	got := consents(t, subject)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("consents %q, want %q", got, want)
	}
}

// CWE-400: a record over what a page may hold is found, passed and removed with
// nothing but the package.
//
//nolint:paralleltest // see selfRegistered
func TestInterop_Hydra_OversizedClientFoundAndRemoved(t *testing.T) {
	sound := []string{publicClient(t).ID, publicClient(t).ID, publicClient(t).ID}
	large, c := selfRegistered(t, 17<<20), admin(t, adminURL)
	// sweep lists every client and returns their ids and those that are too large.
	sweep := func() (ids, oversized []string) {
		t.Helper()
		next := ""
		for range 1000 {
			page, err := c.ListClients(t.Context(), next)
			var tooLarge *hydra.OversizedRecordError
			switch {
			case errors.As(err, &tooLarge):
				oversized = append(oversized, tooLarge.ID)
				next = tooLarge.NextPageToken
			case err != nil:
				t.Fatalf("ListClients: %v", err)
			default:
				next = page.NextPageToken
			}
			for _, client := range page.Clients {
				ids = append(ids, client.ClientID)
			}
			if next == "" {
				return ids, oversized
			}
		}
		t.Fatal("over 1000 pages of clients")
		return nil, nil
	}
	ids, oversized := sweep()
	if !slices.Equal(oversized, []string{large.ID}) {
		t.Fatalf("too large: %q, want %q", oversized, large.ID)
	}
	for _, id := range sound {
		if !slices.Contains(ids, id) {
			t.Errorf("client %s is not listed", id)
		}
	}
	if err := c.DeleteClient(t.Context(), oversized[0]); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	after, oversized := sweep()
	if len(oversized) != 0 || !slices.Equal(after, ids) {
		t.Errorf("after: %d clients and %q too large; want the same %d and none", len(after), oversized, len(ids))
	}
}

// CWE-400: the same for a grant. The list says which one it cannot read; with
// that one revoked it is whole again.
//
//nolint:paralleltest // see selfRegistered
func TestInterop_Hydra_OversizedConsentFoundAndRevoked(t *testing.T) {
	c, large, subject := admin(t, adminURL), selfRegistered(t, 17<<20), rand.Text()
	before, rogue, after := consentTo(t, publicClient(t), subject, ""), consentTo(t, large, subject, ""), consentTo(t, publicClient(t), subject, "")
	sound := []string{before, after}
	got, err := c.ListConsentSessions(t.Context(), subject)
	var tooLarge *hydra.OversizedRecordError
	if !errors.As(err, &tooLarge) || tooLarge.ID != rogue || got != nil {
		t.Fatalf("%d consents, %v; want an error that names %s", len(got), err, rogue)
	}
	if err := c.RevokeConsentSessions(t.Context(), hydra.RevokeConsent{ConsentRequestID: tooLarge.ID}); err != nil {
		t.Fatalf("RevokeConsentSessions: %v", err)
	}
	left := consents(t, subject)
	slices.Sort(left)
	slices.Sort(sound)
	if !slices.Equal(left, sound) {
		t.Errorf("after: consents %q, want %q", left, sound)
	}

	// Ending everything of the subject needs no list.
	consentTo(t, large, subject, "")
	if err := c.RevokeConsentSessions(t.Context(), hydra.RevokeConsent{Subject: subject, All: true}); err != nil {
		t.Fatalf("RevokeConsentSessions: %v", err)
	}
	if left := consents(t, subject); len(left) != 0 {
		t.Errorf("after the subject was revoked: consents %q, want none", left)
	}
}

// CWE-400: a consent repeats the URL of its authorization request, which the
// client chooses and which may be close to 1 MiB, for every client and without
// dynamic registration. Together these grants pass what a page may hold.
//
//nolint:paralleltest // its long answers would hold up the tests that wait for a ttl
func TestInterop_Hydra_LongRequestURLsAreListed(t *testing.T) {
	client, subject := publicClient(t), rand.Text()
	want := make([]string, 0, 18)
	for range cap(want) {
		want = append(want, consentTo(t, client, subject, "&x="+strings.Repeat("a", 1_000_000)))
	}
	got := consents(t, subject)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%d consents, want %d", len(got), len(want))
	}
}
