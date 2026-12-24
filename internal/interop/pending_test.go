//go:build interop

package interop_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hydra"
)

// accepted is a flow taken to an accept whose redirect has not been followed.
type accepted struct {
	client                  registered
	browser                 *http.Client
	subject, verifier, next string
}

func acceptedLogin(t *testing.T) accepted {
	t.Helper()
	a := accepted{client: publicClient(t), browser: newBrowser(t), subject: rand.Text()}
	login, verifier := begin(t, a.browser, a.client, "")
	to, err := admin(t, adminURL).AcceptLogin(t.Context(), login, hydra.AcceptLogin{Subject: a.subject, Remember: true})
	if err != nil {
		t.Fatalf("AcceptLogin: %v", err)
	}
	a.verifier, a.next = verifier, to
	return a
}

func acceptedConsent(t *testing.T) accepted {
	t.Helper()
	a := acceptedLogin(t)
	consent := follow(t, a.browser, a.next, "consent_challenge")
	to, err := admin(t, adminURL).AcceptConsent(t.Context(), consent, hydra.AcceptConsent{GrantScope: []string{scopeRead, offline}, Remember: true})
	if err != nil {
		t.Fatalf("AcceptConsent: %v", err)
	}
	a.next = to
	return a
}

// A grant or a sign-in begins when the browser follows the accept's redirect,
// and a revocation covers those that have begun.
func TestInterop_Hydra_GrantBeginsAtRedirect(t *testing.T) {
	t.Parallel()
	t.Run("consent", func(t *testing.T) {
		t.Parallel()
		c, a := admin(t, adminURL), acceptedConsent(t)
		if got := consents(t, a.subject); len(got) != 0 {
			t.Fatalf("before the redirect is followed: consents %q, want none listed", got)
		}
		if err := c.RevokeConsentSessions(t.Context(), hydra.RevokeConsent{Subject: a.subject, All: true}); err != nil {
			t.Fatalf("RevokeConsentSessions: %v", err)
		}
		got := redeem(t, a.client, follow(t, a.browser, a.next, "code"), a.verifier)
		verify(t, introspector(t, nil), got.Access)
		if on, _ := active(t, got.Refresh); !on {
			t.Error("the refresh token is not active")
		}
		if ids := consents(t, a.subject); len(ids) != 1 {
			t.Errorf("after: consents %q, want one", ids)
		}
	})
	t.Run("login", func(t *testing.T) {
		t.Parallel()
		c, a := admin(t, adminURL), acceptedLogin(t)
		if err := c.RevokeLoginSessions(t.Context(), hydra.RevokeLogin{Subject: a.subject}); err != nil {
			t.Fatalf("RevokeLoginSessions: %v", err)
		}
		follow(t, a.browser, a.next, "consent_challenge")
		challenge, _ := begin(t, a.browser, a.client, "")
		req, err := c.LoginRequest(t.Context(), challenge)
		if err != nil || !req.Skip || req.Subject != a.subject {
			t.Errorf("after: Skip %v, Subject %q (%v); want the sign-in remembered", req.Skip, req.Subject, err)
		}
	})
}

// loginConsentTTL is the run's ttl.login_consent_request.
const loginConsentTTL = 15 * time.Second

// Once the ttl has passed since the accept, its redirect is refused, so a
// revocation after that covers everything the accept led to.
func TestInterop_Hydra_PendingAcceptExpires(t *testing.T) {
	t.Parallel()
	for name, pending := range map[string]func(*testing.T) accepted{"login": acceptedLogin, "consent": acceptedConsent} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := pending(t)
			time.Sleep(loginConsentTTL + 2*time.Second)
			q := redirected(t, a.browser, a.next)
			if q.Get("error") != "request_unauthorized" || q.Has("code") || q.Has("consent_challenge") {
				t.Errorf("redirected with %v, want the error request_unauthorized alone", q)
			}
			if ids := consents(t, a.subject); len(ids) != 0 {
				t.Errorf("consents %q, want none", ids)
			}
		})
	}
}

// registerAs registers a public client under an id of the caller's choosing.
func registerAs(t *testing.T, id string) {
	t.Helper()
	body, err := json.Marshal(struct {
		ID         string   `json:"client_id"`
		AuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes []string `json:"grant_types"`
		Redirects  []string `json:"redirect_uris"`
	}{id, "none", []string{"authorization_code"}, []string{callbackURL}})
	if err != nil {
		t.Fatal(err)
	}
	if status, answer := raw(t, http.MethodPost, adminURL+"/admin/clients", string(body)); status != http.StatusCreated {
		t.Fatalf("register %q: %d %s", id, status, answer)
	}
}

// CWE-706: an id that ends in a slash is refused, and no client is deleted,
// neither that one nor the one named without the slash.
func TestInterop_Hydra_DeleteClientTrailingSlash(t *testing.T) {
	t.Parallel()
	c := admin(t, adminURL)
	for name, twin := range map[string]bool{"alone": false, "beside its twin": true} {
		base := rand.Text()
		ids := []string{base + "/"}
		if twin {
			ids = append(ids, base)
		}
		for _, id := range ids {
			registerAs(t, id)
		}
		if err := c.DeleteClient(t.Context(), base+"/"); err == nil {
			t.Errorf("%s: DeleteClient reported success", name)
		}
		for _, id := range ids {
			if !listed(t, id) {
				t.Errorf("%s: %q is gone", name, id)
			}
		}
	}
}
