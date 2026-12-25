//go:build interop

package interop_test

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/hydra"
)

// A revocation made after the redirect was followed covers what the accept led
// to: a code not yet redeemed, and the sign-in that the session id of its login
// request names.
func TestInterop_Hydra_SecondRevocationEndsFollowedAccept(t *testing.T) {
	t.Parallel()
	t.Run("unredeemed code", func(t *testing.T) {
		t.Parallel()
		c, a := admin(t, adminURL), acceptedConsent(t)
		all := hydra.RevokeConsent{Subject: a.subject, All: true}
		if err := c.RevokeConsentSessions(t.Context(), all); err != nil {
			t.Fatalf("RevokeConsentSessions: %v", err)
		}
		code := follow(t, a.browser, a.next, "code")
		if err := c.RevokeConsentSessions(t.Context(), all); err != nil {
			t.Fatalf("RevokeConsentSessions: %v", err)
		}
		status, answer, err := exchange(t.Context(), own(t), http.MethodPost, publicURL+"/oauth2/token", "application/x-www-form-urlencoded",
			url.Values{"grant_type": {"authorization_code"}, "client_id": {a.client.ID}, "code": {code},
				"redirect_uri": {callbackURL}, "code_verifier": {a.verifier}}.Encode())
		if err != nil || status != http.StatusBadRequest || !strings.Contains(answer, `"error":"invalid_grant"`) {
			t.Errorf("redeeming after the second revocation: %d %s (%v), want invalid_grant", status, answer, err)
		}
	})
	t.Run("session id", func(t *testing.T) {
		t.Parallel()
		c, browser, client := admin(t, adminURL), newBrowser(t), publicClient(t)
		challenge, _ := begin(t, browser, client, "")
		first, err := c.LoginRequest(t.Context(), challenge)
		if err != nil || first.SessionID == "" {
			t.Fatalf("LoginRequest: session id %q (%v)", first.SessionID, err)
		}
		next, err := c.AcceptLogin(t.Context(), challenge, hydra.AcceptLogin{Subject: rand.Text(), Remember: true})
		if err != nil {
			t.Fatalf("AcceptLogin: %v", err)
		}
		bySession := hydra.RevokeLogin{SessionID: first.SessionID}
		if err := c.RevokeLoginSessions(t.Context(), bySession); err != nil {
			t.Fatalf("RevokeLoginSessions: %v", err)
		}
		follow(t, browser, next, "consent_challenge")
		if err := c.RevokeLoginSessions(t.Context(), bySession); err != nil {
			t.Fatalf("RevokeLoginSessions: %v", err)
		}
		again, _ := begin(t, browser, client, "")
		if req, err := c.LoginRequest(t.Context(), again); err != nil || req.Skip || req.Subject != "" {
			t.Errorf("after the second revocation: Skip %v, Subject %q (%v), want a new sign-in", req.Skip, req.Subject, err)
		}
	})
}
