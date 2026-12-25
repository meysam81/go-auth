//go:build interop

package interop_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/oauthrs"
)

// active is what the server itself says about token.
func active(t *testing.T, token string) (isActive bool, use string) {
	t.Helper()
	status, answer, err := exchange(t.Context(), own(t), http.MethodPost, adminURL+"/admin/oauth2/introspect",
		"application/x-www-form-urlencoded", url.Values{"token": {token}}.Encode())
	var got struct {
		Active   bool   `json:"active"`
		TokenUse string `json:"token_use"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal([]byte(answer), &got) != nil {
		t.Fatalf("introspection: %d %s (%v)", status, answer, err)
	}
	return got.Active, got.TokenUse
}

func audience(resource string) func(*oauthrs.IntrospectorConfig) {
	return func(cfg *oauthrs.IntrospectorConfig) { cfg.Audience = oauthrs.RequireAudience(resource) }
}

func newResource() string { return "https://api.example.test/" + rand.Text() }

// RFC 8707: a token is accepted by the resource it was granted for and by no
// other.
func TestInterop_OAuthRS_GrantedAudience(t *testing.T) {
	t.Parallel()
	resource := newResource()
	g := authorize(t, publicClient(t), signIn{subject: rand.Text(), granted: []string{resource}})
	got := verify(t, introspector(t, audience(resource)), g.access)
	if got.Subject != g.subject || got.ClientID != g.client || !slices.Equal(got.Audience, []string{resource}) ||
		!got.HasScopes(scopeRead) || got.HasScopes(scopeWrite) {
		t.Errorf("token = %+v", got)
	}
	refused(t, "another resource", introspector(t, audience(newResource())), g.access)
}

// RFC 7662: introspection covers refresh tokens too, with the subject, client
// and audience of the access token beside them; token_use tells the two apart.
func TestInterop_OAuthRS_RefreshToken(t *testing.T) {
	t.Parallel()
	resource := newResource()
	g := authorize(t, publicClient(t), signIn{subject: rand.Text(), granted: []string{resource}})
	in := introspector(t, audience(resource))
	verify(t, in, g.access)
	if on, use := active(t, g.refresh); !on || use != "refresh_token" {
		t.Fatalf("the server says active %v, token_use %q; the refusal below would prove nothing", on, use)
	}
	refused(t, "a refresh token", in, g.refresh)
}

// A client's own token names the client as its subject and carries no
// audience.
func TestInterop_OAuthRS_ClientCredentials(t *testing.T) {
	t.Parallel()
	client := newClient(t, registration{Secret: rand.Text(), AuthMethod: "client_secret_post",
		GrantTypes: []string{"client_credentials"}, Scope: scopeRead})
	got := token(t, url.Values{"grant_type": {"client_credentials"}, "client_id": {client.ID}, "client_secret": {client.Secret}, "scope": {scopeRead}})
	accept := introspector(t, func(cfg *oauthrs.IntrospectorConfig) { cfg.ClientTokens = oauthrs.AcceptSubjectIsClientID })
	if tok := verify(t, accept, got.Access); tok.Subject != client.ID || tok.ClientID != client.ID || len(tok.Audience) != 0 {
		t.Errorf("token = %+v", tok)
	}
	refused(t, "under RefuseSubjectIsClientID", introspector(t, nil), got.Access)
}

// RFC 7009: revoking one consent ends its tokens at once and no other's.
func TestInterop_OAuthRS_RevokedConsent(t *testing.T) {
	t.Parallel()
	subject := rand.Text()
	gone, kept := authorize(t, publicClient(t), signIn{subject: subject}), authorize(t, publicClient(t), signIn{subject: subject})
	in := introspector(t, nil)
	verify(t, in, gone.access)
	verify(t, in, kept.access)
	if err := admin(t, adminURL).RevokeConsentSessions(t.Context(), hydra.RevokeConsent{ConsentRequestID: gone.consentID}); err != nil {
		t.Fatalf("RevokeConsentSessions: %v", err)
	}
	refused(t, "the revoked grant's token", in, gone.access)
	if on, _ := active(t, gone.refresh); on {
		t.Error("the revoked grant's refresh token is still active")
	}
	verify(t, in, kept.access)
}
