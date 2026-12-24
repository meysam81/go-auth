package oauthrs_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

// Every field but CacheTTL, CacheSize and Now is a choice the application must
// make. The endpoint here is a stand-in that answers in the same process.
func ExampleNewIntrospector() {
	clientSecret := rand.Text() // yours comes from where you keep secrets
	endpoint := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Request: r, Body: io.NopCloser(strings.NewReader(`{
			"active": true, "token_use": "access_token", "iss": "https://auth.example.com", "sub": "user-1",
			"client_id": "client-1", "aud": ["https://api.example.com/mcp"], "scope": "read write", "exp": 1767323045
		}`))}, nil
	})
	in, err := oauthrs.NewIntrospector(oauthrs.IntrospectorConfig{
		Endpoint:        "https://auth.example.com/oauth2/introspect",
		Issuer:          "https://auth.example.com",
		HTTPClient:      &http.Client{Timeout: 5 * time.Second, Transport: endpoint},
		Audience:        oauthrs.RequireAudience("https://api.example.com/mcp"),
		Auth:            oauthrs.BasicIntrospectionAuth("resource-server", clientSecret),
		TokenUse:        oauthrs.RequireAccessTokenUse,
		ClientTokens:    oauthrs.RefuseSubjectIsClientID,
		MaxConcurrent:   64,
		CacheTTL:        30 * time.Second,
		RefusalCacheTTL: 10 * time.Second,
		Leeway:          30 * time.Second,
		Now:             func() time.Time { return time.Unix(1767319445, 0) }, // the example's own clock
	})
	if err != nil {
		log.Fatal(err)
	}
	tok, err := in.Verify(context.Background(), "ory_at_example")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(tok.Subject, tok.ClientID, tok.HasScopes("write"), tok.HasScopes("admin"))
	// Output: user-1 client-1 true false
}

// A verified token that lacks a scope gets 403 and the scope it needs.
func ExampleResource_WriteChallenge() {
	res, err := oauthrs.NewResource(oauthrs.ResourceConfig{
		Resource:             "https://api.example.com/mcp",
		AuthorizationServers: []string{"https://auth.example.com"},
		ScopesSupported:      []string{"read", "write"},
	})
	if err != nil {
		log.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := res.WriteChallenge(w, oauthrs.InsufficientScope, "write"); err != nil {
		log.Fatal(err)
	}
	fmt.Println(w.Code)
	fmt.Println(w.Header().Get("WWW-Authenticate"))
	// Output:
	// 403
	// Bearer error="insufficient_scope", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="write"
}
