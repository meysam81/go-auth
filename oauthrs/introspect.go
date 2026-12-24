package oauthrs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/internal/outbound"
)

const maxIntrospectionBytes = 64 << 10

// Introspector verifies bearer tokens at an introspection endpoint.
type Introspector struct {
	endpoint, issuer string
	client           *http.Client
	audience         AudienceRule
	auth             IntrospectionAuth
	tokenUse         TokenUseRule
	clientTokens     ClientTokenRule
	leeway           time.Duration // 0 for NoLeeway
	now              func() time.Time
	cache            *cache // nil without a CacheTTL
	flight           flight
}

// Token is what a verified access token asserts. Ext is the endpoint's ext
// member, undecoded: unmarshal it into the application's own struct.
type Token struct {
	Subject   string
	ClientID  string
	Issuer    string
	TokenUse  string // "access_token", or "" under TokenUseNotReported when the answer has none
	Scopes    []string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time // zero when the answer has none
	NotBefore time.Time // zero when the answer has none
	Ext       json.RawMessage
}

// HasScopes reports whether t carries every one of required.
func (t Token) HasScopes(required ...string) bool {
	for _, s := range required {
		if !slices.Contains(t.Scopes, s) {
			return false
		}
	}
	return true
}

// Verify asks the endpoint about token and returns it only when it is an
// active access token from the issuer with a subject, a client and a future
// expiry. Every refusal matches ErrInvalidToken; any other error is an
// infrastructure failure. With a CacheTTL, a verified token is answered from
// memory until min(CacheTTL, exp); a refusal or a failure is never cached.
// Concurrent calls for one token share one request.
func (in *Introspector) Verify(ctx context.Context, token string) (Token, error) {
	if !validToken(token) {
		return Token{}, fail("token is not a b64token of at most 4096 bytes")
	}
	k := sha256.Sum256([]byte(token))
	if in.cache != nil {
		if t, ok := in.cache.get(k, in.now()); ok {
			return t, nil
		}
	}
	return in.flight.do(ctx, k, func(ctx context.Context) (Token, error) {
		ir, err := in.fetch(ctx, token)
		if err != nil {
			return Token{}, err
		}
		v := in.judge(ir, in.now())
		if v.err == nil && in.cache != nil {
			in.cache.put(k, v.tok, in.now())
		}
		return v.tok, v.err
	})
}

// fetch asks the endpoint about token. Its error is always an infrastructure
// failure.
func (in *Introspector) fetch(ctx context.Context, token string) (*introspection, error) {
	form := url.Values{"token": {token}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.endpoint, strings.NewReader(form))
	if err != nil {
		return nil, fmt.Errorf("oauthrs: introspection request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if h := in.auth.header(); h != "" {
		req.Header.Set("Authorization", h)
	}
	resp, err := outbound.Do(in.client, req, maxIntrospectionBytes)
	if err != nil {
		return nil, fmt.Errorf("oauthrs: introspection: %w", err)
	}
	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("oauthrs: introspection: status %d", resp.Status)
	}
	var ir introspection
	if err := json.Unmarshal(resp.Body, &ir); err != nil {
		return nil, fmt.Errorf("oauthrs: introspection answer: %w", err)
	}
	return &ir, nil
}
