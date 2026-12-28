package oauthrs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/internal/outbound"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

const maxIntrospectionBytes = 64 << 10

// errNoClock refuses the zero time: every expiry lies after it, so nothing
// would ever expire, cached answers included.
var errNoClock = errors.New("oauthrs: Now returned the zero time")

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
	cacheTTL         time.Duration
	refusalCacheTTL  time.Duration
	verified         *cache // nil without a CacheTTL
	refused          *cache // nil under NoRefusalCache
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

// Verify asks the endpoint about token and returns it only when it is active
// and meets every rule of the config; the package documentation lists them in
// order. Every refusal matches ErrInvalidToken. Any other error is an
// infrastructure failure, among them all MaxConcurrent requests being in use:
// Verify then fails at once and never queues.
//
// With a CacheTTL a verified token is answered from memory until the earlier
// of CacheTTL and its exp, and with a RefusalCacheTTL a refusal is, unless the
// token is only not valid yet; both count from the moment the request started.
// A failure is never cached. Concurrent calls for one token then share one
// request, so a revoked token may still be accepted for as long as CacheTTL
// plus the time of one request.
//
// With CacheTTL 0 a call never joins another call's request: every token is
// accepted on an answer the server gave after the call began, and every call
// takes one of the MaxConcurrent requests.
//
// The Token is the caller's own: its slices are shared with no other caller and
// not with the cache.
func (in *Introspector) Verify(ctx context.Context, token string) (Token, error) {
	if in == nil || in.client == nil {
		return Token{}, errors.New("oauthrs: the Introspector was not built by NewIntrospector")
	}
	if !validToken(token) {
		return Token{}, fail("token is not a b64token of at most 4096 bytes")
	}
	k, now := sha256.Sum256([]byte(token)), in.now()
	if now.IsZero() {
		return Token{}, errNoClock
	}
	if v, ok := in.verified.get(k, now); ok {
		return v.tok, nil
	}
	if v, ok := in.refused.get(k, now); ok {
		return Token{}, v.err
	}
	return in.flight.do(ctx, k, func(ctx context.Context) verdict {
		start := in.now()
		ir, err := in.fetch(ctx, token)
		if err != nil {
			return verdict{err: err}
		}
		answered := in.now()
		if answered.IsZero() {
			return verdict{err: errNoClock}
		}
		v := in.judge(ir, answered)
		in.remember(k, v, start)
		return v
	})
}

// remember caches v if it may be cached, counting from start, the time just
// before the request: the server answered at some later moment, so the TTL is a
// true bound on how old an answer can be.
func (in *Introspector) remember(k key, v verdict, start time.Time) {
	switch {
	case !v.keep:
	case v.err != nil:
		in.refused.put(k, v, start.Add(in.refusalCacheTTL))
	default:
		expires := start.Add(in.cacheTTL)
		if v.tok.ExpiresAt.Before(expires) {
			expires = v.tok.ExpiresAt
		}
		in.verified.put(k, v, expires)
	}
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
		return nil, fmt.Errorf("oauthrs: introspection: %w", verdicts.Outage(err))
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
