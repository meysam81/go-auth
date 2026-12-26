package oauthrs

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/internal/outbound"
)

const (
	maxInFlight      = 1024
	maxWindow        = time.Minute // the most a cache TTL or the leeway may be
	defaultCacheSize = 10_000
	maxCacheSize     = 1 << 20
)

const (
	// NoRefusalCache asks the endpoint again about every refused token.
	NoRefusalCache time.Duration = -1
	// NoLeeway compares nbf with this host's clock exactly.
	NoLeeway time.Duration = -1
)

type audienceKind uint8

const (
	audienceUnset audienceKind = iota
	audienceRequired
	audienceByCaller
)

// AudienceRule says who checks that a token was issued for this resource. The
// zero value is refused.
type AudienceRule struct {
	kind     audienceKind
	resource string
}

// RequireAudience refuses a token whose aud does not hold resource, compared
// exactly. Use it whenever the authorization server grants audiences
// (RFC 8707, RFC 9068). resource must not be empty.
func RequireAudience(resource string) AudienceRule {
	return AudienceRule{kind: audienceRequired, resource: resource}
}

// AudienceCheckedByCaller declares that the application compares a binding
// claim of its own on every call. Without that check a token issued for
// another resource is accepted.
func AudienceCheckedByCaller() AudienceRule { return AudienceRule{kind: audienceByCaller} }

func (a AudienceRule) check() error {
	switch {
	case a.kind == audienceUnset:
		return errors.New("oauthrs: Audience is required: RequireAudience or AudienceCheckedByCaller")
	case a.kind == audienceRequired && a.resource == "":
		return errors.New("oauthrs: Audience: RequireAudience needs a resource")
	}
	return nil
}

type authScheme uint8

const (
	authNone authScheme = iota
	authBasic
	authBearer
)

type credential struct {
	scheme     authScheme
	id, secret string
}

// IntrospectionAuth is how the package authenticates to the introspection
// endpoint. The zero value is refused, and so are an empty id, secret or token
// and one holding CR or LF.
//
// The credential is held in a function: fmt, encoding/json and log/slog reach
// a code address and never the credential, under any verb.
type IntrospectionAuth struct{ c func() credential }

// NoIntrospectionAuth sends no credential. It declares that the endpoint is
// on a network the application controls, such as an admin endpoint inside a
// private network.
func NoIntrospectionAuth() IntrospectionAuth {
	return IntrospectionAuth{c: func() credential { return credential{} }}
}

// BasicIntrospectionAuth sends HTTP Basic client authentication
// (RFC 6749 section 2.3.1).
func BasicIntrospectionAuth(clientID, clientSecret string) IntrospectionAuth {
	return IntrospectionAuth{c: func() credential {
		return credential{scheme: authBasic, id: clientID, secret: clientSecret}
	}}
}

// BearerIntrospectionAuth sends token as a bearer credential (RFC 6750
// section 2.1).
func BearerIntrospectionAuth(token string) IntrospectionAuth {
	return IntrospectionAuth{c: func() credential { return credential{scheme: authBearer, secret: token} }}
}

// String is redacted.
func (a IntrospectionAuth) String() string { return "IntrospectionAuth(redacted)" }

// GoString is redacted.
func (a IntrospectionAuth) GoString() string { return "oauthrs." + a.String() }

// check names what is wrong and never quotes a credential.
func (a IntrospectionAuth) check() error {
	if a.c == nil {
		return errors.New("oauthrs: Auth is required: NoIntrospectionAuth, BasicIntrospectionAuth or BearerIntrospectionAuth")
	}
	c := a.c()
	if (c.scheme == authBasic && c.id == "") || (c.scheme != authNone && c.secret == "") {
		return errors.New("oauthrs: Auth: a credential is empty")
	}
	if strings.ContainsAny(c.id+c.secret, "\r\n") {
		return errors.New("oauthrs: Auth: a credential holds CR or LF")
	}
	return nil
}

// header is the Authorization value, "" for none. It is computed for each
// request and never stored, so it cannot be printed either.
func (a IntrospectionAuth) header() string {
	c := a.c()
	switch c.scheme {
	case authBasic:
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.id)+":"+url.QueryEscape(c.secret)))
	case authBearer:
		return "Bearer " + c.secret
	default:
		return ""
	}
}

// TokenUseRule says what the token_use member of an answer must be. RFC 7662
// does not define the member; Ory Hydra returns it.
type TokenUseRule uint8

const (
	// TokenUseUnset is refused by NewIntrospector.
	TokenUseUnset TokenUseRule = iota
	// RequireAccessTokenUse refuses any token whose token_use is not
	// "access_token", absent included.
	RequireAccessTokenUse
	// TokenUseNotReported declares that the server sends no token_use. One it
	// sends all the same must be "access_token". A refresh token the server
	// reports active cannot be told apart: require an audience the server does
	// not put on refresh tokens, or check the token's shape.
	TokenUseNotReported
)

// ClientTokenRule says whether a client's own token is accepted. It sees one
// thing, a sub equal to client_id, as Ory Hydra answers for client
// credentials: under either value a server that names a machine client's
// subject another way passes as a user.
type ClientTokenRule uint8

const (
	// ClientTokensUnset is refused by NewIntrospector.
	ClientTokensUnset ClientTokenRule = iota
	// RefuseSubjectIsClientID refuses a token whose sub equals its client_id.
	RefuseSubjectIsClientID
	// AcceptSubjectIsClientID accepts one: compare the two before treating a
	// subject as a person.
	AcceptSubjectIsClientID
)

// IntrospectorConfig configures token verification at an RFC 7662 endpoint.
// Every required field is refused at its zero value.
type IntrospectorConfig struct {
	Endpoint        string            // required, absolute; https, or http on a loopback host or with NoIntrospectionAuth
	Issuer          string            // required, the iss every token must carry, compared exactly
	HTTPClient      *http.Client      // required, with a Timeout; never follows a redirect
	Audience        AudienceRule      // required
	Auth            IntrospectionAuth // required
	TokenUse        TokenUseRule      // required
	ClientTokens    ClientTokenRule   // required
	MaxConcurrent   int               // required, 1 to 1024 requests in flight
	CacheTTL        time.Duration     // a revocation lags by at most this plus the time of one request; 0 = no cache, no joining; at most 60 s
	RefusalCacheTTL time.Duration     // required: NoRefusalCache, or up to 60 s
	CacheSize       int               // entries in each cache; 0 = 10,000; at most 1,048,576
	Leeway          time.Duration     // required: NoLeeway, or up to 60 s; for nbf only, never exp
	Now             func() time.Time  // nil = time.Now; the zero time makes Verify fail
}

// NewIntrospector validates cfg. A client credential is never sent in clear:
// with one, the endpoint must be https or on a loopback host.
func NewIntrospector(cfg IntrospectorConfig) (*Introspector, error) {
	u, err := outbound.ParseURL(cfg.Endpoint)
	if err != nil { // err quotes the URL, which may hold a secret in just the parts that are refused
		return nil, errors.New("oauthrs: Endpoint must be an absolute http or https URL with a host and no user info, query or fragment")
	}
	client, err := outbound.Client(cfg.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("oauthrs: %w", err)
	}
	if err := cfg.check(u); err != nil {
		return nil, err
	}
	in := &Introspector{
		endpoint: cfg.Endpoint, issuer: cfg.Issuer, client: client, audience: cfg.Audience, auth: cfg.Auth,
		tokenUse: cfg.TokenUse, clientTokens: cfg.ClientTokens, leeway: max(cfg.Leeway, 0), now: cfg.Now,
		cacheTTL: cfg.CacheTTL, refusalCacheTTL: cfg.RefusalCacheTTL,
		flight: flight{max: cfg.MaxConcurrent, shared: cfg.CacheTTL > 0, calls: make(map[key]*call)},
	}
	if in.now == nil {
		in.now = time.Now
	}
	size := cfg.CacheSize
	if size == 0 {
		size = defaultCacheSize
	}
	if cfg.CacheTTL > 0 {
		in.verified = newCache(size)
	}
	if cfg.RefusalCacheTTL > 0 {
		in.refused = newCache(size)
	}
	return in, nil
}

// check refuses a choice that is unset, unknown or out of range. u is the
// parsed Endpoint.
func (cfg *IntrospectorConfig) check(u *url.URL) error {
	if cfg.Issuer == "" {
		return errors.New("oauthrs: Issuer is required")
	}
	if err := cfg.Audience.check(); err != nil {
		return err
	}
	if err := cfg.Auth.check(); err != nil {
		return err
	}
	if u.Scheme != "https" && !loopbackHost(u.Hostname()) && cfg.Auth.c().scheme != authNone {
		return errors.New("oauthrs: Endpoint: a credential needs https, or http on a loopback host")
	}
	switch cfg.TokenUse {
	case RequireAccessTokenUse, TokenUseNotReported:
	default:
		return errors.New("oauthrs: TokenUse is required: RequireAccessTokenUse or TokenUseNotReported")
	}
	switch cfg.ClientTokens {
	case RefuseSubjectIsClientID, AcceptSubjectIsClientID:
	default:
		return errors.New("oauthrs: ClientTokens is required: RefuseSubjectIsClientID or AcceptSubjectIsClientID")
	}
	if cfg.MaxConcurrent < 1 || cfg.MaxConcurrent > maxInFlight {
		return fmt.Errorf("oauthrs: MaxConcurrent %d outside 1 to %d", cfg.MaxConcurrent, maxInFlight)
	}
	if cfg.CacheTTL < 0 || cfg.CacheTTL > maxWindow {
		return fmt.Errorf("oauthrs: CacheTTL %s outside 0 to %s", cfg.CacheTTL, maxWindow)
	}
	if err := optional("RefusalCacheTTL", "NoRefusalCache", cfg.RefusalCacheTTL); err != nil {
		return err
	}
	if cfg.CacheSize < 0 || cfg.CacheSize > maxCacheSize {
		return fmt.Errorf("oauthrs: CacheSize %d outside 0 to %d", cfg.CacheSize, maxCacheSize)
	}
	return optional("Leeway", "NoLeeway", cfg.Leeway)
}

// optional accepts the sentinel -1, which none names, or a value up to
// maxWindow; zero is a choice nobody made.
func optional(field, none string, d time.Duration) error {
	if d == -1 || (d > 0 && d <= maxWindow) {
		return nil
	}
	return fmt.Errorf("oauthrs: %s is required: %s, or up to %s; got %s", field, none, maxWindow, d)
}
