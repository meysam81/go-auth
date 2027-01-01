package oidcrp

import (
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpx"
)

// CookieMode of the binding cookie; the zero value is refused.
type CookieMode struct{ kind cookieKind }

type cookieKind uint8

const (
	hostKind cookieKind = iota + 1
	loopbackKind
)

// HostCookie is a __Host- cookie: Secure, HttpOnly, SameSite=Lax, Path=/, no Domain.
func HostCookie() CookieMode { return CookieMode{kind: hostKind} }

// LoopbackCookie is the development profile for plain http on a loopback host.
func LoopbackCookie() CookieMode { return CookieMode{kind: loopbackKind} }

// Config of a [Client]. Every field is required.
type Config struct {
	// HTTP makes every outbound request. A RequestChosen provider is never served
	// with a pinned client: the library cannot tell the two apart.
	HTTP       *httpx.Client
	Audit      audit.Logger
	Cookie     CookieMode
	FlowTTL    time.Duration // 1 to 15 minutes
	HandoffTTL time.Duration // 10 seconds to 2 minutes
	// MetadataTTL is how long discovery and signing keys are reused, 1 minute to 24 hours: up
	// to three times that when the clock steps back once in between.
	MetadataTTL time.Duration
	// ClockSkew is the tolerance on exp, iat and nbf, 1 second to 5 minutes. The
	// provider writes iat after the now of Complete, so set it above the time a
	// provider usually takes to answer: a slower one fails closed.
	ClockSkew time.Duration
}

// Client runs the handshake. It is safe for concurrent use. A nil or zero Client
// fails every method.
type Client struct {
	cfg       Config
	documents *documents
}

// New returns a [Client], or an error when a field is missing or out of bounds.
func New(cfg Config) (*Client, error) {
	if cfg.HTTP == nil {
		return nil, errors.New("oidcrp: HTTP is required")
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, err
	}
	if cfg.Cookie.kind == 0 {
		return nil, errors.New("oidcrp: Cookie is required")
	}
	for _, d := range []struct {
		name            string
		given, min, max time.Duration
	}{
		{"FlowTTL", cfg.FlowTTL, time.Minute, 15 * time.Minute},
		{"HandoffTTL", cfg.HandoffTTL, 10 * time.Second, 2 * time.Minute},
		{"MetadataTTL", cfg.MetadataTTL, time.Minute, 24 * time.Hour},
		{"ClockSkew", cfg.ClockSkew, time.Second, 5 * time.Minute},
	} {
		if d.given < d.min || d.given > d.max {
			return nil, errors.New("oidcrp: " + d.name + " is not from " + d.min.String() + " to " + d.max.String())
		}
	}
	return &Client{cfg: cfg, documents: newDocuments(cfg.MetadataTTL)}, nil
}

// errNilDependency answers a call that was not given a store or a resolver, before
// anything is read, spent or sent.
var errNilDependency = errors.New("oidcrp: a flow store or a resolver is nil")

// ready refuses a call that cannot be judged. A zero now would pass every
// expiry.
func (c *Client) ready(now time.Time) error {
	if c == nil || c.documents == nil {
		return errors.New("oidcrp: the client was not made by New")
	}
	if now.IsZero() {
		return errors.New("oidcrp: now is zero")
	}
	return nil
}
