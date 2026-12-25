package webauthn

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
)

const (
	defaultTimeout = 5 * time.Minute
	minTimeout     = 30 * time.Second
	maxTimeout     = 15 * time.Minute

	// markTimeout bounds MarkCloneSuspected, which the request's cancellation does
	// not reach. It is longer than a store commonly waits for a lock, so that a slow
	// mark is still written.
	markTimeout = 10 * time.Second
)

var (
	defaultAlgorithms = []int{-8, -7, -257} // EdDSA, ES256, RS256
	dnsLabel          = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Config configures the relying party.
//
// Now is the package's clock: a credential's CreatedAt, LastUsedAt and
// CloneSuspectedAt, Verified.At, and when a flow expires, which is Timeout
// after Begin and which the FlowStore judges by the same clock. go-webauthn
// also gives the session inside the flow an expiry of its own, set from the
// wall clock at Begin and checked against the wall clock at Finish; Now cannot
// move that one.
type Config struct {
	RPID       string           // registrable domain or the origin's host; fixed for the life of every credential
	RPName     string           // shown by credential managers
	Origins    []string         // compared byte for byte, so as a browser writes them; https, or http://localhost when RPID is localhost
	Audit      audit.Logger     // required; audit.Discard() records nothing by name
	Algorithms []int            // COSE; default -8, -7, -257
	Timeout    time.Duration    // default 5 min, within 30 s to 15 min
	Now        func() time.Time // nil = time.Now
}

// RP is a configured relying party. Every method of a nil or zero RP but ID
// returns an error.
type RP struct {
	id         string
	origins    []string
	algorithms []int
	timeout    time.Duration
	now        func() time.Time
	audit      audit.Logger
	wa         *gowebauthn.WebAuthn
}

// New validates cfg and returns the relying party. It refuses an origin whose
// host is neither the RP ID nor a subdomain of it, one that no browser sends (a
// trailing slash, an upper-case letter, a port that is the default of its scheme),
// which would refuse every ceremony, and a nil Audit, a typed nil included.
func New(cfg Config) (*RP, error) {
	if err := validateRPID(cfg.RPID); err != nil {
		return nil, err
	}
	if cfg.RPName == "" {
		return nil, errors.New("webauthn: RPName is required")
	}
	if len(cfg.Origins) == 0 {
		return nil, errors.New("webauthn: at least one origin is required")
	}
	seen := make(map[string]bool, len(cfg.Origins))
	for _, o := range cfg.Origins {
		if seen[o] {
			return nil, fmt.Errorf("webauthn: duplicate origin %q", o)
		}
		seen[o] = true
		if err := validateOrigin(o, cfg.RPID); err != nil {
			return nil, err
		}
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	algs, err := resolveAlgorithms(cfg.Algorithms)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	if timeout < minTimeout || timeout > maxTimeout {
		return nil, fmt.Errorf("webauthn: timeout %s outside %s to %s", timeout, minTimeout, maxTimeout)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	t := gowebauthn.TimeoutConfig{Enforce: true, Timeout: timeout, TimeoutUVD: timeout}
	wa, err := gowebauthn.New(&gowebauthn.Config{
		RPID:                        cfg.RPID,
		RPDisplayName:               cfg.RPName,
		RPOrigins:                   slices.Clone(cfg.Origins),
		RPTopOriginVerificationMode: protocol.TopOriginExplicitVerificationMode,
		AttestationPreference:       protocol.PreferNoAttestation,
		Timeouts:                    gowebauthn.TimeoutsConfig{Login: t, Registration: t},
		// An ECDSA signature must be canonical DER, never BER.
		Signature: protocol.SignaturePolicy{ECDSAEncoding: protocol.ECDSASignatureEncodingDER},

		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyReject,
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: configuration refused: %w", err)
	}
	return &RP{
		id: cfg.RPID, origins: slices.Clone(cfg.Origins), algorithms: algs, timeout: timeout, now: now, audit: cfg.Audit, wa: wa,
	}, nil
}

// ID returns the relying party ID, "" on a nil or zero RP.
func (rp *RP) ID() string {
	if rp == nil {
		return ""
	}
	return rp.id
}

// usable refuses an RP that New did not build: it has no clock, no logger and
// nothing to verify with.
func (rp *RP) usable() error {
	if rp == nil || rp.wa == nil {
		return errors.New("webauthn: the relying party was not built by New")
	}
	return nil
}

func validateRPID(id string) error {
	switch {
	case id == "":
		return errors.New("webauthn: RPID is required")
	case id != strings.ToLower(id):
		return fmt.Errorf("webauthn: RPID %q must be lowercase", id)
	case net.ParseIP(id) != nil:
		return fmt.Errorf("webauthn: RPID %q must not be an IP address", id)
	case strings.ContainsAny(id, ":/?#@ "):
		return fmt.Errorf("webauthn: RPID %q must be a bare domain", id)
	}
	if len(id) > 253 {
		return errors.New("webauthn: RPID is too long")
	}
	for _, l := range strings.Split(id, ".") {
		if !dnsLabel.MatchString(l) {
			return fmt.Errorf("webauthn: RPID %q is not a valid DNS name", id)
		}
	}
	return nil
}

func validateOrigin(o, rpid string) error {
	u, err := url.Parse(o)
	if err != nil {
		return fmt.Errorf("webauthn: origin %q: %w", o, err)
	}
	if scheme, _, _ := strings.Cut(o, "://"); scheme != u.Scheme {
		return fmt.Errorf("webauthn: origin %q needs a lowercase scheme", o)
	}
	host := u.Hostname()
	if !isASCII(host) {
		return fmt.Errorf("webauthn: origin %q must use the punycode form of its host", o)
	}
	if strings.ContainsAny(host, "*<>]%") {
		// Chrome escapes the first and refuses the others; net/url takes them all.
		return fmt.Errorf("webauthn: origin %q has a host that no browser writes so", o)
	}
	if err := validatePort(o, u); err != nil {
		return err
	}
	devHTTP := u.Scheme == "http" && host == "localhost" && rpid == "localhost"
	switch {
	case u.Scheme != "https" && !devHTTP:
		return fmt.Errorf("webauthn: origin %q must be https (http only for localhost)", o)
	case u.User != nil, u.Path != "", u.RawQuery != "", u.Fragment != "", u.Opaque != "",
		strings.ContainsAny(o, "?#"), u.RawPath != "":
		return fmt.Errorf("webauthn: origin %q must be scheme, host and optional port only", o)
	case host == "" || host != strings.ToLower(host):
		return fmt.Errorf("webauthn: origin %q needs a lowercase host", o)
	case host != rpid && !strings.HasSuffix(host, "."+rpid):
		return fmt.Errorf("webauthn: origin %q is neither the RP ID nor a subdomain of it", o)
	}
	return nil
}

// exactOrigin refuses an origin that is not a configured one, byte for byte.
// go-webauthn compares less: it folds letter case, drops a default port and
// ignores a path, a query, a fragment and user information. A browser writes one
// spelling (RFC 6454 section 6.2), so any other is not from a browser.
func (rp *RP) exactOrigin(o string) error {
	if slices.Contains(rp.origins, o) {
		return nil
	}
	return fail(ErrInvalidCredentials, audit.ReasonClaims, "origin is not a configured one", nil)
}

func resolveAlgorithms(in []int) ([]int, error) {
	if len(in) == 0 {
		return slices.Clone(defaultAlgorithms), nil
	}
	seen := make(map[int]bool, len(in))
	for _, a := range in {
		if !slices.Contains(defaultAlgorithms, a) {
			return nil, fmt.Errorf("webauthn: algorithm %d is not allowed", a)
		}
		if seen[a] {
			return nil, fmt.Errorf("webauthn: duplicate algorithm %d", a)
		}
		seen[a] = true
	}
	return slices.Clone(in), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// validatePort refuses a port a browser never sends: empty after the colon,
// zero, above 65535, written with a leading zero, or the default of the scheme.
func validatePort(o string, u *url.URL) error {
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return fmt.Errorf("webauthn: origin %q has an empty port", o)
		}
		return nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || port[0] == '0' {
		return fmt.Errorf("webauthn: origin %q has an invalid port", o)
	}
	if u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80 {
		return fmt.Errorf("webauthn: origin %q names the default port of its scheme, which a browser leaves out", o)
	}
	return nil
}
