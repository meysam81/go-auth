package httpmw

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/meysam81/go-auth/v2/audit"
)

// GuardConfig of an origin guard; every field is required.
type GuardConfig struct {
	Trusted []string // exact origins, at least one
	Audit   audit.Logger
	// Refuse writes the application's refusal. reason is audit.ReasonOrigin or
	// audit.ReasonFetchSite; the package comment says when it is which. logErr is
	// non-nil when the event could not be recorded; the request is refused either
	// way.
	Refuse func(w http.ResponseWriter, r *http.Request, reason audit.Reason, logErr error)
}

// NewOriginGuard guards unsafe methods as net/http.CrossOriginProtection does,
// with the trusted origins added.
//
// A Sec-Fetch-Site of same-origin or none passes, and any other value passes
// only with a trusted Origin. Without Sec-Fetch-Site a request passes that has
// no Origin, a trusted one, or one that names the request's own Host over http
// or https.
func NewOriginGuard(cfg GuardConfig) (func(http.Handler) http.Handler, error) {
	return newGuard(cfg, lenient)
}

// NewStrictOriginGuard requires a trusted Origin on every unsafe method.
//
// A Sec-Fetch-Site, when present, is same-origin or same-site.
func NewStrictOriginGuard(cfg GuardConfig) (func(http.Handler) http.Handler, error) {
	return newGuard(cfg, strict)
}

// facts are what a guard judges. Each header has at most one value.
type facts struct {
	host           string
	origins, sites []string
	trusted        bool // the Origin is a trusted one
}

func newGuard(cfg GuardConfig, judge func(facts) audit.Reason) (func(http.Handler) http.Handler, error) {
	if len(cfg.Trusted) == 0 {
		return nil, errors.New("httpmw: Trusted has no origin")
	}
	trusted := make(map[string]bool, len(cfg.Trusted))
	for _, origin := range cfg.Trusted {
		if err := checkOrigin(origin); err != nil {
			return nil, fmt.Errorf("httpmw: Trusted: %q is not an origin as a browser writes it: %w", origin, err)
		}
		trusted[origin] = true
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("httpmw: Audit: %w", err)
	}
	if cfg.Refuse == nil {
		return nil, errors.New("httpmw: Refuse is nil")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reason := audit.NoReason
			if !safe(r.Method) {
				reason = check(trusted, r, judge)
			}
			if reason == audit.NoReason {
				next.ServeHTTP(w, r)
				return
			}
			cfg.Refuse(w, r, reason, audit.Record(r.Context(), cfg.Audit, audit.RequestRefused{Reason: reason}))
		})
	}, nil
}

// safe reports whether the method is one a guard lets by. The names are
// compared as they are: net/http hands on "get" as another method.
func safe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// check refuses a doubled header, of which net/http reads the first value only,
// and asks judge about the rest.
func check(trusted map[string]bool, r *http.Request, judge func(facts) audit.Reason) audit.Reason {
	f := facts{host: r.Host, origins: r.Header["Origin"], sites: r.Header["Sec-Fetch-Site"]}
	if len(f.origins) > 1 {
		return audit.ReasonOrigin
	}
	if len(f.sites) > 1 {
		return audit.ReasonFetchSite
	}
	f.trusted = len(f.origins) == 1 && trusted[f.origins[0]]
	return judge(f)
}

func lenient(f facts) audit.Reason {
	switch {
	case f.trusted:
		return audit.NoReason
	case len(f.sites) == 1:
		if f.sites[0] == "same-origin" || f.sites[0] == "none" {
			return audit.NoReason
		}
		return audit.ReasonFetchSite
	case len(f.origins) == 0 || ownHost(f.origins[0], f.host):
		return audit.NoReason
	default:
		return audit.ReasonOrigin
	}
}

func strict(f facts) audit.Reason {
	switch {
	case !f.trusted:
		return audit.ReasonOrigin
	case len(f.sites) == 0 || f.sites[0] == "same-origin" || f.sites[0] == "same-site":
		return audit.NoReason
	default:
		return audit.ReasonFetchSite
	}
}

// ownHost reports whether origin is http or https and host, byte for byte, and
// host names one. Equality alone would pass a Host of "a:x" or "a%41", which a
// server hands on and which net/http.CrossOriginProtection refuses.
func ownHost(origin, host string) bool {
	rest, ok := strings.CutPrefix(origin, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(origin, "http://")
	}
	if !ok || rest != host {
		return false
	}
	name, port, colon := cutPort(host)
	if colon && !validPort(port) {
		return false
	}
	_, v6 := parseBracketed(name)
	return v6 || hostChars.spells(name)
}

// cutPort splits a host at the colon before its port. The brackets of an IPv6
// address stay with the name.
func cutPort(host string) (name, port string, colon bool) {
	end := max(strings.IndexByte(host, ']'), 0)
	name, port, colon = strings.Cut(host[end:], ":")
	return host[:end+len(name)], port, colon
}

// parseBracketed reads an IPv6 address in brackets, without a zone. The length
// comes first: net/netip copies what it refuses into its error, and a zone.
func parseBracketed(s string) (netip.Addr, bool) {
	inner, opened := strings.CutPrefix(s, "[")
	inner, closed := strings.CutSuffix(inner, "]")
	if !opened || !closed || len(inner) > len("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(inner)
	return addr, err == nil && addr.Is6() && addr.Zone() == ""
}

// checkOrigin returns why s is not an https origin, or an http origin of this
// machine, as a browser writes one. An entry in any other form would match
// nothing, silently.
func checkOrigin(s string) error {
	scheme, host, _ := strings.Cut(s, "://")
	name, port, colon := cutPort(host)
	if colon && !validPort(port) {
		return errors.New("the port is not 1 to 65535")
	}
	switch scheme {
	case "https":
		if port == "443" {
			return errors.New("a browser leaves out the default port")
		}
		return checkHost(name)
	case "http":
		if !loopbackHost(name) {
			return errors.New("http is for localhost, 127.0.0.1 and [::1] only")
		}
		if port == "80" {
			return errors.New("a browser leaves out the default port")
		}
		return nil
	default:
		return errors.New("the scheme is not https, or http, in lower case")
	}
}

// checkHost returns why name is not a host as a browser writes one.
func checkHost(name string) error {
	if strings.HasPrefix(name, "[") {
		if addr, ok := parseBracketed(name); !ok || addr.Is4In6() || "["+addr.String()+"]" != name {
			return errors.New("the address is not IPv6 in its shortest form")
		}
		return nil
	}
	var last string
	for last = range strings.SplitSeq(name, ".") {
		if !hostChars.spells(last) || strings.ToLower(last) != last {
			return errors.New("the host is not labels of a-z, 0-9, '-' and '_'")
		}
	}
	if !number(last) {
		return nil
	}
	// A browser reads such a host as an IPv4 address, whatever form it has.
	if _, err := netip.ParseAddr(name); err != nil {
		return errors.New("the address is not IPv4 in dotted form")
	}
	return nil
}

// number reports whether a browser takes a label for a number, decimal or
// hexadecimal.
func number(label string) bool {
	digits := "0123456789"
	if hex, ok := strings.CutPrefix(label, "0x"); ok {
		label, digits = hex, "0123456789abcdef"
	}
	return strings.Trim(label, digits) == ""
}
