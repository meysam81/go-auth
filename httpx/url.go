package httpx

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// errURL is the one answer to every refused URL. It wraps nothing, because the
// parse error of net/url quotes its input.
var errURL = errors.New("httpx: not an absolute https URL with a host, a valid port if any, no user info, no empty query and no fragment")

// ParseHTTPSURL accepts an absolute https URL with a host name, a valid port
// if any, no user info and no fragment. A query is accepted, but not an empty
// one: what is added to a URL that ends in a question mark becomes its query. Its
// error never quotes the URL.
//
// A host that is not an IP literal holds only ASCII letters, digits, hyphens and
// dots, because it is written into pages, headers and commands. Any other
// character is refused, percent-encoded or not. Pass an internationalized name in
// its ASCII form (xn--...). The zone of an IPv6 address holds only ASCII letters,
// digits, dots, underscores and hyphens: net/url takes nearly any other text there
// and decodes it into the host (measured with Go 1.26.12 and 1.27.5).
//
// It is not an address check: it refuses a URL that must not be stored or
// handed to a browser, and https://127.0.0.1/ passes. The dial of a [Client]
// from [New] decides where a request goes.
func ParseHTTPSURL(raw string) (*url.URL, error) {
	// The parser drops an empty fragment, so the '#' is looked for in raw.
	if strings.Contains(raw, "#") {
		return nil, errURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errURL
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.ForceQuery || u.Hostname() == "" {
		return nil, errURL
	}
	if strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validPort(u.Port())) {
		return nil, errURL
	}
	// In brackets net/url takes an IPv6 address only.
	if !strings.HasPrefix(u.Host, "[") && !isHostName(u.Hostname()) {
		return nil, errURL
	}
	// net/url takes nearly any text as the zone of an IPv6 address and decodes it.
	if _, zone, ok := strings.Cut(u.Hostname(), "%"); ok && !isZone(zone) {
		return nil, errURL
	}
	return u, nil
}

// isHostName reports whether s holds only ASCII letters, digits, hyphens and
// dots, which covers an IPv4 address.
func isHostName(s string) bool {
	for i := range len(s) {
		c := s[i]
		letter := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
		if !letter && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// isZone reports whether s, the zone of an IPv6 address, holds only the
// characters of a host name and underscores, which names of interfaces have.
func isZone(s string) bool {
	return isHostName(strings.ReplaceAll(s, "_", ""))
}

// validPort reports whether s is a decimal number from 1 to 65535.
func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0
}
