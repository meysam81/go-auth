package oidcrp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	stateLabel     = "go-auth/oidcrp/state/v1"
	cookiePrefix   = "oidcrp-"
	entryPrefix    = "oidcrp-entry-"
	hostPrefix     = "__Host-"
	cookieSuffix   = 16 // characters of a digest that tell two cookies apart
	maxBindingSeen = 64
)

// draw returns 32 random bytes in base64url, 43 characters.
func draw() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) //nolint:errcheck // it never fails: the runtime stops the program instead
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// digest is the unpadded base64url of SHA-256 over the parts, a zero byte
// between them. No part but the last may hold one.
func digest(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// stateOf is the flow id of a cookie value. Whoever saw the state cannot compute
// the cookie.
func stateOf(cookie string) string { return digest(stateLabel, cookie) }

func (m CookieMode) prefix() string {
	if m.kind == hostKind {
		return hostPrefix
	}
	return ""
}

// cookie returns the attributes every cookie of the mode has.
func (m CookieMode) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // G124: Secure is off only in the loopback mode
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: m.kind == hostKind, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

// binding is the cookie of a new flow. An entry flow has one cookie per provider,
// so a page that sends the browser to the entry link over and over leaves one.
func (c *Client) binding(value, state, provider string, entry bool) *http.Cookie {
	name := c.cfg.Cookie.prefix() + cookiePrefix + state[:cookieSuffix]
	if entry {
		name = c.cfg.Cookie.prefix() + entryPrefix + digest(provider)[:cookieSuffix]
	}
	life := c.cfg.FlowTTL + c.cfg.HandoffTTL
	return c.cfg.Cookie.cookie(name, value, int((life+time.Second-1)/time.Second))
}

// clear expires the cookie called name.
func (m CookieMode) clear(name string) *http.Cookie { return m.cookie(name, "", -1) }

// bound returns the name of the cookie that hashes to state. That a cookie is
// present proves nothing: any client can send a made-up one.
func (m CookieMode) bound(r *http.Request, state string) (string, bool) {
	own, entry := m.prefix()+cookiePrefix+state[:cookieSuffix], m.prefix()+entryPrefix
	seen := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name != own && !strings.HasPrefix(cookie.Name, entry) {
			continue
		}
		seen++
		if seen > maxBindingSeen {
			break
		}
		if subtle.ConstantTimeCompare([]byte(stateOf(cookie.Value)), []byte(state)) == 1 {
			return cookie.Name, true
		}
	}
	return "", false
}

// serves reports whether the mode may be used for a request to host: the
// loopback mode only on this machine.
func (m CookieMode) serves(host string) bool {
	if m.kind == hostKind {
		return true
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return loopback(strings.Trim(host, "[]"))
}
