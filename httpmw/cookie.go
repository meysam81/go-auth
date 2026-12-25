package httpmw

import (
	"errors"
	"fmt"
	"iter"
	"math"
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	hostPrefix     = "__Host-"
	maxCookieValue = 3072
	maxCookiePairs = 3000 // of one request: the default of net/http in Go 1.26.12
)

// SameSite of a cookie. The zero value is refused and None does not exist.
type SameSite uint8

// The values of SameSite.
const (
	SameSiteUnset SameSite = iota // refused
	Strict                        // withheld on a navigation from another site
	Lax                           // sent on a top-level navigation from another site
)

// CookieConfig of one cookie; both fields are required.
type CookieConfig struct {
	Name     string
	SameSite SameSite
}

// Cookie writes, clears and reads one hardened cookie.
//
// It is immutable and safe for concurrent use. A nil or zero Cookie writes and
// reads nothing: Set and Clear return an error and Read answers false.
type Cookie struct {
	name     string
	sameSite http.SameSite
	loopback bool
}

// NewCookie requires a name beginning "__Host-", followed by at least one token
// character. It forces Path=/, no Domain, Secure and HttpOnly.
func NewCookie(cfg CookieConfig) (*Cookie, error) {
	rest, ok := strings.CutPrefix(cfg.Name, hostPrefix)
	if !ok || !tokenChars.spells(rest) {
		return nil, fmt.Errorf("httpmw: the cookie Name %q is not %q followed by token characters", cfg.Name, hostPrefix)
	}
	return newCookie(cfg, false)
}

// NewLoopbackCookie is the development profile: a name that does not begin with
// "__", HttpOnly, Path=/, no Domain and no Secure. It works only for a request
// whose Host is localhost, 127.0.0.1 or [::1].
//
// Behind a reverse proxy on the same machine every visitor's Host can be one of
// these, so it never serves production traffic.
func NewLoopbackCookie(cfg CookieConfig) (*Cookie, error) {
	if strings.HasPrefix(cfg.Name, "__") || !tokenChars.spells(cfg.Name) {
		return nil, fmt.Errorf("httpmw: the loopback cookie Name %q is not token characters that do not begin with \"__\"", cfg.Name)
	}
	return newCookie(cfg, true)
}

func newCookie(cfg CookieConfig, loopback bool) (*Cookie, error) {
	c := &Cookie{name: cfg.Name, loopback: loopback}
	switch cfg.SameSite {
	case Strict:
		c.sameSite = http.SameSiteStrictMode
	case Lax:
		c.sameSite = http.SameSiteLaxMode
	default:
		return nil, fmt.Errorf("httpmw: the cookie SameSite is %d; choose Strict or Lax", cfg.SameSite)
	}
	return c, nil
}

// Set writes value with a Max-Age reaching expires. It refuses a value outside
// the cookie alphabet and an expires not after now. r is read only by the
// loopback profile. A zero now is refused.
//
// The value is 1 to 3072 characters of A-Z, a-z, 0-9, '-', '_' and '.'. The
// largest Max-Age is 2147483647. An error writes no header and holds nothing of
// the value.
func (c *Cookie) Set(w http.ResponseWriter, r *http.Request, value keyring.Secret, expires, now time.Time) error {
	if err := c.check(r); err != nil {
		return err
	}
	v := value.Reveal()
	if !cookieValue(v) {
		return errors.New("httpmw: the cookie value is not 1 to 3072 characters of A-Z, a-z, 0-9, '-', '_' and '.'")
	}
	if now.IsZero() {
		return errors.New("httpmw: now is the zero time")
	}
	left := expires.Sub(now)
	if left <= 0 {
		return errors.New("httpmw: the cookie expires at or before now")
	}
	// Rounded up. The cap is what an int holds on every platform: a wrapped
	// Max-Age would delete the cookie.
	seconds := min((left-1)/time.Second+1, math.MaxInt32)
	c.write(w, v, int(seconds), time.Time{})
	return nil
}

// Clear expires the cookie, repeating every attribute.
func (c *Cookie) Clear(w http.ResponseWriter, r *http.Request) error {
	if err := c.check(r); err != nil {
		return err
	}
	c.write(w, "", -1, time.Unix(0, 0)) // net/http writes a negative MaxAge as 0
	return nil
}

func (c *Cookie) write(w http.ResponseWriter, value string, maxAge int, expires time.Time) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: only the loopback profile is not Secure, and it serves this machine
		Name: c.name, Value: value, Path: "/", MaxAge: maxAge, Expires: expires,
		HttpOnly: true, Secure: !c.loopback, SameSite: c.sameSite,
	})
}

// Read returns the value. It answers false for a cookie that is absent, empty,
// oversized, outside the alphabet or present twice, for a loopback cookie on
// another host, and for every cookie of a request with more than 3000 pairs.
func (c *Cookie) Read(r *http.Request) (keyring.Secret, bool) {
	value, _ := c.lookup(r)
	return keyring.NewSecret(value), value != ""
}

// check refuses a nil or zero cookie and a request the profile does not serve.
func (c *Cookie) check(r *http.Request) error {
	if !c.built() {
		return errors.New("httpmw: a nil or zero Cookie; build one with NewCookie")
	}
	if c.loopback && (r == nil || !loopbackHost(r.Host)) {
		return errors.New("httpmw: a loopback cookie serves only a request whose Host is localhost, 127.0.0.1 or [::1]")
	}
	return nil
}

func (c *Cookie) built() bool { return c != nil && c.name != "" }

// lookup scans the Cookie lines of r as net/http reads them and stops at a
// second cookie of the name. It copies nothing: net/http allocates for each
// cookie of a name before it can be seen that there are two. The value is empty
// when the cookie is present and unusable. In a request with more than
// maxCookiePairs every cookie is absent.
func (c *Cookie) lookup(r *http.Request) (value string, present bool) {
	if !c.built() {
		return "", false
	}
	for pair := range cookiePairs(r.Header["Cookie"]) {
		name, v, _ := strings.Cut(textproto.TrimString(pair), "=")
		if textproto.TrimString(name) != c.name || dropped(v) {
			continue
		}
		if present {
			return "", true
		}
		value, present = v, true
	}
	if !cookieValue(value) || c.loopback && !loopbackHost(r.Host) {
		return "", present
	}
	return value, present
}

// cookiePairs yields what stands between the semicolons of the Cookie lines, and
// nothing when that is more than maxCookiePairs in all. They are counted first,
// as net/http counts them: an empty one is one.
func cookiePairs(lines []string) iter.Seq[string] {
	return func(yield func(string) bool) {
		pairs := 0
		for _, line := range lines {
			if pairs += strings.Count(line, ";") + 1; pairs > maxCookiePairs {
				return
			}
		}
		for _, line := range lines {
			for pair := range strings.SplitSeq(line, ";") {
				if !yield(pair) {
					return
				}
			}
		}
	}
}

func cookieValue(v string) bool { return len(v) <= maxCookieValue && cookieChars.spells(v) }

// dropped reports whether net/http discards a cookie with this value before any
// handler sees it: inside one pair of quotes, a control or non-ASCII byte, a
// quote or a backslash.
func dropped(v string) bool {
	if inner, ok := strings.CutPrefix(v, `"`); ok {
		if inner, ok = strings.CutSuffix(inner, `"`); ok {
			v = inner
		}
	}
	for i := range len(v) {
		if b := v[i]; b < ' ' || b > '~' || b == '"' || b == '\\' {
			return true
		}
	}
	return false
}

// loopbackHost reports whether host is one of the three names of this machine,
// written as a browser writes them, with or without a port.
func loopbackHost(host string) bool {
	for _, name := range []string{"localhost", "127.0.0.1", "[::1]"} {
		if rest, ok := strings.CutPrefix(host, name); ok {
			port, colon := strings.CutPrefix(rest, ":")
			return rest == "" || colon && validPort(port)
		}
	}
	return false
}
