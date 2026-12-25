package httpmw

import (
	"net/http"
	"strings"

	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	bearerScheme = "Bearer"
	maxBearer    = 8192
)

// Extractor reads one kind of credential. present reports that the request
// carries that kind; present with a zero Secret means it carries an unusable one.
type Extractor func(r *http.Request) (value keyring.Secret, present bool)

// Bearer reads the Authorization header with the Bearer scheme.
//
// It is present when any Authorization header has that scheme, in any letter
// case. The value is unusable when there is more than one Authorization header,
// or when it is not a single token68 of at most 8192 characters. A token in a
// query string or a body is never read.
func Bearer() Extractor { return bearer }

func bearer(r *http.Request) (keyring.Secret, bool) {
	lines := r.Header["Authorization"]
	for _, line := range lines {
		rest, ok := cutBearer(line)
		if !ok {
			continue
		}
		token := strings.TrimLeft(rest, " ")
		if len(lines) > 1 || token == rest || !token68(token) {
			return keyring.Secret{}, true
		}
		return keyring.NewSecret(token), true
	}
	return keyring.Secret{}, false
}

// cutBearer returns what follows the scheme of an Authorization value, and false
// when the scheme is another. The blanks around the value are no part of it:
// over HTTP/1.1 the server has cut them, over HTTP/2 they arrive as sent, and a
// value that is a bearer header at one layer must be one here.
func cutBearer(value string) (string, bool) {
	value = strings.Trim(value, " \t")
	if len(value) < len(bearerScheme) || !strings.EqualFold(value[:len(bearerScheme)], bearerScheme) {
		return "", false
	}
	rest := value[len(bearerScheme):]
	return rest, rest == "" || !tokenChars[rest[0]]
}

// token68 reports whether s is a token68 (RFC 9110, section 11.2) of at most
// maxBearer characters. The length comes first.
func token68(s string) bool {
	return len(s) <= maxBearer && token68Chars.spells(strings.TrimRight(s, "="))
}

// FromCookie reads c.
//
// It is present when the request has a cookie of the name and at most 3000 cookie
// pairs, and the value is unusable when [Cookie.Read] answers false for it. The
// Extractor of a nil or zero Cookie is nil, which every middleware constructor
// refuses.
func FromCookie(c *Cookie) Extractor {
	if !c.built() {
		return nil
	}
	return func(r *http.Request) (keyring.Secret, bool) {
		value, present := c.lookup(r)
		return keyring.NewSecret(value), present
	}
}
