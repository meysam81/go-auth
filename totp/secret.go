package totp

import (
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/meysam81/go-auth/v2/keyring"
)

// purpose is the use of the ring that seals the secrets. It is persisted.
const purpose keyring.Purpose = "totp.secret"

const (
	secretBytes = 20 // 160 bits, what RFC 4226 section 4 recommends
	minSecret   = 16 // 128 bits, what it requires
	maxSecret   = 64
	maxEncoded  = 104 // characters of maxSecret bytes in padded base32
	block       = 8   // characters of base32 that stand for five bytes
)

// errSecret never says which character is wrong, because it would repeat it.
var errSecret = errors.New("the secret is not 16 to 64 bytes in base32")

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// decodeSecret reads base32 in either case, unpadded or padded exactly.
//
// It checks the characters and the length itself. The standard decoder skips a
// newline, drops the tail of a length that base32 cannot produce without an
// error, and strings.ToUpper turns U+017F into S. Bits left over in the last
// character are no part of the key and are ignored.
func decodeSecret(s string) ([]byte, error) {
	if len(s) > maxEncoded {
		return nil, errSecret
	}
	body := strings.TrimRight(s, "=")
	rest := len(body) % block
	if rest == 1 || rest == 3 || rest == 6 {
		return nil, errSecret
	}
	if padding := len(s) - len(body); padding != 0 && (rest == 0 || padding != block-rest) {
		return nil, errSecret
	}
	upper := []byte(body)
	for i, c := range upper {
		switch {
		case c >= 'a' && c <= 'z':
			upper[i] = c - 'a' + 'A'
		case (c < 'A' || c > 'Z') && (c < '2' || c > '7'):
			return nil, errSecret
		}
	}
	secret, err := encoding.DecodeString(string(upper))
	if err != nil || len(secret) < minSecret || len(secret) > maxSecret {
		return nil, errSecret
	}
	return secret, nil
}

// associated names the owner of a sealed secret: its subject, its record and
// whether that is the pending one. The encoding is persisted and never changes.
func associated(subject, id string, s State) []byte {
	return keyring.Frame([]byte(subject), []byte(id), []byte{byte(s)})
}

// seal seals a secret for the slot of s, Pending or Enabled.
func (m *Manager) seal(subject, id string, s State, secret []byte) (keyring.Sealed, error) {
	return m.ring.Seal(purpose, associated(subject, id, s), secret)
}

// slotState is the state a record's secret is sealed for: a disabled record is
// in the slot of the enabled one.
func slotState(s State) State {
	if s == Pending {
		return Pending
	}
	return Enabled
}

// open returns the secret of a stored record. A secret that does not open or has
// a length no secret has is a fault of the store or of the configuration, never
// a wrong code, so the error matches no sentinel.
func (m *Manager) open(r *Record) ([]byte, error) {
	secret, err := m.ring.Open(purpose, associated(r.Subject, r.ID, slotState(r.State)), r.Secret)
	if err != nil {
		return nil, fmt.Errorf("the stored secret does not open: %s", err.Error())
	}
	if len(secret) < minSecret || len(secret) > maxSecret {
		return nil, fmt.Errorf("the stored secret has %d bytes, not %d to %d", len(secret), minSecret, maxSecret)
	}
	return secret, nil
}

// otpauth is the URI an authenticator app scans. Issuer and account are escaped
// for the query, which leaves no character that ends a label or a parameter;
// a space is %20, because apps show a + as it is.
func otpauth(issuer, account, secret string) string {
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	return "otpauth://totp/" + escape(issuer) + ":" + escape(account) +
		"?secret=" + secret +
		"&issuer=" + escape(issuer) +
		fmt.Sprintf("&algorithm=SHA1&digits=%d&period=%d", codeDigits, stepSeconds)
}
