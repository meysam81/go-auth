package totp

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 fixes HMAC-SHA-1, whose strength does not rest on collision resistance
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"time"
	"unicode"
)

// The fixed profile. Authenticator apps implement this one and little else.
const (
	codeDigits  = 6
	stepSeconds = 30
	skew        = 1  // steps accepted on either side of the current one
	maxCode     = 64 // bytes of a presented code, spaces included
)

// hotp is RFC 4226 section 5.3 over HMAC-SHA-1: a decimal string of digits
// characters, zeros in front.
func hotp(secret []byte, counter uint64, digits int) string {
	mac := hmac.New(sha1.New, secret)
	mac.Write(binary.BigEndian.AppendUint64(nil, counter))
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fff_ffff
	modulus := uint32(1)
	for range digits {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%modulus)
}

// stepAt returns the time step of now, false before the Unix epoch.
func stepAt(now time.Time) (step uint64, ok bool) {
	seconds := now.Unix()
	if seconds < 0 {
		return 0, false
	}
	return uint64(seconds) / stepSeconds, true
}

// match returns the highest step around now whose code is code, so that the
// replay guard retires every step the code could stand for. It computes and
// compares every candidate in constant time and leaves nothing early.
func match(secret []byte, code string, now time.Time) (uint64, bool) {
	current, ok := stepAt(now)
	if !ok {
		return 0, false
	}
	before := min(current, skew) // step 0 has none before it
	var step uint64
	found := false
	for i := range before + 1 + skew {
		candidate := current - before + i
		if subtle.ConstantTimeCompare([]byte(hotp(secret, candidate, codeDigits)), []byte(code)) == 1 {
			step, found = candidate, true
		}
	}
	return step, found
}

// clean removes what people and apps put between the digits, every space and
// format character, and returns the six ASCII digits that must remain. The
// length comes first, so an oversized string costs nothing.
func clean(code string) (string, bool) {
	if len(code) > maxCode {
		return "", false
	}
	digits := make([]byte, 0, codeDigits)
	for _, r := range code {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if r < '0' || r > '9' || len(digits) == codeDigits {
			return "", false
		}
		digits = append(digits, byte(r))
	}
	if len(digits) != codeDigits {
		return "", false
	}
	return string(digits), true
}
