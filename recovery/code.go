package recovery

import (
	"encoding/base32"
	"strings"
	"unicode"
)

const (
	alphabet   = "0123456789" + "ABCDEFGHJKMNPQRSTVWXYZ" // Crockford Base32, without I, L, O and U
	codeBytes  = 10
	codeLength = 16  // characters of a canonical code
	groupSize  = 4   // characters between two hyphens of a shown code
	maxInput   = 256 // bytes of a presented code, separators included
)

var encoding = base32.NewEncoding(alphabet).WithPadding(base32.NoPadding)

// encode returns the canonical code of raw, the most significant bit first.
func encode(raw [codeBytes]byte) string { return encoding.EncodeToString(raw[:]) }

// display returns a canonical code as a person reads it, in groups of four.
func display(code string) string {
	var shown strings.Builder
	for i := 0; i < len(code); i += groupSize {
		if i > 0 {
			shown.WriteByte('-')
		}
		shown.WriteString(code[i:min(i+groupSize, len(code))])
	}
	return shown.String()
}

// Normalise returns the canonical 16 characters of what a person typed, and
// false for input that no code can be, always with the empty string.
//
// It refuses more than 256 bytes. Then, for each character, it maps a full-width
// form to its ASCII form; drops white space, format characters and dashes;
// upper-cases an ASCII letter; and reads O as 0, and I and L as 1. Any other
// character, U included, and any other length than 16 is false. It is exported so
// that an application holding codes of an older format can give those the same
// input.
func Normalise(code string) (string, bool) {
	if len(code) > maxInput {
		return "", false
	}
	canonical := make([]byte, 0, codeLength)
	for _, r := range code { // an invalid byte is U+FFFD, which is in no code
		if r >= '\uff01' && r <= '\uff5e' {
			r -= '\uff01' - '!'
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || isDash(r) {
			continue
		}
		// Only ASCII letters change case: unicode.ToUpper turns U+017F into S.
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		switch r {
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if len(canonical) == codeLength || !strings.ContainsRune(alphabet, r) {
			return "", false
		}
		canonical = append(canonical, byte(r))
	}
	if len(canonical) != codeLength {
		return "", false
	}
	return string(canonical), true
}

// isDash reports whether r is a hyphen, a dash or a minus sign that keyboards,
// word processors and phones put between the groups.
func isDash(r rune) bool {
	switch r {
	case '-', '\u2212', '\ufe58', '\ufe63':
		return true
	}
	return r >= '\u2010' && r <= '\u2015'
}
