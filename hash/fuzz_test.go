package hash

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzStoredString holds the parser to its form: what it accepts is within every
// bound and spells itself in one way only.
func FuzzStoredString(f *testing.F) {
	for _, g := range Goldens {
		f.Add(g.Encoded)
	}
	for _, tc := range slices.Concat(hostileStrings(), nonCanonicalStrings(), wrongBcrypt(), oversizedStrings()[:4]) {
		f.Add(tc.encoded)
	}
	const ceiling = 1024
	f.Fuzz(func(t *testing.T, encoded string) {
		s, err := parse(encoded, ceiling)
		if err != nil {
			if s.bcryptCost != 0 || s.salt != nil || s.tag != nil || s.encoded != "" {
				t.Fatalf("refused %q and returned %+v", encoded, s)
			}
			return
		}
		if len(encoded) > 255 {
			t.Fatalf("accepted %d bytes", len(encoded))
		}
		if s.bcryptCost > 0 {
			if s.bcryptCost < 4 || s.bcryptCost > 15 || s.encoded != encoded || len(encoded) != 60 {
				t.Fatalf("accepted %q as bcrypt %+v", encoded, s)
			}
			salt, saltErr := bcrypt64.DecodeString(encoded[7:29])
			tag, tagErr := bcrypt64.DecodeString(encoded[29:])
			if saltErr != nil || tagErr != nil || len(salt) != 16 || len(tag) != 23 {
				t.Fatalf("accepted %q: salt %v, tag %v", encoded, saltErr, tagErr)
			}
			// Only the last character of the salt may hold unused bits.
			if again := BcryptString(encoded[1:3], s.bcryptCost, salt, tag); again[:28] != encoded[:28] || again[29:] != encoded[29:] {
				t.Fatalf("%q re-encodes to %q", encoded, again)
			}
			return
		}
		c := s.cost
		if c.Threads < 1 || c.Threads > 16 || c.Time < 1 || c.Time > 10 || c.MemoryKiB < 8*uint32(c.Threads) || c.MemoryKiB > ceiling ||
			len(s.salt) < 8 || len(s.salt) > 64 || len(s.tag) < 16 || len(s.tag) > 64 {
			t.Fatalf("accepted %q out of bounds: %+v", encoded, s)
		}
		if again := s.encode(); again != encoded {
			t.Fatalf("%q re-encodes to %q", encoded, again)
		}
	})
}

// FuzzCheck compares Check with the rules written out in another way.
func FuzzCheck(f *testing.F) {
	for _, password := range []string{
		"", "password", "a\x00b", strings.Repeat("\U0001F511", 8), strings.Repeat("a", 256), strings.Repeat("a", 257), "\xff\xfe", "12345678",
	} {
		for _, minRunes := range []int{8, 15, 7, 256, 257, -1} {
			f.Add([]byte(password), minRunes)
		}
	}
	p, err := NewCheap(CheapConfig())
	if err != nil {
		f.Fatal(err)
	}
	// A password that every reason but the last can be made from.
	other := map[Rejection][]byte{TooLong: bytes.Repeat([]byte{'z'}, 300), ContainsNUL: {0}, TooShort: []byte("z")}
	f.Fuzz(func(t *testing.T, password []byte, minRunes int) {
		err := p.Check(t.Context(), NewPassword{Password: password, MinRunes: minRunes})
		if minRunes < 8 || minRunes > 256 {
			if err == nil || errors.Is(err, ErrRejected) {
				t.Fatalf("MinRunes %d: error = %v, want a plain one", minRunes, err)
			}
			return
		}
		want := RejectionUnset
		runes := 0
		for rest := password; len(rest) > 0; runes++ {
			_, size := utf8.DecodeRune(rest)
			rest = rest[size:]
		}
		switch {
		case len(password) >= 257:
			want = TooLong
		case slices.Contains(password, 0):
			want = ContainsNUL
		case runes < minRunes:
			want = TooShort
		}
		if want == RejectionUnset {
			if err != nil {
				t.Fatalf("Check of %d bytes and %d characters: %v", len(password), runes, err)
			}
			return
		}
		got, ok := errors.AsType[*RejectedError](err)
		if !ok || *got != (RejectedError{Reason: want, MinRunes: minRunes, MaxBytes: 256}) {
			t.Fatalf("Check = %v, want reason %d", err, want)
		}
		// The text cannot depend on the password.
		same := p.Check(t.Context(), NewPassword{Password: other[want], MinRunes: minRunes})
		if same == nil || same.Error() != err.Error() {
			t.Fatalf("text %q, and %q for another password", err, same)
		}
	})
}
