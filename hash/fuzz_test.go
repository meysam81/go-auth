package hash

import (
	"slices"
	"testing"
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
			// The text of the salt and the tag may hold unused bits.
			if again := BcryptString(encoded[1:3], s.bcryptCost, salt, tag); again[:7] != encoded[:7] {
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
