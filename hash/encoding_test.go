package hash

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// refusedString is a stored string that must be refused, and for what.
type refusedString struct{ name, encoded, reason string }

// argonFields joins the five fields of an argon2id string, however wrong.
func argonFields(algorithm, version, params, salt, tag string) string {
	return "$" + algorithm + "$" + version + "$" + params + "$" + salt + "$" + tag
}

// hostileStrings are argon2id strings out of bounds or out of form. Each is right
// but for what its name says.
func hostileStrings() []refusedString {
	salt, tag := rawBase64(salt16), rawBase64(bytes.Repeat([]byte{0xa5}, tagLen))
	params := func(p string) string { return argonFields("argon2id", "v=19", p, salt, tag) }
	fields := func(saltBytes, tagBytes int) string {
		return ArgonString(64, 1, 1, make([]byte, saltBytes), make([]byte, tagBytes))
	}
	right := params("m=64,t=1,p=1")
	return []refusedString{
		{"m one above the ceiling", params("m=1025,t=1,p=1"), "m above the ceiling"},
		{"m of 16 GiB", params("m=16777216,t=1,p=1"), "m above the ceiling"},
		{"m of 2^32", params("m=4294967296,t=1,p=1"), "m is not a plain number"},
		{"m of 2^32 + 64", params("m=4294967360,t=1,p=1"), "m is not a plain number"},
		{"m of 30 digits", params("m=" + strings.Repeat("9", 30) + ",t=1,p=1"), "m is not a plain number"},
		{"m = 8p - 1", params("m=15,t=1,p=2"), "m below 8p"},
		{"m 0", params("m=0,t=1,p=1"), "m below 8p"},
		{"t 0", params("m=64,t=0,p=1"), "t out of bounds"},
		{"t 11", params("m=64,t=11,p=1"), "t out of bounds"},
		{"t of 2^32", params("m=64,t=4294967296,p=1"), "t is not a plain number"},
		{"t of 2^32 + 1", params("m=64,t=4294967297,p=1"), "t is not a plain number"},
		{"p 0", params("m=64,t=1,p=0"), "p out of bounds"},
		{"p 17", params("m=1024,t=1,p=17"), "p out of bounds"},
		{"p 256", params("m=64,t=1,p=256"), "p is not a plain number"},
		{"p 257", params("m=64,t=1,p=257"), "p is not a plain number"},
		{"tag of 0 bytes", fields(16, 0), "tag length out of bounds"},
		{"tag of 4 bytes", fields(16, 4), "tag length out of bounds"},
		{"tag of 15 bytes", fields(16, 15), "tag length out of bounds"},
		{"tag of 65 bytes", fields(16, 65), "tag length out of bounds"},
		{"salt of 0 bytes", fields(0, 32), "salt length out of bounds"},
		{"salt of 7 bytes", fields(7, 32), "salt length out of bounds"},
		{"salt of 65 bytes", fields(65, 32), "salt length out of bounds"},
		{"v=16", argonFields("argon2id", "v=16", "m=64,t=1,p=1", salt, tag), "version is not 19"},
		{"v=019", argonFields("argon2id", "v=019", "m=64,t=1,p=1", salt, tag), "version is not 19"},
		{"no version", "$argon2id$m=64,t=1,p=1$" + salt + "$" + tag, "wrong number of fields"},
		{"argon2i", argonFields("argon2i", "v=19", "m=64,t=1,p=1", salt, tag), "unknown format"},
		{"argon2d", argonFields("argon2d", "v=19", "m=64,t=1,p=1", salt, tag), "unknown format"},
		{"Argon2id", argonFields("Argon2id", "v=19", "m=64,t=1,p=1", salt, tag), "unknown format"},
		{"t before m", params("t=1,m=64,p=1"), "parameters are not m, t, p"},
		{"p before t", params("m=64,p=1,t=1"), "parameters are not m, t, p"},
		{"m twice", params("m=64,m=64,t=1,p=1"), "parameters are not m, t, p"},
		{"m in place of t", params("m=64,m=1,p=1"), "parameters are not m, t, p"},
		{"no p", params("m=64,t=1"), "parameters are not m, t, p"},
		{"no parameters", params(""), "parameters are not m, t, p"},
		{"keyid", params("m=64,t=1,p=1,keyid=AAAA"), "parameters are not m, t, p"},
		{"data", params("m=64,t=1,p=1,data=AAAA"), "parameters are not m, t, p"},
		{"a comma at the end", params("m=64,t=1,p=1,"), "parameters are not m, t, p"},
		{"m in upper case", params("M=64,t=1,p=1"), "parameters are not m, t, p"},
		{"m with a leading zero", params("m=064,t=1,p=1"), "m is not a plain number"},
		{"t with a leading zero", params("m=64,t=01,p=1"), "t is not a plain number"},
		{"p with a leading zero", params("m=64,t=1,p=01"), "p is not a plain number"},
		{"m without digits", params("m=,t=1,p=1"), "m is not a plain number"},
		{"+", params("m=+64,t=1,p=1"), "m is not a plain number"},
		{"-", params("m=64,t=-1,p=1"), "t is not a plain number"},
		{"a space before a number", params("m= 64,t=1,p=1"), "m is not a plain number"},
		{"a space after a number", params("m=64,t=1,p=1 "), "p is not a plain number"},
		{"0x", params("m=0x40,t=1,p=1"), "m is not a plain number"},
		{"an underscore", params("m=6_4,t=1,p=1"), "m is not a plain number"},
		{"a full-width digit", params("m=64,t=\uff11,p=1"), "t is not a plain number"},
		{"padded salt", argonFields("argon2id", "v=19", "m=64,t=1,p=1", salt+"==", tag), "salt is not canonical base64"},
		{"padded tag", right + "=", "tag is not canonical base64"},
		{"a $ at the end", right + "$", "wrong number of fields"},
		{"a byte outside the alphabet at the end", right + "!", "tag is not canonical base64"},
		{"a space at the end", right + " ", "tag is not canonical base64"},
		{"a newline at the end", right + "\n", "tag is not canonical base64"},
		{"a NUL at the end", right + "\x00", "tag is not canonical base64"},
		{"a space at the start", " " + right, "unknown format"},
		{"no $ at the start", right[1:], "unknown format"},
		{"$ missing before the tag", strings.TrimSuffix(right, "$"+tag) + tag, "wrong number of fields"},
		{"$ doubled before the tag", strings.TrimSuffix(right, tag) + "$" + tag, "wrong number of fields"},
	}
}

// requireRefused fails unless ValidateImported refuses encoded with
// ErrUnsupported alone, for reason, and runs nothing.
func requireRefused(t *testing.T, p *Policy, runs func() []run, tc refusedString) {
	t.Helper()
	err := p.ValidateImported(tc.encoded)
	if !errors.Is(err, ErrUnsupported) || errors.Is(err, ErrMismatch) || errors.Is(err, ErrRejected) {
		t.Errorf("%s: ValidateImported error = %v, want ErrUnsupported alone", tc.name, err)
		return
	}
	if want := "hash: unsupported encoding: " + tc.reason; err.Error() != want {
		t.Errorf("%s: ValidateImported text %q, want %q", tc.name, err, want)
	}
	if got := runs(); len(got) != 0 {
		t.Errorf("%s: ValidateImported ran %v", tc.name, got)
	}
}

// Attack: a row in the database asks for 16 GiB, for an hour, or for a tag that
// many passwords match (CWE-789).
func TestHostileStoredParameters(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	for _, tc := range hostileStrings() {
		requireRefused(t, p, runs, tc)
	}
}

func TestStoredBoundsAccepted(t *testing.T) {
	t.Parallel()
	p := cheap(t, func(c *Config) { c.MaxStoredMemoryKiB = 1048576 })
	runs := record(p)
	for name, encoded := range map[string]string{
		"m = 8p, one lane":      ArgonString(8, 1, 1, salt16, make([]byte, 32)),
		"m = 8p, 16 lanes":      ArgonString(128, 1, 16, salt16, make([]byte, 32)),
		"m at the ceiling":      ArgonString(1048576, 1, 1, salt16, make([]byte, 32)),
		"t 10":                  ArgonString(64, 10, 1, salt16, make([]byte, 32)),
		"salt of 8 bytes":       ArgonString(64, 1, 1, make([]byte, 8), make([]byte, 32)),
		"salt of 64 bytes":      ArgonString(64, 1, 1, make([]byte, 64), make([]byte, 32)),
		"tag of 16 bytes":       ArgonString(64, 1, 1, salt16, make([]byte, 16)),
		"tag of 64 bytes":       ArgonString(64, 1, 1, salt16, make([]byte, 64)),
		"everything at the top": ArgonString(1048576, 10, 16, make([]byte, 64), make([]byte, 64)),
	} {
		if err := p.ValidateImported(encoded); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := runs(); len(got) != 0 {
		t.Errorf("ValidateImported ran %v", got)
	}
}

// nonCanonicalStrings are second spellings of a salt or a tag.
func nonCanonicalStrings() []refusedString {
	salt, tag := rawBase64(salt16), rawBase64(bytes.Repeat([]byte{0xfb}, tagLen))
	build := func(s, h string) string { return argonFields("argon2id", "v=19", "m=64,t=1,p=1", s, h) }
	const badSalt, badTag = "salt is not canonical base64", "tag is not canonical base64"
	rows := make([]refusedString, 0, 21)
	// 16 bytes leave 4 unused bits in the last character, 32 leave 2.
	rows = append(rows,
		refusedString{"unused bits set in the salt", build(salt[:len(salt)-1]+"x", tag), badSalt},
		refusedString{"unused bits set in the tag", build(salt, tag[:len(tag)-1]+"t"), badTag},
		refusedString{"the URL alphabet", build(salt, strings.ReplaceAll(tag, "+", "-")), badTag},
	)
	for _, br := range []struct{ name, text string }{{"CR", "\r"}, {"LF", "\n"}, {"CRLF", "\r\n"}} {
		rows = append(rows,
			refusedString{br.name + " before the salt", build(br.text+salt, tag), badSalt},
			refusedString{br.name + " inside the salt", build(salt[:5]+br.text+salt[5:], tag), badSalt},
			refusedString{br.name + " after the salt", build(salt+br.text, tag), badSalt},
			refusedString{br.name + " before the tag", build(salt, br.text+tag), badTag},
			refusedString{br.name + " inside the tag", build(salt, tag[:5]+br.text+tag[5:]), badTag},
			refusedString{br.name + " after the tag", build(salt, tag+br.text), badTag},
		)
	}
	return rows
}

// Two spellings of one value would make a compare-and-swap on the string miss
// (the class of CWE-347). Go's decoder skips CR and LF even when strict.
func TestNonCanonicalBase64Refused(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	for _, tc := range nonCanonicalStrings() {
		requireRefused(t, p, runs, tc)
	}
	if err := p.ValidateImported(ArgonString(64, 1, 1, salt16, bytes.Repeat([]byte{0xfb}, tagLen))); err != nil {
		t.Errorf("the canonical spelling: %v", err)
	}
}

// wrongBcrypt are bcrypt strings out of form. Each has 60 bytes unless its length
// is what is wrong with it.
func wrongBcrypt() []refusedString {
	right := GoldenBcrypt4
	body := right[7:]
	const (
		length, prefix  = "bcrypt string is not 60 bytes", "unknown bcrypt prefix"
		digits, bounds  = "bcrypt cost is not two digits", "bcrypt cost out of bounds"
		letter, unknown = "bcrypt character outside the alphabet", "unknown format"
	)
	return []refusedString{
		{"a byte after the tag", right + "x", length},
		{"a NUL after the tag", right + "\x00", length},
		{"59 bytes", right[:59], length},
		{"$2x$", "$2x$04$" + body, prefix},
		{"$2$", "$2$04$" + body + "x", prefix},
		{"$2A$", "$2A$04$" + body, prefix},
		{"$2b without a $", "$2bb04$" + body, prefix},
		{"$3b$", "$3b$04$" + body, unknown},
		{"cost +9", "$2b$+9$" + body, digits},
		{"cost space 9", "$2b$ 9$" + body, digits},
		{"cost 9$", "$2b$9$$" + body, digits},
		{"cost 0:", "$2b$0:$" + body, digits},
		{"cost of three digits", "$2b$104" + body, digits},
		{"cost 03", "$2b$03$" + body, bounds},
		{"cost 16", "$2b$16$" + body, bounds},
		{"cost 31", "$2b$31$" + body, bounds},
		{"cost 99", "$2b$99$" + body, bounds},
		{"first character outside", "$2b$04$+" + body[1:], letter},
		{"last character outside", right[:59] + "-", letter},
		{"= at the end", right[:59] + "=", letter},
		{"a non-ASCII byte", right[:30] + "\xe9" + right[31:], letter},
	}
}

func TestBcryptFormIsExact(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	for _, tc := range wrongBcrypt() {
		if len(tc.encoded) != 60 && tc.reason != "bcrypt string is not 60 bytes" {
			t.Errorf("%s: the row has %d bytes, so its length may be what refuses it", tc.name, len(tc.encoded))
		}
		requireRefused(t, p, runs, tc)
	}
	for _, prefix := range []string{"2a", "2b", "2y"} {
		for _, cost := range []int{4, 9, 10, 15} {
			if err := p.ValidateImported(BcryptString(prefix, cost, counted, bcryptTag4)); err != nil {
				t.Errorf("$%s$ at cost %d: %v", prefix, cost, err)
			}
		}
	}
}

// oversizedStrings are longer than any string within the bounds.
func oversizedStrings() []refusedString {
	rows := make([]refusedString, 0, 8)
	for _, size := range []struct {
		name string
		n    int
	}{{"256 bytes", 256}, {"1 MiB", 1 << 20}} {
		for _, shape := range []struct{ name, prefix, fill string }{
			{"$ only", "$argon2id$", "$"},
			{"base64 only", "$argon2id$", "A"},
			{"an unknown prefix", "", "x"},
			{"a bcrypt prefix", "$2b$04$", "."},
		} {
			rows = append(rows, refusedString{
				name:    size.name + " of " + shape.name,
				encoded: shape.prefix + strings.Repeat(shape.fill, size.n-len(shape.prefix)),
				reason:  "longer than 255 bytes",
			})
		}
	}
	return rows
}

// Attack: a row of a megabyte is split before its length is judged (CWE-789).
func TestOversizedStoredStringIsRefusedByLength(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	runs := record(p)
	for _, tc := range oversizedStrings() {
		requireRefused(t, p, runs, tc)
		if err := p.ValidateImported(tc.encoded[:255]); !errors.Is(err, ErrUnsupported) || strings.Contains(err.Error(), "255") {
			t.Errorf("%s, cut to 255 bytes: error = %v, want a refusal for another reason", tc.name, err)
		}
	}
}

func TestValidateImported_KnowsThePolicy(t *testing.T) {
	t.Parallel()
	importing := cheap(t)
	refusing := cheap(t, func(c *Config) { c.Bcrypt = NoBcrypt() })
	higher := cheap(t, func(c *Config) { c.MaxStoredMemoryKiB = 1025 })
	above := ArgonString(1025, 1, 1, salt16, make([]byte, 32))
	for _, p := range []*Policy{importing, refusing, higher} {
		requireRefused(t, p, record(p), refusedString{"no string", "", "empty"})
	}
	requireRefused(t, refusing, record(refusing), refusedString{"bcrypt under NoBcrypt", GoldenBcrypt4, "bcrypt is not imported"})
	requireRefused(t, importing, record(importing), refusedString{"m above this ceiling", above, "m above the ceiling"})
	for name, err := range map[string]error{
		"bcrypt under ImportBcrypt": importing.ValidateImported(GoldenBcrypt4),
		"m at the higher ceiling":   higher.ValidateImported(above),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
