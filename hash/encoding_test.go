//nolint:misspell // Equalise is the published name of a method
package hash

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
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

// refuser holds a policy to one answer for every unreadable string.
type refuser struct {
	*Policy
	runs func() []run
	want []run // of Equalise, for the password "password"
}

func newRefuser(t *testing.T, edits ...func(*Config)) refuser {
	t.Helper()
	r := refuser{Policy: cheap(t, edits...)}
	r.runs = record(r.Policy)
	if err := r.Equalise(t.Context(), []byte("password")); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Equalise: %v", err)
	}
	r.want = r.runs()
	return r
}

// requireRefused fails unless ValidateImported refuses the string with
// ErrUnsupported alone and runs nothing, and Verify refuses it with ErrMismatch
// alone and does the runs of Equalise: the stored parameters never run. Both
// name the reason, so no row passes on the refusal of another check.
func (r *refuser) requireRefused(t *testing.T, tc refusedString) {
	t.Helper()
	err := r.ValidateImported(tc.encoded)
	requireText(t, tc.name+": ValidateImported", err, ErrUnsupported, tc.reason)
	if err == nil {
		return // Verify would run it: 16 GiB, or bcrypt for hours
	}
	if got := r.runs(); len(got) != 0 {
		t.Errorf("%s: ValidateImported ran %v", tc.name, got)
	}
	reason := "unreadable stored string: " + tc.reason
	if tc.encoded == "" {
		reason = "there is no stored string"
	}
	res, err := r.Verify(t.Context(), []byte("password"), tc.encoded)
	requireText(t, tc.name+": Verify", err, ErrMismatch, reason)
	if got := r.runs(); res != (Result{}) || !slices.Equal(got, r.want) {
		t.Errorf("%s: Verify = %+v and ran %v, want the runs of Equalise: %v", tc.name, res, got, r.want)
	}
}

// requireText fails unless err matches sentinel alone and its text is the
// sentinel, a colon and reason.
func requireText(t *testing.T, what string, err, sentinel error, reason string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error, want %v", what, sentinel)
		return
	}
	for _, s := range []error{ErrMismatch, ErrRejected, ErrUnsupported} {
		if errors.Is(err, s) != errors.Is(sentinel, s) {
			t.Errorf("%s: error = %v, want one that matches %v alone", what, err, sentinel)
		}
	}
	if want := sentinel.Error() + ": " + reason; err.Error() != want {
		t.Errorf("%s: text %q, want %q", what, err, want)
	}
}

// Attack: a row in the database asks for 16 GiB, for an hour, or for a tag that
// many passwords match (CWE-789).
func TestHostileStoredParameters(t *testing.T) {
	t.Parallel()
	r := newRefuser(t)
	for _, tc := range hostileStrings() {
		r.requireRefused(t, tc)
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
	r := newRefuser(t)
	for _, tc := range nonCanonicalStrings() {
		r.requireRefused(t, tc)
	}
	if err := r.ValidateImported(ArgonString(64, 1, 1, salt16, bytes.Repeat([]byte{0xfb}, tagLen))); err != nil {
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
		{"an unused bit in the tag", right[:59] + "9", "bcrypt tag is not canonical"},
		{"a non-ASCII byte", right[:30] + "\xe9" + right[31:], letter},
	}
}

func TestBcryptFormIsExact(t *testing.T) {
	t.Parallel()
	r := newRefuser(t)
	for _, tc := range wrongBcrypt() {
		if len(tc.encoded) != 60 && tc.reason != "bcrypt string is not 60 bytes" {
			t.Errorf("%s: the row has %d bytes, so its length may be what refuses it", tc.name, len(tc.encoded))
		}
		r.requireRefused(t, tc)
	}
	for _, prefix := range []string{"2a", "2b", "2y"} {
		for _, cost := range []int{4, 9, 10, 15} {
			if err := r.ValidateImported(BcryptString(prefix, cost, counted, bcryptTag4)); err != nil {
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
	r := newRefuser(t)
	for _, tc := range oversizedStrings() {
		r.requireRefused(t, tc)
		if err := r.ValidateImported(tc.encoded[:255]); !errors.Is(err, ErrUnsupported) || strings.Contains(err.Error(), "255") {
			t.Errorf("%s, cut to 255 bytes: error = %v, want a refusal for another reason", tc.name, err)
		}
	}
}

func TestValidateImported_KnowsThePolicy(t *testing.T) {
	t.Parallel()
	importing := newRefuser(t)
	refusing := newRefuser(t, func(c *Config) { c.Bcrypt = NoBcrypt() })
	higher := newRefuser(t, func(c *Config) { c.MaxStoredMemoryKiB = 1025 })
	above := ArgonString(1025, 1, 1, salt16, make([]byte, 32))
	for _, r := range []refuser{importing, refusing, higher} {
		r.requireRefused(t, refusedString{"no string", "", "empty"})
	}
	refusing.requireRefused(t, refusedString{"bcrypt under NoBcrypt", GoldenBcrypt4, "bcrypt is not imported"})
	importing.requireRefused(t, refusedString{"m above this ceiling", above, "m above the ceiling"})
	for name, err := range map[string]error{
		"bcrypt under ImportBcrypt": importing.ValidateImported(GoldenBcrypt4),
		"m at the higher ceiling":   higher.ValidateImported(above),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// No bcrypt writer sets the unused bits of a last character. A string that has
// one in its salt is of the exact form, and its password still matches.
func TestBcryptTrailingBitsAreRead(t *testing.T) {
	t.Parallel()
	p := cheap(t)
	last := strings.IndexByte(bcryptAlphabet, GoldenBcrypt4[28]) // 2 bits used, 4 unused
	encoded := GoldenBcrypt4[:28] + string(bcryptAlphabet[last|1]) + GoldenBcrypt4[29:]
	if encoded == GoldenBcrypt4 {
		t.Fatal("the bit was set already")
	}
	if err := p.ValidateImported(encoded); err != nil {
		t.Errorf("ValidateImported: %v", err)
	}
	if res, err := p.Verify(t.Context(), []byte("password"), encoded); err != nil || !res.NeedsRehash {
		t.Errorf("Verify = %+v, %v, want a match with a rehash", res, err)
	}
}

// The last character of a bcrypt tag carries two unused bits. bcrypt compares the
// text it writes itself, where they are zero, so a tag with one of them set is a
// string no password matches: ValidateImported must refuse it.
func TestBcryptTagUnusedBitsRefused(t *testing.T) {
	t.Parallel()
	r := newRefuser(t)
	last := strings.IndexByte(bcryptAlphabet, GoldenBcrypt4[59])
	for bits := 1; bits <= 3; bits++ {
		encoded := GoldenBcrypt4[:59] + string(bcryptAlphabet[last|bits])
		if (&Policy{}).derive([]byte("password"), &stored{bcryptCost: 4, encoded: encoded}).matched {
			t.Errorf("unused bits %d: bcrypt itself matches the right password", bits)
		}
		r.requireRefused(t, refusedString{fmt.Sprintf("unused bits %d", bits), encoded, "bcrypt tag is not canonical"})
	}
}

// parserReasons is a string for every refusal of the parser, the texts written out.
func parserReasons() []refusedString {
	salt, tag := rawBase64(salt16), rawBase64(make([]byte, 32))
	argon := func(params, salt, tag string) string { return "$argon2id$v=19$" + params + "$" + salt + "$" + tag }
	const cost = "m=64,t=1,p=1"
	body := GoldenBcrypt4[7:]
	return []refusedString{
		{"", "", "empty"},
		{"", strings.Repeat("x", 256), "longer than 255 bytes"},
		{"", "plain", "unknown format"},
		{"", "$argon2id$v=19", "wrong number of fields"},
		{"", "$argon2id$v=18$" + cost + "$" + salt + "$" + tag, "version is not 19"},
		{"", argon("t=1,m=64,p=1", salt, tag), "parameters are not m, t, p"},
		{"", argon("m=x,t=1,p=1", salt, tag), "m is not a plain number"},
		{"", argon("m=64,t=x,p=1", salt, tag), "t is not a plain number"},
		{"", argon("m=64,t=1,p=x", salt, tag), "p is not a plain number"},
		{"", argon("m=64,t=1,p=0", salt, tag), "p out of bounds"},
		{"", argon("m=64,t=0,p=1", salt, tag), "t out of bounds"},
		{"", argon("m=7,t=1,p=1", salt, tag), "m below 8p"},
		{"", argon("m=1025,t=1,p=1", salt, tag), "m above the ceiling"},
		{"", argon(cost, "!", tag), "salt is not canonical base64"},
		{"", argon(cost, "", tag), "salt length out of bounds"},
		{"", argon(cost, salt, "!"), "tag is not canonical base64"},
		{"", argon(cost, salt, ""), "tag length out of bounds"},
		{"", "$2b$", "bcrypt string is not 60 bytes"},
		{"", "$2x$04$" + body, "unknown bcrypt prefix"},
		{"", "$2b$xx$" + body, "bcrypt cost is not two digits"},
		{"", "$2b$16$" + body, "bcrypt cost out of bounds"},
		{"", "$2b$04$" + body[:52] + "!", "bcrypt character outside the alphabet"},
		{"", "$2b$04$" + body[:52] + "9", "bcrypt tag is not canonical"},
	}
}

func TestErrorNamesTheFailedCheck(t *testing.T) {
	t.Parallel()
	r := newRefuser(t)
	seen := map[string]bool{}
	for _, tc := range parserReasons() {
		tc.name = tc.reason
		r.requireRefused(t, tc)
		if seen[tc.reason] {
			t.Errorf("two checks share the reason %q", tc.reason)
		}
		seen[tc.reason] = true
	}

	verify := func(password, encoded string) error {
		_, err := r.Verify(t.Context(), []byte(password), encoded)
		return err
	}
	long := LongPassword[:73]
	for _, tc := range []struct {
		what, reason string
		err          error
	}{
		{"Verify of an empty password", "the input is empty", verify("", GoldenCurrent)},
		{"Equalise of an empty password", "the input is empty", r.Equalise(t.Context(), nil)},
		{"Verify of 257 bytes", "the input is longer than MaxBytes", verify(strings.Repeat("a", 257), GoldenCurrent)},
		{"Equalise of 257 bytes", "the input is longer than MaxBytes", r.Equalise(t.Context(), make([]byte, 257))},
		{"Verify of no string", "there is no stored string", verify("password", "")},
		{"Equalise", "there is no stored string", r.Equalise(t.Context(), []byte("password"))},
		{"a wrong password on argon2id", "no match", verify("passwore", GoldenCurrent)},
		{"a wrong password on an unlisted set", "no match", verify("passwore", GoldenUnlisted)},
		{"a wrong password on bcrypt", "no match", verify("passwore", GoldenBcrypt4)},
		{"a repeated input on bcrypt, its key right", "to bcrypt the input is a shorter one repeated", verify("password\x00password", GoldenBcrypt4)},
		{"a repeated input on bcrypt, its key wrong", "to bcrypt the input is a shorter one repeated", verify("passwore\x00passwore", GoldenBcrypt4)},
		{"73 bytes on bcrypt, the first 72 right", "the input is longer than bcrypt reads", verify(long, GoldenBcrypt72)},
		{"73 bytes on bcrypt, the first 72 wrong", "the input is longer than bcrypt reads", verify(long, GoldenBcrypt4)},
	} {
		requireText(t, tc.what, tc.err, ErrMismatch, tc.reason)
	}
}
