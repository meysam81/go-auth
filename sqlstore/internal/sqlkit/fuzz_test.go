package sqlkit_test

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// What the rule for keys lets through must be storable by every database.
func FuzzCheckKey(f *testing.F) {
	for _, s := range []string{"", "a", "a\x00", "\xff", strings.Repeat("a", 255), strings.Repeat("a", 256), strings.Repeat("é", 128), "\xed\xa0\x80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := len(s) >= 1 && len(s) <= 255 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
		if err := sqlkit.CheckKey("id", s); (err == nil) != want {
			t.Fatalf("CheckKey(%q) = %v, want accepted %v", s, err, want)
		}
		if err := sqlkit.CheckSubject(s); (err == nil) != want {
			t.Fatalf("CheckSubject(%q) = %v, want accepted %v", s, err, want)
		}
	})
}

// An instant is never stored later than it is, never as the zero one, and never
// wrapped around: now >= expiry stays true in the columns.
func FuzzInstant(f *testing.F) {
	for _, s := range []int64{0, -1, 1, 1767323045, 9223372036854, 9223372036855, -9223372036855, -62135596800, 1<<63 - 1, -1 << 63} {
		f.Add(s, int64(0), s, int64(999))
	}
	f.Fuzz(func(t *testing.T, as, an, bs, bn int64) {
		a, b := time.Unix(as, an), time.Unix(bs, bn)
		va, errA := sqlkit.Instant(a)
		vb, errB := sqlkit.Instant(b)
		if errA == nil {
			back := sqlkit.Time(va)
			if back.After(a) || a.Sub(back) >= time.Microsecond || back.IsZero() {
				t.Fatalf("Instant(%v) = %d, which reads %v", a, va, back)
			}
		} else if va != 0 {
			t.Fatalf("Instant(%v) = %d beside %v", a, va, errA)
		}
		if errA == nil && errB == nil && (!a.Before(b) && va < vb) {
			t.Fatalf("%v is not before %v, but %d < %d", a, b, va, vb)
		}
	})
}

// A list of texts is what a client says, the transports of a passkey for one: what is
// accepted comes back byte for byte.
func FuzzStringsRoundTrip(f *testing.F) {
	for _, s := range []string{"", "usb", "a,b", `"]`, "\x00", "\xff", "\u2028", "<>&", "\ufffd", "\\u0000"} {
		f.Add(s, "internal", uint8(2))
	}
	f.Fuzz(func(t *testing.T, a, b string, n uint8) {
		in := []string{a, b}[:int(n)%3]
		text, err := sqlkit.Strings("an element", in)
		valid := !slices.ContainsFunc(in, func(s string) bool { return !utf8.ValidString(s) })
		if (err == nil) != valid {
			t.Fatalf("Strings(%q) = %v, want accepted %v", in, err, valid)
		}
		if err != nil {
			return
		}
		if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			t.Fatalf("Strings(%q) = %q, which a text column cannot hold", in, text)
		}
		out, err := sqlkit.ReadStrings[string](text)
		if err != nil || !slices.Equal(in, out) {
			t.Fatalf("%q came back as %q, %v", in, out, err)
		}
	})
}

// A column somebody else wrote decodes to exactly the strings it holds, or fails the read.
// JSON that is not UTF-8, or that escapes half of a surrogate pair, holds no exact string.
func FuzzReadStrings(f *testing.F) {
	for _, s := range []string{
		``, `[]`, `null`, `[null]`, `["usb"]`, `["usb",1]`, `{}`, `[["a"]]`, `["a"] x`, "[\"\xff\"]", `["\ud800"]`,
		`["\udc00"]`, `["\ud83d\ude00"]`, `["\ud800\ud800"]`, `["\\ud800"]`, `["\\\ud800"]`, `["\ufffd"]`, "[\"\ufffd\"]", `["\"\u0000"]`,
	} {
		f.Add(s)
	}
	// Every U+FFFD of the result must stand in the text, as itself or as its escape: one
	// more is a substitute. Escaped backslashes are taken out first, since what follows one
	// is no escape.
	escaped := regexp.MustCompile(`(?i)\\ufffd`)
	exact := func(text string, list []any) bool {
		text = strings.ReplaceAll(text, `\\`, ``)
		stands, read := strings.Count(text, "\ufffd")+len(escaped.FindAllString(text, -1)), 0
		for _, v := range list {
			if s, ok := v.(string); ok {
				read += strings.Count(s, "\ufffd")
			}
		}
		return read == stands
	}
	f.Fuzz(func(t *testing.T, text string) {
		var stored any
		valid := json.Unmarshal([]byte(text), &stored) == nil
		list, isList := stored.([]any)
		valid = valid && isList && !slices.ContainsFunc(list, func(v any) bool { _, isText := v.(string); return !isText })
		valid = valid && utf8.ValidString(text) && exact(text, list)
		out, err := sqlkit.ReadStrings[string](text)
		if (err == nil) != valid {
			t.Fatalf("ReadStrings(%q) = %v, want accepted %v", text, err, valid)
		}
		if err != nil {
			if out != nil {
				t.Fatalf("ReadStrings(%q) = %q beside %v", text, out, err)
			}
			return
		}
		again, err := sqlkit.Strings("an element", out)
		if err != nil {
			t.Fatalf("ReadStrings(%q) = %q, which cannot be written: %v", text, out, err)
		}
		if back, err := sqlkit.ReadStrings[string](again); err != nil || !slices.Equal(out, back) {
			t.Fatalf("%q came back as %q, %v", out, back, err)
		}
	})
}

// A counter is stored as it is or not at all, never wrapped around (CWE-190).
func FuzzNumber(f *testing.F) {
	for _, v := range []uint64{0, 1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v uint64) {
		got, err := sqlkit.Number(v)
		if (err == nil) != (v <= math.MaxInt64) || err == nil && uint64(got) != v || err != nil && got != 0 {
			t.Fatalf("Number(%d) = (%d, %v)", v, got, err)
		}
	})
}
