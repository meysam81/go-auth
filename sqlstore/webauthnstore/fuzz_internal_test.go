package webauthnstore

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The transports of a credential are what a client says: what is accepted comes
// back byte for byte.
func FuzzTransportsRoundTrip(f *testing.F) {
	for _, s := range []string{"", "usb", "a,b", `"]`, "\x00", "\xff", "\u2028", "<>&", "\ufffd", "\\u0000"} {
		f.Add(s, "internal", uint8(2))
	}
	f.Fuzz(func(t *testing.T, a, b string, n uint8) {
		in := []string{a, b}[:int(n)%3]
		text, err := encodeTransports(in)
		valid := !slices.ContainsFunc(in, func(s string) bool { return !utf8.ValidString(s) })
		if (err == nil) != valid {
			t.Fatalf("encodeTransports(%q) = %v, want accepted %v", in, err, valid)
		}
		if err != nil {
			return
		}
		if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
			t.Fatalf("encodeTransports(%q) = %q, which a text column cannot hold", in, text)
		}
		out, err := decodeTransports(text)
		if err != nil || !slices.Equal(in, out) {
			t.Fatalf("%q came back as %q, %v", in, out, err)
		}
	})
}

// A column somebody else wrote decodes to strings or fails the read.
func FuzzDecodeTransports(f *testing.F) {
	for _, s := range []string{``, `[]`, `null`, `[null]`, `["usb"]`, `["usb",1]`, `{}`, `[["a"]]`, `["a"] x`, "[\"\xff\"]", `["\ud800"]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		var stored any
		valid := json.Unmarshal([]byte(text), &stored) == nil
		list, isList := stored.([]any)
		valid = valid && isList && !slices.ContainsFunc(list, func(v any) bool { _, isText := v.(string); return !isText })
		out, err := decodeTransports(text)
		if (err == nil) != valid {
			t.Fatalf("decodeTransports(%q) = %v, want accepted %v", text, err, valid)
		}
		if err != nil {
			if out != nil {
				t.Fatalf("decodeTransports(%q) = %q beside %v", text, out, err)
			}
			return
		}
		again, err := encodeTransports(out)
		if err != nil {
			t.Fatalf("decodeTransports(%q) = %q, which cannot be written: %v", text, out, err)
		}
		if back, err := decodeTransports(again); err != nil || !slices.Equal(out, back) {
			t.Fatalf("%q came back as %q, %v", out, back, err)
		}
	})
}
