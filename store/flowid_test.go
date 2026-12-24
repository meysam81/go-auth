package store_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/store"
)

// flowIDCase is a string and whether it has the shape of a library flow id.
type flowIDCase struct {
	name, id string
	valid    bool
}

// flowIDCases covers the grammar, 43 characters of the base64url alphabet,
// from both sides: every length next to 43, every character next to a range of
// the alphabet, and what a base64 decoder skips or a regular expression's $
// lets through.
func flowIDCases() []flowIDCase {
	a := func(n int) string { return strings.Repeat("A", n) }
	cases := make([]flowIDCase, 0, 80)
	cases = append(cases, []flowIDCase{
		{"43 letters", a(43), true},
		{"every class", a(38) + "-_0zZ", true},
		{"first and last of each range", a(35) + "AZaz09-_", true},
		{"empty", "", false},
		{"42 characters", a(42), false},
		{"44 characters", a(44), false},
		{"43 characters and a newline", a(43) + "\n", false},
		{"multi-byte letters, 43 runes", strings.Repeat("é", 43), false},
		{"multi-byte letters, 43 bytes", strings.Repeat("é", 21) + "A", false},
		{"application id of 43 characters", store.AppFlowPrefix + a(39), false},
	}...)
	for _, b := range []byte{
		'.', '+', '/', '=', ' ', 0x00, '\n', '\r', '\t', 0x7f, 0x80, 0xff, // other alphabets, controls, past ASCII
		'@', '[', '`', '{', ':', ',', '^', // the neighbors of A-Z, a-z, 0-9, '-' and '_'
	} {
		name := string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
		cases = append(cases,
			flowIDCase{"0x" + name + " first", string([]byte{b}) + a(42), false},
			flowIDCase{"0x" + name + " in the middle", a(21) + string([]byte{b}) + a(21), false},
			flowIDCase{"0x" + name + " last", a(42) + string([]byte{b}), false},
		)
	}
	return cases
}

func TestValidFlowID_Table(t *testing.T) {
	t.Parallel()
	for _, tc := range flowIDCases() {
		if got := store.ValidFlowID(tc.id); got != tc.valid {
			t.Errorf("%s: ValidFlowID(%q) = %v, want %v", tc.name, tc.id, got, tc.valid)
		}
	}
}

func TestNewFlowID_ValidAndDistinct(t *testing.T) {
	t.Parallel()
	const n = 1000
	seen := make(map[string]bool, n)
	for range n {
		id, err := store.NewFlowID()
		if err != nil {
			t.Fatalf("NewFlowID: %v", err)
		}
		if !store.ValidFlowID(id) {
			t.Fatalf("ValidFlowID(%q) = false for a NewFlowID value", id)
		}
		if raw, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(raw) != 32 {
			t.Fatalf("%q decodes to %d bytes, %v, want 32 bytes of unpadded base64url", id, len(raw), err)
		}
		if seen[id] {
			t.Fatalf("NewFlowID repeated %q", id)
		}
		seen[id] = true
	}
}

// The two id spaces are disjoint: were an application's id a valid library id,
// a client could name the application's flow to a Finish and burn it (CWE-639).
func TestAppFlowID_NeverALibraryID(t *testing.T) {
	t.Parallel()
	library, err := store.NewFlowID()
	if err != nil {
		t.Fatalf("NewFlowID: %v", err)
	}
	for _, name := range []string{"", "x", strings.Repeat("a", 39), library, strings.Repeat("a", 251)} {
		id := store.AppFlowID(name)
		if id != "app."+name {
			t.Errorf("AppFlowID(%q) = %q, want %q", name, id, "app."+name)
		}
		if store.ValidFlowID(id) {
			t.Errorf("ValidFlowID(%q) = true for an application's id", id)
		}
	}
}
