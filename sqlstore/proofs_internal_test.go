package sqlstore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

func TestProofsText_KnownValues(t *testing.T) {
	t.Parallel()
	long := bytes.Repeat([]byte{0xfb, 0xff}, 512)[:1023] // bytes that need - and _
	for _, tc := range []struct {
		name string
		list []amr.Proof
		want string
	}{
		{"nil", nil, `[]`},
		{"none", []amr.Proof{}, `[]`},
		{"no id", []amr.Proof{{Kind: 0}}, `[{"k":0,"id":""}]`},
		{"an empty id", []amr.Proof{{Kind: 0, ID: []byte{}}}, `[{"k":0,"id":""}]`},
		{"one byte", []amr.Proof{{Kind: 6, ID: []byte{0xff}}}, `[{"k":6,"id":"_w"}]`},
		{"two bytes", []amr.Proof{{Kind: 255, ID: []byte{0xfb, 0xff}}}, `[{"k":255,"id":"-_8"}]`},
		{"three bytes", []amr.Proof{{Kind: 1, ID: []byte{0, 0, 0}}}, `[{"k":1,"id":"AAAA"}]`},
		{"1023 bytes", []amr.Proof{{Kind: 2, ID: long}}, `[{"k":2,"id":"` + strings.Repeat("-__7__v_", 170) + `-__7"}]`},
		{"the order stays", []amr.Proof{{Kind: 3, ID: []byte{2}}, {Kind: 1, ID: []byte{1}}}, `[{"k":3,"id":"Ag"},{"k":1,"id":"AQ"}]`},
	} {
		got, err := proofsText(tc.list)
		if err != nil || got != tc.want {
			t.Errorf("%s: proofsText = (%.80s, %v), want %.80s", tc.name, got, err, tc.want)
		}
		back, err := readProofs(tc.want)
		if field := roundtrip.Diff(back, tc.list); err != nil || field != "" {
			t.Errorf("%s: readProofs: %v, and %s differs", tc.name, err, field)
		}
		if len(tc.list) == 0 && back != nil || len(back) > 0 && back[0].ID != nil && len(back[0].ID) == 0 {
			t.Errorf("%s: readProofs = %#v, want nil for what is empty", tc.name, back)
		}
	}
}

// otherSpellings are texts that a lenient reader takes for a list of proofs.
var otherSpellings = map[string]string{
	"nothing":                     ``,
	"null":                        `null`,
	"an object":                   `{}`,
	"a null in the list":          `[null]`,
	"an empty object":             `[{}]`,
	"no kind":                     `[{"id":"AQ"}]`,
	"no id":                       `[{"k":1}]`,
	"a kind below the range":      `[{"k":-1,"id":"AQ"}]`,
	"a kind above the range":      `[{"k":256,"id":"AQ"}]`,
	"a kind that is no integer":   `[{"k":1.5,"id":"AQ"}]`,
	"a kind that is a text":       `[{"k":"1","id":"AQ"}]`,
	"a kind that is null":         `[{"k":null,"id":"AQ"}]`,
	"an id that is null":          `[{"k":1,"id":null}]`,
	"an id with padding":          `[{"k":1,"id":"AQ=="}]`,
	"the standard alphabet":       `[{"k":1,"id":"+/8"}]`,
	"a line break in the id":      `[{"k":1,"id":"A\nQ"}]`,
	"stray bits at the end":       `[{"k":1,"id":"AR"}]`,
	"one character too few":       `[{"k":1,"id":"A"}]`,
	"a second value":              `[{"k":1,"id":"AQ"}][]`,
	"white space":                 `[{"k":1, "id":"AQ"}]`,
	"a line at the end":           "[]\n",
	"the keys in another order":   `[{"id":"AQ","k":1}]`,
	"a key in another case":       `[{"K":1,"id":"AQ"}]`,
	"a key twice":                 `[{"k":2,"k":1,"id":"AQ"}]`,
	"an unknown key":              `[{"k":1,"id":"AQ","x":1}]`,
	"an escape for a character":   `[{"k":1,"id":"\u0041Q"}]`,
	"a kind with an exponent":     `[{"k":1e0,"id":"AQ"}]`,
	"a second proof that is none": `[{"k":1,"id":"AQ"},{}]`,
	"an array cut short":          `[{"k":1,"id":"AQ"}`,
}

// A row that somebody else wrote never reads as a proof this package stored (CWE-20).
func TestReadProofs_RefusesOtherSpellings(t *testing.T) {
	t.Parallel()
	for name, text := range otherSpellings {
		list, err := readProofs(text)
		if err == nil || list != nil {
			t.Errorf("%s: readProofs(%s) = (%v, %v), want no proofs and an error", name, text, list, err)
		} else if len(text) > 4 && strings.Contains(err.Error(), text[2:4]) {
			t.Errorf("%s: the error repeats the text: %v", name, err)
		}
	}
}

// What a kind is worth is decided by the package that reads the record.
func TestReadProofs_KeepsUnknownKinds(t *testing.T) {
	t.Parallel()
	all := make([]amr.Proof, 0, 256)
	for kind := range 256 {
		all = append(all, amr.Proof{Kind: amr.InputKind(kind), ID: []byte{byte(kind)}})
	}
	text, err := proofsText(all)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readProofs(text)
	if field := roundtrip.Diff(got, all); err != nil || field != "" {
		t.Errorf("readProofs: %v, and %s differs", err, field)
	}
}

// Whatever a column holds, it is refused or it is the one spelling of its list.
func FuzzReadProofs(f *testing.F) {
	for _, text := range otherSpellings {
		f.Add(text)
	}
	f.Add(`[]`)
	f.Add(`[{"k":255,"id":"-_8"},{"k":0,"id":""}]`)
	f.Fuzz(func(t *testing.T, text string) {
		list, err := readProofs(text)
		if err != nil {
			if list != nil {
				t.Fatalf("readProofs(%q) = %v beside %v", text, list, err)
			}
			return
		}
		again, err := proofsText(list)
		if err != nil || again != text {
			t.Fatalf("%q was accepted and is written as %q, %v", text, again, err)
		}
		// Read once more, by a reader that shares nothing with it.
		var plain []map[string]any
		if err := json.Unmarshal([]byte(text), &plain); err != nil || len(plain) != len(list) {
			t.Fatalf("%q has %d proofs, %v, and %d were read", text, len(plain), err, len(list))
		}
		for i, p := range plain {
			if fmt.Sprint(p["k"]) != fmt.Sprint(uint8(list[i].Kind)) || p["id"] != base64.RawURLEncoding.EncodeToString(list[i].ID) {
				t.Fatalf("%q: proof %d was read as %v", text, i, list[i])
			}
		}
	})
}
