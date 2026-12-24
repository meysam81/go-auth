package keyring_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

func TestFrame_Layout(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		parts [][]byte
		want  string
	}{
		{"two parts", [][]byte{[]byte("a"), []byte("bc")}, "0000000161" + "000000026263"},
		{"no part", nil, ""},
		{"one nil part", [][]byte{nil}, "00000000"},
	} {
		if got := hex.EncodeToString(keyring.Frame(tt.parts...)); got != tt.want {
			t.Errorf("%s: Frame = %s, want %s", tt.name, got, tt.want)
		}
	}
	if got := keyring.Frame(make([]byte, 65536)); len(got) != 65540 || !bytes.Equal(got[:4], []byte{0, 1, 0, 0}) {
		t.Errorf("a part of 65536 bytes: %d bytes that start %x", len(got), got[:4])
	}
}

// Attack: move a byte from one part to the next so that two different inputs
// share one digest.
func TestFrame_PartBoundaries(t *testing.T) {
	t.Parallel()

	b := func(s string) []byte { return []byte(s) }
	seen := map[string]int{}
	for i, parts := range [][][]byte{
		{b("a"), b("bc")},
		{b("ab"), b("c")},
		{b("abc")},
		{b("abc"), b("")},
		{b(""), b("abc")},
		{},
		{b("")},
		{b(""), b("")},
		{keyring.Frame(b("a"), b("bc"))},
	} {
		framed := string(keyring.Frame(parts...))
		if earlier, ok := seen[framed]; ok {
			t.Errorf("inputs %d and %d share the encoding %x", earlier, i, framed)
		}
		seen[framed] = i
	}
}
