package totptest

import (
	"bytes"
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// The key and the rows of RFC 6238 appendix B for SHA-1. The appendix prints
// eight digits; a six-digit code is its last six.
func TestCode_RFC6238AppendixB(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30}, 2)
	input := base32.StdEncoding.EncodeToString(seed)
	for seconds, want := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		for _, spelling := range []string{input, strings.ToLower(input)} {
			if got, err := Code(spelling, time.Unix(seconds, 0)); err != nil || got != want[2:] {
				t.Errorf("%d s: (%q, %v), want %q", seconds, got, err, want[2:])
			}
		}
	}
}

func TestCode_PaddedSecret(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0xa5}, 16) // 26 characters and six of padding
	padded := base32.StdEncoding.EncodeToString(key)
	if !strings.HasSuffix(padded, "======") {
		t.Fatalf("the secret has %d characters and no padding", len(padded))
	}
	with, err := Code(padded, exact)
	if err != nil {
		t.Fatal(err)
	}
	without, err := Code(strings.TrimRight(padded, "="), exact)
	if err != nil || with != without {
		t.Errorf("with padding %q, without %q, %v", with, without, err)
	}
}

func TestCode_Refusals(t *testing.T) {
	t.Parallel()
	input := base32.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xa5}, 20))
	for name, tc := range map[string]struct {
		secret string
		at     time.Time
	}{
		"an instant before the epoch": {input, time.Unix(-1, 0)},
		"a secret with a 1":           {"1" + input[1:], exact},
		"a secret with a space":       {input[:8] + " " + input[8:], exact},
		"a letter that folds to S":    {"\u017f" + input[1:], exact},
		"an empty secret":             {"", exact},
		"padding only":                {"========", exact},
	} {
		if got, err := Code(tc.secret, tc.at); err == nil || got != "" {
			t.Errorf("%s: (%q, %v), want an error", name, got, err)
		}
	}
}
