package totp_test

import (
	"bytes"
	"crypto/sha256"
	"strconv"
	"testing"

	"github.com/meysam81/go-auth/v2/totp"
)

// rfcSeed is the key of both appendices, the digits 1 to 0 twice (RFC 4226
// appendix D, RFC 6238 appendix B).
func rfcSeed() []byte {
	return bytes.Repeat([]byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30}, 2)
}

// labelKey is a key made at run time that is the same in every run: the first
// 20 bytes of the SHA-256 of a label.
func labelKey(label string) []byte {
	sum := sha256.Sum256([]byte(label))
	return sum[:20]
}

func TestRFC4226AppendixD(t *testing.T) {
	t.Parallel()
	for counter, want := range []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	} {
		if got := totp.HOTP(rfcSeed(), uint64(counter), 6); got != want {
			t.Errorf("counter %d: %s, want %s", counter, got, want)
		}
	}
}

// The appendix prints eight digits; a six-digit code is its last six. Its rows
// for SHA-256 and SHA-512 have no counterpart: the profile is SHA-1 only.
func TestRFC6238AppendixB(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		seconds uint64
		want    string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		if got := totp.HOTP(rfcSeed(), tc.seconds/30, 8); got != tc.want {
			t.Errorf("%d s, eight digits: %s, want %s", tc.seconds, got, tc.want)
		}
		if got := totp.HOTP(rfcSeed(), tc.seconds/30, 6); got != tc.want[2:] {
			t.Errorf("%d s, six digits: %s, want %s", tc.seconds, got, tc.want[2:])
		}
	}
}

// A code printed as a number loses its zeros, and one owner in ten cannot sign
// in.
func TestHOTP_KeepsLeadingZeros(t *testing.T) {
	t.Parallel()
	key := labelKey("totp leading zeros")
	for counter := range uint64(10_000) {
		code := totp.HOTP(key, counter, 6)
		n, err := strconv.Atoi(code)
		if err != nil {
			t.Fatalf("counter %d: %q is no number: %v", counter, code, err)
		}
		if len(code) != 6 {
			t.Fatalf("counter %d: %q has %d characters, want 6", counter, code, len(code))
		}
		if n < 1000 {
			return
		}
	}
	t.Fatal("no counter below 10,000 gives a code under 1000; the label proves nothing")
}
