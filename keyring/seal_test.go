package keyring_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// sealedVector seals "hello" for "owner" under the purpose "totp.secret".
const sealedVector = "01026b31404142434445464748494a4b4c4d4e4f50515253545556578c994efd0b9c8cfd0b01227b62ecc1f7a976068717"

func mustSeal(tb testing.TB, r *keyring.Ring, p keyring.Purpose, aad, plaintext []byte) keyring.Sealed {
	tb.Helper()
	s, err := r.Seal(p, aad, plaintext)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// wantRefused checks that Open gave its one answer: no plaintext, and an error
// that names no cause.
func wantRefused(tb testing.TB, name string, got []byte, err error) {
	tb.Helper()
	if got != nil || !errors.Is(err, keyring.ErrOpen) || err.Error() != "keyring: cannot open" {
		tb.Errorf("%s: Open = %q, %v, want ErrOpen alone", name, got, err)
	}
}

func TestOpen_KnownAnswer(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	got, err := r.Open("totp.secret", []byte("owner"), unhex(t, sealedVector))
	if err != nil || string(got) != "hello" {
		t.Errorf("Open = %q, %v, want hello", got, err)
	}
}

func TestSeal_RoundTripAndLength(t *testing.T) {
	t.Parallel()

	for _, id := range []string{"k", strings.Repeat("k", 32)} {
		r := mustRing(t, key("other", 40, keyring.VerifyOnly), key(id, 0, keyring.Active))
		for name, plaintext := range map[string][]byte{"nil": nil, "empty": {}, "1 byte": {7}, "64 KiB": bytes.Repeat([]byte("0123456789abcdef"), 4096)} {
			s := mustSeal(t, r, "app.x", []byte("owner"), plaintext)
			if want := len(plaintext) + 42 + len(id); len(s) != want {
				t.Errorf("%s: %d bytes, want %d", name, len(s), want)
			}
			if got, ok := s.KeyID(); !ok || got != id {
				t.Errorf("%s: KeyID() = %q, %v", name, got, ok)
			}
			if got, err := r.Open("app.x", []byte("owner"), s); err != nil || !bytes.Equal(got, plaintext) {
				t.Errorf("%s: Open = %d bytes, %v", name, len(got), err)
			}
		}
	}
}

// Attack: a nonce used twice under one key gives away both plaintexts
// (CWE-323).
func TestSeal_NonceIsFreshPerCall(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	nonces, ciphertexts := map[string]bool{}, map[string]bool{}
	for range 1000 {
		s := mustSeal(t, r, "app.x", []byte("owner"), []byte("hello"))
		nonces[string(s[4:28])] = true
		ciphertexts[string(s[28:])] = true
	}
	if len(nonces) != 1000 || len(ciphertexts) != 1000 {
		t.Errorf("1000 seals gave %d nonces and %d ciphertexts", len(nonces), len(ciphertexts))
	}
}

// Attack: a value sealed for no owner can be moved to any row (CWE-345).
func TestSeal_EmptyAADRefused(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	for name, aad := range map[string][]byte{"nil": nil, "empty": {}} {
		if s, err := r.Seal("totp.secret", aad, []byte("hello")); s != nil || err == nil {
			t.Errorf("%s: Seal = %x, %v", name, s, err)
		}
		got, err := r.Open("totp.secret", aad, unhex(t, sealedVector))
		wantRefused(t, name, got, err)
	}
}

// Attack: move a sealed value to another use, another owner's row or another
// deployment (CWE-345).
func TestOpen_WrongPurposeOwnerOrKey(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	s := mustSeal(t, r, "totp.secret", []byte("owner"), []byte("hello"))
	for name, tt := range map[string]struct {
		ring    *keyring.Ring
		purpose keyring.Purpose
		aad     string
	}{
		"another purpose":                {r, "session.attrs", "owner"},
		"another owner":                  {r, "totp.secret", "Owner"},
		"an owner one byte shorter":      {r, "totp.secret", "owne"},
		"an owner one byte longer":       {r, "totp.secret", "owner2"},
		"a ring without the key":         {mustRing(t, key("k2", 40, keyring.Active)), "totp.secret", "owner"},
		"another secret under this id":   {mustRing(t, key("k1", 40, keyring.Active)), "totp.secret", "owner"},
		"this secret under another case": {mustRing(t, key("K1", 0, keyring.Active)), "totp.secret", "owner"},
	} {
		got, err := tt.ring.Open(tt.purpose, []byte(tt.aad), s)
		wantRefused(t, name, got, err)
	}
	if got, err := r.Open("totp.secret", []byte("owner"), s); err != nil || string(got) != "hello" {
		t.Errorf("the right purpose, owner and key: Open = %q, %v", got, err)
	}
}

// Attack: change or cut a stored value (CWE-354).
func TestOpen_EveryBitFlipAndTruncation(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active), key("k3", 40, keyring.VerifyOnly))
	aad := []byte("owner")
	for name, plaintext := range map[string][]byte{"hello": []byte("hello"), "empty": nil} {
		s := mustSeal(t, r, "totp.secret", aad, plaintext)
		for bit, flipped := range flips(s) {
			got, err := r.Open("totp.secret", aad, flipped)
			wantRefused(t, fmt.Sprintf("%s: bit %d flipped", name, bit), got, err)
		}
		for n := range len(s) {
			got, err := r.Open("totp.secret", aad, s[:n])
			wantRefused(t, fmt.Sprintf("%s: cut to %d bytes", name, n), got, err)
		}
		got, err := r.Open("totp.secret", aad, append(bytes.Clone(s), 0))
		wantRefused(t, name+": one byte more", got, err)
	}
}

// Attack: relabel a value with the id of another key (CWE-345).
func TestOpen_KeyIDSwapRefused(t *testing.T) {
	t.Parallel()

	aad := []byte("owner")
	relabel := func(s keyring.Sealed) keyring.Sealed {
		swapped := bytes.Clone(s)
		copy(swapped[2:4], "k2")
		return swapped
	}
	both := mustRing(t, key("k1", 0, keyring.Active), key("k2", 40, keyring.VerifyOnly))
	got, err := both.Open("totp.secret", aad, relabel(mustSeal(t, both, "totp.secret", aad, []byte("hello"))))
	wantRefused(t, "two keys in one ring", got, err)

	// Both rings derive the same subkey, so only the authenticated id refuses.
	first, second := mustRing(t, key("k1", 0, keyring.Active)), mustRing(t, key("k2", 0, keyring.Active))
	got, err = second.Open("totp.secret", aad, relabel(mustSeal(t, first, "totp.secret", aad, []byte("hello"))))
	wantRefused(t, "one secret under two ids", got, err)
}

func TestSealedParser_RefusesMalformed(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	body := unhex(t, sealedVector)[4:]
	rows := malformedHeaders(body)
	for _, n := range []int{0, 1, 23, 24, 39} {
		rows[fmt.Sprintf("body of %d bytes", n)] = rawValue("k1", body[:n])
	}
	for name, b := range rows {
		if id, ok := keyring.Sealed(b).KeyID(); ok || id != "" {
			t.Errorf("%s: KeyID() = %q, %v", name, id, ok)
		}
		got, err := r.Open("totp.secret", []byte("owner"), b)
		wantRefused(t, name, got, err)
	}
	if id, ok := keyring.Sealed(rawValue("k1", body[:40])).KeyID(); !ok || id != "k1" {
		t.Errorf("body of 40 bytes: KeyID() = %q, %v", id, ok)
	}
}

func TestOpen_LeavesInputUnchanged(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	shared := []byte("ownerhello and spare room for a nonce, a tag and more")
	before := bytes.Clone(shared)
	aad, plaintext := shared[:5], shared[5:10]
	s := mustSeal(t, r, "totp.secret", aad, plaintext)
	if !bytes.Equal(shared, before) {
		t.Fatalf("Seal changed its input to %q", shared)
	}

	row := append(bytes.Clone(s), aad...)
	stored := bytes.Clone(row)
	got, err := r.Open("totp.secret", row[len(s):], row[:len(s)])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(row, stored) {
		t.Errorf("Open changed its input to %x", row)
	}
	clear(row)
	if string(got) != "hello" {
		t.Errorf("the plaintext shares memory with the sealed value: %q", got)
	}
}
