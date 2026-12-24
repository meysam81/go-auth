package keyring

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

// InvalidPurposes returns purposes outside the grammar. It is exported for the
// tests of package keyring_test.
func InvalidPurposes() []Purpose {
	return []Purpose{
		"", Purpose(strings.Repeat("a", 65)), "A", "Session.token", "aB", "1a", ".a", "-a", "_a", "a/b", "a b", "a\n",
		"a\x00", "a\x80", "\u00e9", "a:", "a`", "a{", "a,", "a@", "a[",
	}
}

// SealWithNonce seals under a fixed nonce, so that every process of a fuzz run
// has the same seeds. It is exported for the tests of package keyring_test.
func SealWithNonce(id string, secret, nonce []byte, p Purpose, aad, plaintext []byte) (Sealed, error) {
	k := &masterKey{id: id, secret: secret}
	return k.seal(bytes.NewReader(nonce), p, aad, plaintext)
}

// testKey is the key of the published known answers.
func testKey() *masterKey {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	return &masterKey{id: "k1", active: true, secret: secret}
}

// Attack: use a MAC key as an encryption key, or one purpose's key for another
// (RFC 5869 section 3.2).
func TestSubkey_KindsAndPurposesDiffer(t *testing.T) {
	t.Parallel()

	k := testKey()
	seen := map[string]string{}
	for _, kind := range []string{"mac", "seal"} {
		for _, p := range []Purpose{"totp.secret", "session.token", "a"} {
			got, err := k.subkey(kind, p)
			if err != nil {
				t.Fatal(err)
			}
			info := "go-auth/keyring/v1/" + kind + "/" + string(p)
			want, err := hkdf.Key(sha256.New, k.secret, nil, info, 32)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s: subkey %x, want %x", info, got, want)
			}
			if earlier, ok := seen[string(got)]; ok {
				t.Errorf("%s and %s share a subkey", earlier, info)
			}
			seen[string(got)] = info
		}
	}
}

// The vector also pins the associated data: purpose, key id and owner, in that
// order.
func TestSeal_KnownAnswer(t *testing.T) {
	t.Parallel()

	const want = "01026b31" + "404142434445464748494a4b4c4d4e4f5051525354555657" + "8c994efd0b9c8cfd0b01227b62ecc1f7a976068717"
	nonce := make([]byte, 24)
	for i := range nonce {
		nonce[i] = 0x40 + byte(i)
	}
	got, err := testKey().seal(bytes.NewReader(nonce), "totp.secret", []byte("owner"), []byte("hello"))
	if err != nil || hex.EncodeToString(got) != want {
		t.Errorf("seal = %x, %v, want %s", got, err, want)
	}
}

// Attack: starve the random source so that a value is sealed under a short or
// constant nonce (CWE-330).
func TestSeal_RandomFailureReturnsNothing(t *testing.T) {
	t.Parallel()

	k := testKey()
	broken := errors.New("no randomness")
	if got, err := k.seal(iotest.ErrReader(broken), "totp.secret", []byte("owner"), []byte("hello")); got != nil || !errors.Is(err, broken) {
		t.Errorf("a failing source: seal = %x, %v", got, err)
	}
	if got, err := k.seal(bytes.NewReader(make([]byte, 23)), "totp.secret", []byte("owner"), []byte("hello")); got != nil || err == nil {
		t.Errorf("23 random bytes: seal = %x, %v", got, err)
	}
}

// Attack: open a value that was sealed for no owner, or under a purpose outside
// the grammar. Both values are authentic, so only the check refuses them
// (CWE-345).
func TestOpen_AuthenticValueWithoutOwnerOrPurposeRefused(t *testing.T) {
	t.Parallel()

	r, err := New(Key{ID: "k1", Secret: NewSecret(string(testKey().secret)), State: Active})
	if err != nil {
		t.Fatal(err)
	}
	refused := func(p Purpose, aad []byte) {
		s, err := testKey().seal(rand.Reader, p, aad, []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		_, body, ok := s.split()
		if !ok {
			t.Fatalf("purpose %q: the sealed value is malformed", p)
		}
		if got, err := testKey().open(p, aad, body); err != nil || string(got) != "hello" {
			t.Fatalf("purpose %q, owner %q: the value is not authentic: %q, %v", p, aad, got, err)
		}
		if got, err := r.Open(p, aad, s); got != nil || !errors.Is(err, ErrOpen) || err.Error() != ErrOpen.Error() {
			t.Errorf("purpose %q, owner %q: Open = %q, %v", p, aad, got, err)
		}
	}
	refused("totp.secret", nil)
	refused("totp.secret", []byte{})
	for _, p := range InvalidPurposes() {
		refused(p, []byte("owner"))
	}
}
