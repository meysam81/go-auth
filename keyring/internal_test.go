package keyring

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"
)

// testKey is the key of the published known answers.
func testKey() *masterKey {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	return &masterKey{id: "k1", active: true, secret: secret}
}

// Attack: use a MAC key as an encryption key, or one purpose's key for another.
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
