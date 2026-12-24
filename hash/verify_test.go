package hash_test

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

// fields returns the prefix up to the salt, the salt and the tag of an argon2id string.
func fields(t *testing.T, encoded string) (prefix string, salt, tag []byte) {
	t.Helper()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		t.Fatalf("a string of %d fields, want 6", len(parts))
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[4])
	tag, tagErr := base64.RawStdEncoding.DecodeString(parts[5])
	if err := errors.Join(saltErr, tagErr); err != nil {
		t.Fatal(err)
	}
	return strings.Join(parts[:4], "$"), salt, tag
}

func mustHash(t *testing.T, p *hash.Policy, password string) string {
	t.Helper()
	encoded, err := p.Hash(t.Context(), newPassword(password, 8))
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// requireCurrent fails unless encoded is what Hash writes under NewCheap.
func requireCurrent(t *testing.T, what, encoded string) {
	t.Helper()
	prefix, salt, tag := fields(t, encoded)
	if prefix != "$argon2id$v=19$m=64,t=1,p=1" || len(salt) != 16 || len(tag) != 32 {
		t.Errorf("%s: %s with a salt of %d and a tag of %d bytes", what, prefix, len(salt), len(tag))
	}
}

func TestHashFormatIsExact(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	encoded := mustHash(t, p, "a fine password")
	requireCurrent(t, "Hash", encoded)
	if err := p.ValidateImported(encoded); err != nil {
		t.Errorf("ValidateImported: %v", err)
	}
}

func TestHashSaltIsFresh(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	seen := map[string]bool{}
	for range 100 {
		_, salt, _ := fields(t, mustHash(t, p, "a fine password"))
		seen[string(salt)] = true
	}
	if len(seen) != 100 {
		t.Errorf("%d salts in 100 strings of one password", len(seen))
	}
}

func TestHashRunsCheckFirst(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, blocking("listed password"))
	runs := recorded(p)
	for password, reason := range map[string]hash.Rejection{
		"short": hash.TooShort, "with a \x00 byte": hash.ContainsNUL, strings.Repeat("a", 257): hash.TooLong, "listed password": hash.Blocklisted,
	} {
		encoded, err := p.Hash(t.Context(), newPassword(password, 8))
		rejected, ok := errors.AsType[*hash.RejectedError](err)
		if encoded != "" || !ok || rejected.Reason != reason || len(runs()) != 0 {
			t.Errorf("Hash(%q) = %q, %v; want reason %d and no run", password, encoded, err, reason)
		}
	}
	mustHash(t, p, "a fine password")
	if got, want := runs(), []hash.Run{hash.ArgonRun(hash.CheapParams, 15)}; !slices.Equal(got, want) {
		t.Errorf("Hash ran %+v, want %+v", got, want)
	}
}
