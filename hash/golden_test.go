package hash_test

import (
	"encoding/base64"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

func realPolicy(tb testing.TB, edits ...func(*hash.Config)) *hash.Policy {
	tb.Helper()
	p, err := hash.New(validConfig(edits...))
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

// requireGolden fails unless g matches its password and refuses another of the
// same length.
func requireGolden(t *testing.T, p *hash.Policy, g hash.Golden) {
	t.Helper()
	if _, err := p.Verify(t.Context(), []byte(g.Input), g.Encoded); err != nil {
		t.Errorf("%s: Verify of the right password: %v", g.Name, err)
	}
	wrong := []byte(g.Input)
	wrong[len(wrong)-1] ^= 1
	res, err := p.Verify(t.Context(), wrong, g.Encoded)
	requireOnly(t, g.Name+" with a wrong password", err, hash.ErrMismatch)
	if res != (hash.Result{}) {
		t.Errorf("%s: a mismatch returned %+v", g.Name, res)
	}
}

func requireGoldens(t *testing.T, bcrypt bool) {
	t.Helper()
	p := cheapPolicy(t, func(c *hash.Config) { c.MaxStoredMemoryKiB = 19456 })
	ran := 0
	for _, g := range hash.Goldens {
		if g.Bcrypt == bcrypt {
			requireGolden(t, p, g)
			ran++
		}
	}
	if ran == 0 {
		t.Error("no golden ran")
	}
}

func TestGolden_Argon2id(t *testing.T) {
	t.Parallel()
	requireGoldens(t, false)
}

func TestGolden_Bcrypt(t *testing.T) {
	t.Parallel()
	requireGoldens(t, true)
}

func TestGolden_RecommendedParams(t *testing.T) {
	t.Parallel()
	p := realPolicy(t)
	res, err := p.Verify(t.Context(), []byte("password"), hash.GoldenRecommended)
	if err != nil || res != (hash.Result{}) {
		t.Fatalf("Verify = %+v, %v, want a match without a rehash", res, err)
	}
	encoded, err := p.Hash(t.Context(), proposed("password", 8))
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := fields(t, hash.GoldenRecommended)
	if got, salt, tag := fields(t, encoded); got != want || len(salt) != 16 || len(tag) != 32 {
		t.Errorf("Hash wrote %s, want %s", got, want)
	}
}

// The published vectors of RFC 9106, section 5. All three are made with a secret value K
// and associated data X. The package has neither: a stored string of this format has no
// place for them, and golang.org/x/crypto, whose own tests hold the three, exports no
// function that takes them. So the vectors are refused by design, and none may match for
// the message alone. TestGolden_Argon2id holds the answer for the same P and S without
// K and X, from an implementation that gives these three.
func TestVector_RFC9106(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	const at = "m=32,t=3,p=4"
	k, x := base64.RawStdEncoding.EncodeToString(hash.RFC9106K), base64.RawStdEncoding.EncodeToString(hash.RFC9106X)
	of := func(algorithm, params string, tag []byte) string {
		return "$" + algorithm + "$v=19$" + params + "$" + base64.RawStdEncoding.EncodeToString(hash.RFC9106S) + "$" + base64.RawStdEncoding.EncodeToString(tag)
	}
	readable := of("argon2id", at, hash.RFC9106Argon2id)
	if err := p.ValidateImported(readable); err != nil {
		t.Errorf("section 5.3 without K and X: %v, want a string that can be read", err)
	}
	for name, encoded := range map[string]string{
		"section 5.1, Argon2d": of("argon2d", at, hash.RFC9106Argon2d),
		"section 5.2, Argon2i": of("argon2i", at, hash.RFC9106Argon2i),
		"section 5.3, X named": of("argon2id", at+",data="+x, hash.RFC9106Argon2id),
		"section 5.3, both":    of("argon2id", at+",keyid="+k+",data="+x, hash.RFC9106Argon2id),
		"section 5.3":          readable,
	} {
		if encoded != readable {
			requireOnly(t, name+": ValidateImported", p.ValidateImported(encoded), hash.ErrUnsupported)
		}
		res, err := p.Verify(t.Context(), hash.RFC9106P, encoded)
		requireOnly(t, name+": Verify", err, hash.ErrMismatch)
		if res != (hash.Result{}) {
			t.Errorf("%s: a mismatch returned %+v", name, res)
		}
	}
}
