package hash_test

import (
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
	if _, err := p.Verify(t.Context(), []byte(g.Password), g.Encoded); err != nil {
		t.Errorf("%s: Verify of the right password: %v", g.Name, err)
	}
	wrong := []byte(g.Password)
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
	encoded, err := p.Hash(t.Context(), newPassword("password", 8))
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := fields(t, hash.GoldenRecommended)
	if got, salt, tag := fields(t, encoded); got != want || len(salt) != 16 || len(tag) != 32 {
		t.Errorf("Hash wrote %s, want %s", got, want)
	}
}
