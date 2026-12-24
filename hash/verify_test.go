//nolint:misspell // Equalise is the published name of a method
package hash_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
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

func verify(t *testing.T, p *hash.Policy, password, encoded string) (hash.Result, error) {
	t.Helper()
	return p.Verify(t.Context(), []byte(password), encoded)
}

// requireRehash fails unless password matches encoded with a rehash, whose string
// is what Hash writes and matches without another.
func requireRehash(t *testing.T, what string, p *hash.Policy, password, encoded string) {
	t.Helper()
	res, err := verify(t, p, password, encoded)
	if err != nil || !res.NeedsRehash || res.NewEncoded == "" {
		t.Errorf("%s: Verify = %+v, %v, want a match with a rehash", what, res, err)
		return
	}
	requireCurrent(t, what, res.NewEncoded)
	if again, err := verify(t, p, password, res.NewEncoded); err != nil || again != (hash.Result{}) {
		t.Errorf("%s: Verify of NewEncoded = %+v, %v, want a match without a rehash", what, again, err)
	}
	if _, err := verify(t, p, password+"x", res.NewEncoded); !errors.Is(err, hash.ErrMismatch) {
		t.Errorf("%s: NewEncoded and another password: %v", what, err)
	}
}

func requireMismatch(t *testing.T, what string, p *hash.Policy, password, encoded string) {
	t.Helper()
	res, err := verify(t, p, password, encoded)
	requireOnly(t, what, err, hash.ErrMismatch)
	if res != (hash.Result{}) {
		t.Errorf("%s: a mismatch returned %+v", what, res)
	}
}

func TestRehashIsReportedNotPerformed(t *testing.T) {
	t.Parallel()
	const password = "a fine password"
	p := cheapPolicy(t)
	for name, encoded := range map[string]string{
		"m lower":         hash.MadeString(p, password, set(32, 1, 1), 16, 32),
		"m higher":        hash.MadeString(p, password, set(128, 1, 1), 16, 32),
		"t higher":        hash.MadeString(p, password, set(64, 2, 1), 16, 32),
		"p higher":        hash.MadeString(p, password, set(64, 1, 2), 16, 32),
		"salt of 8":       hash.MadeString(p, password, set(64, 1, 1), 8, 32),
		"salt of 64":      hash.MadeString(p, password, set(64, 1, 1), 64, 32),
		"tag of 16":       hash.MadeString(p, password, set(64, 1, 1), 16, 16),
		"tag of 64":       hash.MadeString(p, password, set(64, 1, 1), 16, 64),
		"a listed set":    hash.MadeString(p, password, set(8, 1, 1), 16, 32),
		"the other, long": hash.MadeString(p, password, set(256, 2, 1), 64, 64),
	} {
		requireRehash(t, name, p, password, encoded)
		requireMismatch(t, name+", wrong password", p, password+"x", encoded)
	}
	requireRehash(t, "bcrypt", p, "password", hash.GoldenBcrypt4)
	requireRehash(t, "bcrypt at another cost", p, "password", hash.GoldenBcrypt5)
	requireMismatch(t, "bcrypt, wrong password", p, "passwore", hash.GoldenBcrypt4)

	// t and p lower than Params.
	higher := cheapPolicy(t, func(c *hash.Config) { c.Params = set(64, 2, 2) })
	for name, encoded := range map[string]string{
		"t lower": hash.MadeString(p, password, set(64, 1, 2), 16, 32),
		"p lower": hash.MadeString(p, password, set(64, 2, 1), 16, 32),
	} {
		res, err := verify(t, higher, password, encoded)
		if prefix, _, _ := fields(t, res.NewEncoded); err != nil || !res.NeedsRehash || prefix != "$argon2id$v=19$m=64,t=2,p=2" {
			t.Errorf("%s: Verify = %+v, %v", name, res, err)
		}
	}
	if res, err := verify(t, p, password, mustHash(t, p, password)); err != nil || res != (hash.Result{}) {
		t.Errorf("a current string: Verify = %+v, %v, want the zero Result", res, err)
	}
}

func TestTamperedStringRefuses(t *testing.T) {
	t.Parallel()
	const password = "a fine password"
	p := cheapPolicy(t)
	encoded := mustHash(t, p, password)
	prefix, salt, tag := fields(t, encoded)
	build := func(salt, tag []byte) string {
		return prefix + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(tag)
	}
	flip := func(b []byte, at int) []byte {
		b = slices.Clone(b)
		b[at] ^= 1
		return b
	}
	for name, s := range map[string]string{
		"first tag byte":    build(salt, flip(tag, 0)),
		"middle tag byte":   build(salt, flip(tag, 16)),
		"last tag byte":     build(salt, flip(tag, 31)),
		"salt":              build(flip(salt, 0), tag),
		"tag cut to 16":     build(salt, tag[:16]),
		"tag one longer":    build(salt, append(slices.Clone(tag), 0)),
		"tag of zero bytes": build(salt, make([]byte, 32)),
	} {
		requireMismatch(t, name, p, password, s)
	}
	if _, err := verify(t, p, password, build(salt, tag)); err != nil {
		t.Errorf("the string built again: %v", err)
	}
}

// CWE-204: the refusals differ in their text, which is for logs, and in nothing
// a caller can branch on.
func TestRefusalsAreOneSentinel(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	for name, tc := range map[string]struct{ password, encoded string }{
		"wrong password":        {"passwore", hash.GoldenCurrent},
		"wrong on bcrypt":       {"passwore", hash.GoldenBcrypt4},
		"empty password":        {"", hash.GoldenCurrent},
		"over-long password":    {strings.Repeat("a", 257), hash.GoldenCurrent},
		"unreadable string":     {"password", "unreadable"},
		"no string":             {"password", ""},
		"repeated, bcrypt":      {"password\x00password", hash.GoldenBcrypt4},
		"over 72 bytes, bcrypt": {hash.LongPassword[:73], hash.GoldenBcrypt72},
	} {
		requireMismatch(t, name, p, tc.password, tc.encoded)
	}
	for _, password := range []string{"password", "", strings.Repeat("a", 257)} {
		requireOnly(t, "Equalise", p.Equalise(t.Context(), []byte(password)), hash.ErrMismatch)
	}
}

func TestVerifyNeverAppliesCheck(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, blocking("abc"))
	requireRehash(t, "a 3-character password on the list", p, "abc", hash.MadeString(p, "abc", set(8, 1, 1), 16, 32))
}

func TestVerifyNeverAsksBlocklist(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, func(c *hash.Config) {
		c.Blocklist = listFunc(func(context.Context, []byte, []string) (bool, error) {
			t.Error("the blocklist was asked at sign-in")
			return true, nil
		})
	})
	for _, encoded := range []string{hash.GoldenCurrent, hash.GoldenListed0, hash.GoldenBcrypt4} {
		if _, err := verify(t, p, "password", encoded); err != nil {
			t.Error(err)
		}
	}
	requireMismatch(t, "a wrong password", p, "passwore", hash.GoldenCurrent)
	requireOnly(t, "Equalise", p.Equalise(t.Context(), []byte("password")), hash.ErrMismatch)
}

// Attack: a password of 73 bytes or more signs in with its first 72 (the class
// of CVE-2025-22228).
func TestOverLongInputNeverMatchesBcrypt(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	requireRehash(t, "the 72 bytes", p, hash.LongPassword[:72], hash.GoldenBcrypt72)
	requireMismatch(t, "73 bytes", p, hash.LongPassword[:73], hash.GoldenBcrypt72)
	requireMismatch(t, "80 bytes", p, hash.LongPassword, hash.GoldenBcrypt72)
}

// Attack: bcrypt repeats its key with a NUL between, so the password, a NUL and
// the password again gives the same key. A rehash from those bytes would replace
// the password by one its holder chose, without any proof but the old one. The
// repeated form is refused, and a password that really holds a NUL stays bcrypt.
func TestNULInputNeverRewritesAPassword(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	requireMismatch(t, "password, NUL, password", p, "password\x00password", hash.GoldenBcrypt4)
	requireMismatch(t, "71 bytes and a NUL", p, hash.LongPassword[:71]+"\x00", hash.GoldenBcrypt71)
	for password, encoded := range map[string]string{"a\x00b": hash.GoldenBcryptNUL, "\x00a": hash.GoldenBcryptNULFirst} {
		if res, err := verify(t, p, password, encoded); err != nil || res != (hash.Result{}) {
			t.Errorf("%q on its own string: Verify = %+v, %v, want a match without a rehash", password, res, err)
		}
	}
}

// Attack: a writer that hashed an empty field left a bcrypt string of the empty
// password, and bcrypt gives input of NUL bytes alone the same key. One NUL byte
// must not sign in where the empty password does not (CWE-287, CWE-158).
func TestOnlyNULInputNeverMatchesBcrypt(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	for _, n := range []int{1, 2, 71, 72} {
		requireMismatch(t, "NUL bytes on the string of nothing", p, strings.Repeat("\x00", n), hash.GoldenBcryptEmpty)
	}
}

func TestNULInputOnArgon2idIsItsOwnPassword(t *testing.T) {
	t.Parallel()
	const repeated = "password\x00password"
	p := cheapPolicy(t)
	requireMismatch(t, "on the string of the single one", p, repeated, hash.GoldenListed0)
	requireRehash(t, "on its own string", p, repeated, hash.MadeString(p, repeated, set(8, 1, 1), 16, 32))
}

// Error text goes to logs (CWE-532).
func TestErrorsCarryNoSecret(t *testing.T) {
	t.Parallel()
	password := base64.RawURLEncoding.EncodeToString(hash.Random(24))
	p := cheapPolicy(t, blocking(password))
	made := hash.MadeString(p, password, set(128, 1, 1), 16, 32)
	parts := strings.Split(made, "$")
	unreadable := made + "$" + parts[4]
	long := password + strings.Repeat("a", 230)
	secrets := []string{password, made, parts[4], parts[5], parts[3], hash.GoldenBcrypt4, hash.GoldenBcrypt4[7:29], hash.GoldenBcrypt4[29:]}
	errs := map[string]error{
		"Equalise":                p.Equalise(t.Context(), []byte(password)),
		"Equalise, too long":      p.Equalise(t.Context(), []byte(long)),
		"ValidateImported":        p.ValidateImported(unreadable),
		"ValidateImported, plain": p.ValidateImported(password),
		"Check, listed":           p.Check(t.Context(), newPassword(password, 8)),
		"Check, short":            p.Check(t.Context(), newPassword(password, 200)),
		"Check, NUL":              p.Check(t.Context(), newPassword(password+"\x00", 8)),
		"Check, long":             p.Check(t.Context(), newPassword(long, 8)),
		"Check, MinRunes":         p.Check(t.Context(), newPassword(password, 7)),
	}
	_, errs["Hash"] = p.Hash(t.Context(), newPassword(password, 8))
	for name, tc := range map[string]struct{ password, encoded string }{
		"Verify, wrong":           {password + "x", made},
		"Verify, unreadable":      {password, unreadable},
		"Verify, no string":       {password, ""},
		"Verify, plain text":      {password, password},
		"Verify, bcrypt":          {password, hash.GoldenBcrypt4},
		"Verify, long and bcrypt": {password + strings.Repeat("a", 60), hash.GoldenBcrypt4},
		"Verify, too long":        {long, made},
	} {
		_, errs[name] = verify(t, p, tc.password, tc.encoded)
	}
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, verb := range []string{"%v", "%+v", "%q", "%#v"} {
			text := fmt.Sprintf(verb, err)
			for i, secret := range secrets {
				if strings.Contains(text, secret) {
					t.Errorf("%s: %s holds secret %d: %s", name, verb, i, text)
				}
			}
		}
	}
}

// The order of a change of parameters, or of MaxBytes, in two releases: every
// instance reads what the other release writes.
func TestParameterChangeInTwoReleases(t *testing.T) {
	t.Parallel()
	before := cheapPolicy(t, func(c *hash.Config) { c.MaxStoredMemoryKiB, c.Other = 64, hash.NoOtherParams() })
	raised := cheapPolicy(t, func(c *hash.Config) {
		c.MaxStoredMemoryKiB, c.Other, c.MaxBytes = 128, hash.NoOtherParams(), 512
	})
	changed := cheapPolicy(t, func(c *hash.Config) {
		c.Params, c.MaxStoredMemoryKiB, c.MaxBytes = set(128, 1, 1), 128, 512
		c.Other = hash.StoredAlso(set(64, 1, 1))
	})
	const password = "a fine password"
	long := strings.Repeat("a", 400)

	for name, pw := range map[string]string{"short": password, "long": long} {
		if res, err := verify(t, raised, pw, mustHash(t, changed, pw)); err != nil || !res.NeedsRehash {
			t.Errorf("%s: the first release reads the second: %+v, %v", name, res, err)
		}
	}
	res, err := verify(t, changed, password, mustHash(t, before, password))
	if prefix, _, _ := fields(t, res.NewEncoded); err != nil || prefix != "$argon2id$v=19$m=128,t=1,p=1" {
		t.Errorf("the second release reads the old string: %+v, %v", res, err)
	}
	requireMismatch(t, "a string above the old ceiling", before, password, mustHash(t, changed, password))
	requireMismatch(t, "a password above the old MaxBytes", before, long, mustHash(t, raised, long))
}

func TestPolicy_ConcurrentUse(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			ctx := t.Context()
			encoded, err := p.Hash(ctx, newPassword("a fine password", 8))
			if err != nil {
				t.Error(err)
			}
			if res, err := p.Verify(ctx, []byte("a fine password"), encoded); err != nil || res != (hash.Result{}) {
				t.Errorf("Verify = %+v, %v", res, err)
			}
			if res, err := p.Verify(ctx, []byte("password"), hash.GoldenBcrypt4); err != nil || !res.NeedsRehash {
				t.Errorf("Verify of bcrypt = %+v, %v", res, err)
			}
			if _, err := p.Verify(ctx, []byte("passwore"), hash.GoldenListed1); !errors.Is(err, hash.ErrMismatch) {
				t.Errorf("Verify of a wrong password: %v", err)
			}
			if err := p.Equalise(ctx, []byte("password")); !errors.Is(err, hash.ErrMismatch) {
				t.Errorf("Equalise: %v", err)
			}
			if err := p.ValidateImported(encoded); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}
