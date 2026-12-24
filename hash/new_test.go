//nolint:misspell // Equalise is the published name of a method
package hash_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

// sentinels are the errors a caller tells refusals apart by.
var sentinels = []error{hash.ErrMismatch, hash.ErrRejected, hash.ErrUnsupported}

// requireOnly fails unless err matches want and no other sentinel. A nil want
// is an error that matches none.
func requireOnly(t *testing.T, what string, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error, want %v", what, want)
	}
	for _, s := range sentinels {
		if errors.Is(err, s) != (want != nil && s.Error() == want.Error()) {
			t.Fatalf("%s: error = %v, want one that matches %v alone", what, err, want)
		}
	}
}

// validConfig returns a configuration New accepts, each edit applied.
func validConfig(edits ...func(*hash.Config)) hash.Config {
	cfg := hash.Config{
		Params:             hash.RecommendedArgon2id(),
		MaxStoredMemoryKiB: 65536,
		Bcrypt:             hash.ImportBcrypt(4),
		Other:              hash.NoOtherParams(),
		Blocklist:          hash.NoBlocklist(),
		MaxBytes:           256,
		Concurrency:        2,
	}
	for _, edit := range edits {
		edit(&cfg)
	}
	return cfg
}

func TestRecommendedArgon2id(t *testing.T) {
	t.Parallel()
	if got, want := hash.RecommendedArgon2id(), (hash.Argon2id{MemoryKiB: 19456, Time: 2, Threads: 1}); got != want {
		t.Fatalf("RecommendedArgon2id() = %+v, want %+v", got, want)
	}
}

func set(m, t uint32, p uint8) hash.Argon2id { return hash.Argon2id{MemoryKiB: m, Time: t, Threads: p} }

func TestNew_AcceptsBounds(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*hash.Config){
		"nothing edited":          func(*hash.Config) {},
		"MemoryKiB highest":       func(c *hash.Config) { c.Params.MemoryKiB, c.MaxStoredMemoryKiB = 1048576, 1048576 },
		"Time highest":            func(c *hash.Config) { c.Params.Time = 10 },
		"Threads highest":         func(c *hash.Config) { c.Params.Threads = 16 },
		"ceiling at Params":       func(c *hash.Config) { c.MaxStoredMemoryKiB = c.Params.MemoryKiB },
		"ceiling highest":         func(c *hash.Config) { c.MaxStoredMemoryKiB = 1048576 },
		"dummyCost highest":       func(c *hash.Config) { c.Bcrypt = hash.ImportBcrypt(15) },
		"no bcrypt":               func(c *hash.Config) { c.Bcrypt = hash.NoBcrypt() },
		"one set at m = 8p":       func(c *hash.Config) { c.Other = hash.StoredAlso(set(8, 1, 1)) },
		"sets at the other bound": func(c *hash.Config) { c.Other = hash.StoredAlso(set(128, 10, 16), set(65536, 1, 1), set(8, 2, 1)) },
		"MaxBytes highest":        func(c *hash.Config) { c.MaxBytes = 4096 },
		"Concurrency lowest":      func(c *hash.Config) { c.Concurrency = 1 },
	} {
		if p, err := hash.New(validConfig(edit)); err != nil || p == nil {
			t.Errorf("%s: New = %v, %v, want a policy", name, p, err)
		}
	}
}

type listFunc func(ctx context.Context, password []byte, words []string) (bool, error)

func (f listFunc) Blocked(ctx context.Context, password []byte, words []string) (bool, error) {
	return f(ctx, password, words)
}

type listPointer struct{ words []string }

func (l *listPointer) Blocked(_ context.Context, password []byte, _ []string) (bool, error) {
	return slices.Contains(l.words, string(password)), nil
}

type listMap map[string]bool

func (l listMap) Blocked(_ context.Context, password []byte, _ []string) (bool, error) {
	return l[string(password)], nil
}

// requireConfigError fails unless New refuses cfg with a plain error that names field.
func requireConfigError(t *testing.T, name, field string, cfg hash.Config) {
	t.Helper()
	p, err := hash.New(cfg)
	if p != nil {
		t.Errorf("%s: New returned a policy", name)
	}
	requireOnly(t, name, err, nil)
	if !strings.Contains(err.Error(), field) {
		t.Errorf("%s: error %q does not name %s", name, err, field)
	}
}

func TestNew_Refusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, field string
		edit        func(*hash.Config)
	}{
		{"MemoryKiB 0", "Params.MemoryKiB", func(c *hash.Config) { c.Params.MemoryKiB = 0 }},
		{"MemoryKiB 19455", "Params.MemoryKiB", func(c *hash.Config) { c.Params.MemoryKiB = 19455 }},
		{"MemoryKiB 1048577", "Params.MemoryKiB", func(c *hash.Config) { c.Params.MemoryKiB = 1048577 }},
		{"Time 0", "Params.Time", func(c *hash.Config) { c.Params.Time = 0 }},
		{"Time 1", "Params.Time", func(c *hash.Config) { c.Params.Time = 1 }},
		{"Time 11", "Params.Time", func(c *hash.Config) { c.Params.Time = 11 }},
		{"Threads 0", "Params.Threads", func(c *hash.Config) { c.Params.Threads = 0 }},
		{"Threads 17", "Params.Threads", func(c *hash.Config) { c.Params.Threads = 17 }},
		{"ceiling 0", "MaxStoredMemoryKiB", func(c *hash.Config) { c.MaxStoredMemoryKiB = 0 }},
		{"ceiling below Params", "MaxStoredMemoryKiB", func(c *hash.Config) { c.MaxStoredMemoryKiB = c.Params.MemoryKiB - 1 }},
		{"ceiling 1048577", "MaxStoredMemoryKiB", func(c *hash.Config) { c.MaxStoredMemoryKiB = 1048577 }},
		{"zero BcryptImport", "Bcrypt", func(c *hash.Config) { c.Bcrypt = hash.BcryptImport{} }},
		{"dummyCost -1", "Bcrypt", func(c *hash.Config) { c.Bcrypt = hash.ImportBcrypt(-1) }},
		{"dummyCost 0", "Bcrypt", func(c *hash.Config) { c.Bcrypt = hash.ImportBcrypt(0) }},
		{"dummyCost 3", "Bcrypt", func(c *hash.Config) { c.Bcrypt = hash.ImportBcrypt(3) }},
		{"dummyCost 16", "Bcrypt", func(c *hash.Config) { c.Bcrypt = hash.ImportBcrypt(16) }},
		{"zero OtherParams", "Other", func(c *hash.Config) { c.Other = hash.OtherParams{} }},
		{"nil Blocklist", "Blocklist", func(c *hash.Config) { c.Blocklist = nil }},
		{"nil pointer Blocklist", "Blocklist", func(c *hash.Config) { c.Blocklist = (*listPointer)(nil) }},
		{"nil map Blocklist", "Blocklist", func(c *hash.Config) { c.Blocklist = listMap(nil) }},
		{"nil func Blocklist", "Blocklist", func(c *hash.Config) { c.Blocklist = listFunc(nil) }},
		{"MaxBytes 0", "MaxBytes", func(c *hash.Config) { c.MaxBytes = 0 }},
		{"MaxBytes 255", "MaxBytes", func(c *hash.Config) { c.MaxBytes = 255 }},
		{"MaxBytes 4097", "MaxBytes", func(c *hash.Config) { c.MaxBytes = 4097 }},
		{"Concurrency 0", "Concurrency", func(c *hash.Config) { c.Concurrency = 0 }},
		{"Concurrency -1", "Concurrency", func(c *hash.Config) { c.Concurrency = -1 }},
		{"zero Config", "Params.MemoryKiB", func(c *hash.Config) { *c = hash.Config{} }},
	} {
		requireConfigError(t, tc.name, tc.field, validConfig(tc.edit))
	}
}

func TestNew_StoredAlsoRefusals(t *testing.T) {
	t.Parallel()
	params := hash.RecommendedArgon2id()
	for _, tc := range []struct {
		name, field string
		sets        []hash.Argon2id
	}{
		{"no set", "Other lists 0 sets", nil},
		{"four sets", "Other lists 4 sets", []hash.Argon2id{set(8, 1, 1), set(16, 1, 1), set(32, 1, 1), set(64, 1, 1)}},
		{"the zero set", "Other, set 1", []hash.Argon2id{{}}},
		{"m = 8p - 1", "Other, set 1", []hash.Argon2id{set(15, 1, 2)}},
		{"t 0", "Other, set 1", []hash.Argon2id{set(64, 0, 1)}},
		{"t 11", "Other, set 1", []hash.Argon2id{set(64, 11, 1)}},
		{"p 0", "Other, set 1", []hash.Argon2id{set(64, 1, 0)}},
		{"p 17", "Other, set 1", []hash.Argon2id{set(1024, 1, 17)}},
		{"m above the ceiling", "Other, set 1", []hash.Argon2id{set(65537, 1, 1)}},
		{"Params again", "Other, set 2", []hash.Argon2id{set(64, 1, 1), params}},
		{"two equal sets", "Other, set 3", []hash.Argon2id{set(64, 1, 1), set(32, 1, 1), set(64, 1, 1)}},
		{"the last is wrong", "Other, set 3", []hash.Argon2id{set(64, 1, 1), set(32, 1, 1), set(7, 1, 1)}},
	} {
		requireConfigError(t, tc.name, tc.field, validConfig(func(c *hash.Config) { c.Other = hash.StoredAlso(tc.sets...) }))
	}
}

func TestStoredAlso_CopiesItsArguments(t *testing.T) {
	t.Parallel()
	sets := []hash.Argon2id{set(8, 1, 1)}
	other := hash.StoredAlso(sets...)
	sets[0] = hash.Argon2id{} // New would refuse it
	p, err := hash.New(validConfig(func(c *hash.Config) { c.Other = other }))
	if err != nil {
		t.Fatalf("New after the caller changed its slice: %v", err)
	}
	if p == nil {
		t.Fatal("no policy")
	}
}

func TestRejectedError(t *testing.T) {
	t.Parallel()
	seen := map[string]hash.Rejection{}
	for _, reason := range []hash.Rejection{hash.RejectionUnset, hash.TooShort, hash.TooLong, hash.ContainsNUL, hash.Blocklisted, 200} {
		var err error = &hash.RejectedError{Reason: reason, MinRunes: 15, MaxBytes: 256}
		requireOnly(t, "a RejectedError", err, hash.ErrRejected)
		var got *hash.RejectedError
		if !errors.As(err, &got) || got.Reason != reason || got.MinRunes != 15 || got.MaxBytes != 256 {
			t.Errorf("errors.As gave %+v for reason %d", got, reason)
		}
		text, ok := strings.CutPrefix(err.Error(), hash.ErrRejected.Error()+": ")
		if !ok || text == "" {
			t.Errorf("reason %d: text %q, want the sentinel and a reason", reason, err)
		}
		if other, twice := seen[text]; twice && reason != 200 {
			t.Errorf("reasons %d and %d share the text %q", other, reason, text)
		}
		seen[text] = reason
	}
	for reason, want := range map[hash.Rejection]string{hash.TooShort: "15", hash.TooLong: "256"} {
		if err := (&hash.RejectedError{Reason: reason, MinRunes: 15, MaxBytes: 256}); !strings.Contains(err.Error(), want) {
			t.Errorf("text %q does not name the bound %s", err, want)
		}
	}
}

func TestZeroPolicyRefuses(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // a zero Policy that went on would wait for a slot for good
	for name, p := range map[string]*hash.Policy{"nil": nil, "zero": {}} {
		np := newPassword("a fine password", 8)
		encoded, hashErr := p.Hash(ctx, np)
		res, verifyErr := p.Verify(ctx, np.Password, hash.GoldenCurrent)
		if encoded != "" || res != (hash.Result{}) {
			t.Errorf("%s: Hash = %q, Verify = %+v", name, encoded, res)
		}
		for method, err := range map[string]error{
			"Check": p.Check(ctx, np), "Hash": hashErr, "Verify": verifyErr,
			"Equalise": p.Equalise(ctx, np.Password), "ValidateImported": p.ValidateImported(hash.GoldenCurrent),
			"Equalise of nothing": p.Equalise(ctx, nil),
		} {
			requireOnly(t, name+" policy: "+method, err, nil)
			if !strings.Contains(err.Error(), "build one with New") {
				t.Errorf("%s policy: %s went on: %v", name, method, err)
			}
		}
	}
}
