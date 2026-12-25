package hash_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/hash"
)

func cheapPolicy(tb testing.TB, edits ...func(*hash.Config)) *hash.Policy {
	tb.Helper()
	p, err := hash.NewCheap(hash.CheapConfig(edits...))
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

// recorded makes p note its runs, and returns a function that answers the runs
// since the last call of it. For calls made one after another.
func recorded(p *hash.Policy) func() []hash.Run {
	var runs []hash.Run
	hash.Record(p, func(r hash.Run) { runs = append(runs, r) })
	return func() []hash.Run {
		got := runs
		runs = nil
		return got
	}
}

func blocking(words ...string) func(*hash.Config) {
	return func(c *hash.Config) { c.Blocklist = &listPointer{words: words} }
}

func newPassword(password string, minRunes int) hash.NewPassword {
	return hash.NewPassword{Password: []byte(password), MinRunes: minRunes}
}

// requireRejected fails unless Check refuses np for reason alone, and names the bounds.
func requireRejected(t *testing.T, what string, p *hash.Policy, np hash.NewPassword, reason hash.Rejection) {
	t.Helper()
	err := p.Check(t.Context(), np)
	requireOnly(t, what, err, hash.ErrRejected)
	want := hash.RejectedError{Reason: reason, MinRunes: np.MinRunes, MaxBytes: 256}
	if got, ok := errors.AsType[*hash.RejectedError](err); !ok || *got != want {
		t.Errorf("%s: Check = %v, want %+v", what, err, want)
	}
}

func requireAccepted(t *testing.T, what string, p *hash.Policy, np hash.NewPassword) {
	t.Helper()
	if err := p.Check(t.Context(), np); err != nil {
		t.Errorf("%s: Check: %v", what, err)
	}
}

func TestCheckReasons(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, blocking("correct horse battery"))
	requireRejected(t, "MaxBytes + 1 bytes", p, newPassword(strings.Repeat("a", 257), 8), hash.TooLong)
	requireAccepted(t, "MaxBytes bytes", p, newPassword(strings.Repeat("a", 256), 8))
	requireRejected(t, "MinRunes - 1", p, newPassword("12345678901234", 15), hash.TooShort)
	requireAccepted(t, "MinRunes", p, newPassword("123456789012345", 15))
	requireRejected(t, "empty", p, newPassword("", 8), hash.TooShort)
	for what, password := range map[string]string{"first": "\x00long enough", "in the middle": "long\x00enough", "last": "long enough\x00"} {
		requireRejected(t, "NUL "+what, p, newPassword(password, 8), hash.ContainsNUL)
	}
	requireRejected(t, "a listed password", p, newPassword("correct horse battery", 8), hash.Blocklisted)
	requireAccepted(t, "a listed password inside another", p, newPassword("correct horse battery staple", 8))
}

func TestCheckOrder(t *testing.T) {
	t.Parallel()
	const short = "short"
	asked := 0
	p := cheapPolicy(t, func(c *hash.Config) {
		c.Blocklist = listFunc(func(context.Context, []byte, []string) (bool, error) { asked++; return true, nil })
	})
	requireRejected(t, "too long and NUL", p, newPassword(strings.Repeat("a", 256)+"\x00", 8), hash.TooLong)
	requireRejected(t, "too long in bytes, too short in characters", p, newPassword(strings.Repeat("\U0001F511", 65), 100), hash.TooLong)
	requireRejected(t, "NUL and too short", p, newPassword("a\x00", 8), hash.ContainsNUL)
	requireRejected(t, "too short and listed", p, newPassword(short, 8), hash.TooShort)
	if asked != 0 {
		t.Errorf("the blocklist was asked %d times for passwords the other rules refuse", asked)
	}
	requireRejected(t, "listed", p, newPassword("long enough", 8), hash.Blocklisted)
	if asked != 1 {
		t.Errorf("the blocklist was asked %d times, want 1", asked)
	}
}

// NIST SP 800-63B-4 3.1.1.2: each code point counts as one character.
func TestCheckCountsCodePoints(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	const key = "\U0001F511" // four bytes
	requireAccepted(t, "eight 4-byte characters", p, newPassword(strings.Repeat(key, 8), 8))
	requireRejected(t, "seven 4-byte characters", p, newPassword(strings.Repeat(key, 7), 8), hash.TooShort)
	requireAccepted(t, "a combining mark", p, newPassword(strings.Repeat("a", 7)+"\u0301", 8))
	requireAccepted(t, "invalid bytes", p, newPassword("abcdef\xff\xfe", 8))
	requireRejected(t, "seven invalid bytes", p, newPassword(strings.Repeat("\xff", 7), 8), hash.TooShort)
}

func TestCheckHasNoCompositionRules(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t)
	requireAccepted(t, "equal letters", p, newPassword(strings.Repeat("a", 15), 15))
	requireAccepted(t, "spaces", p, newPassword(strings.Repeat(" ", 15), 15))
}

func TestCheckMinRunesOutOfRange(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, blocking("listed password"))
	for _, minRunes := range []int{0, 7, 257, -1} {
		for _, password := range []string{strings.Repeat("a", 256), strings.Repeat("a", 300), "a\x00", "", "listed password"} {
			requireOnly(t, "MinRunes out of range", p.Check(t.Context(), newPassword(password, minRunes)), nil)
			if encoded, err := p.Hash(t.Context(), newPassword(password, minRunes)); err == nil || encoded != "" {
				t.Errorf("MinRunes %d: Hash = %q, %v", minRunes, encoded, err)
			}
		}
	}
	requireAccepted(t, "MinRunes 8", p, newPassword("12345678", 8))
	requireAccepted(t, "MinRunes at MaxBytes", p, newPassword(strings.Repeat("a", 256), 256))
}

func TestCheckHandsWordsToTheBlocklist(t *testing.T) {
	t.Parallel()
	type key struct{}
	words := []string{"ada", "ada@example.com"}
	password := "a password with ada in it"
	asked := false
	p := cheapPolicy(t, func(c *hash.Config) {
		c.Blocklist = listFunc(func(ctx context.Context, gotPassword []byte, gotWords []string) (bool, error) {
			asked = true
			if ctx.Value(key{}) != "request" || string(gotPassword) != password || !slices.Equal(gotWords, words) {
				t.Errorf("Blocked(%v, %q, %q)", ctx.Value(key{}), gotPassword, gotWords)
			}
			return false, nil
		})
	})
	ctx := context.WithValue(t.Context(), key{}, "request")
	if err := p.Check(ctx, hash.NewPassword{Password: []byte(password), MinRunes: 8, Words: words}); err != nil || !asked {
		t.Fatalf("Check = %v, blocklist asked: %v", err, asked)
	}
}

// An outage of the list must neither store the password nor read as a refusal
// that the person is told about.
func TestCheckBlocklistErrorFailsClosed(t *testing.T) {
	t.Parallel()
	outage := errors.New("connection refused")
	for name, tc := range map[string]struct {
		blocked bool
		err     error
		found   bool // the list's own error stays in the chain
	}{
		"an error":                      {false, outage, true},
		"true with an error":            {true, outage, true},
		"an error that is ErrRejected":  {false, errors.Join(outage, hash.ErrRejected), false},
		"an error that is ErrMismatch":  {true, errors.Join(outage, hash.ErrMismatch), false},
		"an error that is Unsupported":  {false, errors.Join(outage, hash.ErrUnsupported), false},
		"a RejectedError from the list": {false, errors.Join(outage, &hash.RejectedError{}), false},
	} {
		p := cheapPolicy(t, func(c *hash.Config) {
			c.Blocklist = listFunc(func(context.Context, []byte, []string) (bool, error) { return tc.blocked, tc.err })
		})
		runs := recorded(p)
		np := newPassword("a fine password", 8)
		encoded, hashErr := p.Hash(t.Context(), np)
		if encoded != "" || len(runs()) != 0 {
			t.Errorf("%s: Hash = %q", name, encoded)
		}
		for _, err := range []error{p.Check(t.Context(), np), hashErr} {
			requireOnly(t, name, err, nil)
			if errors.Is(err, outage) != tc.found || !strings.Contains(err.Error(), outage.Error()) {
				t.Errorf("%s: error = %v, want the list's own error, in the chain: %v", name, err, tc.found)
			}
		}
	}
}

// A list that returns a nil *RejectedError as its error has failed, and must not
// end the process either.
func TestCheckNilErrorPointerFailsClosed(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, func(c *hash.Config) {
		c.Blocklist = listFunc(func(context.Context, []byte, []string) (bool, error) {
			var rejected *hash.RejectedError
			return false, rejected
		})
	})
	requireOnly(t, "a nil pointer in the error", p.Check(t.Context(), newPassword("a fine password", 8)), nil)
}

func TestNoBlocklist_RefusesNothing(t *testing.T) {
	t.Parallel()
	for _, password := range []string{"password", "", "12345678"} {
		if blocked, err := hash.NoBlocklist().Blocked(t.Context(), []byte(password), []string{password}); blocked || err != nil {
			t.Errorf("Blocked(%q) = %v, %v", password, blocked, err)
		}
	}
}

// Check leaves the caller's bytes as they are.
func TestCheckDoesNotChangeThePassword(t *testing.T) {
	t.Parallel()
	password := []byte("a fine password")
	before := bytes.Clone(password)
	if _, err := cheapPolicy(t).Hash(t.Context(), hash.NewPassword{Password: password, MinRunes: 8}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(password, before) {
		t.Errorf("the password became %q", password)
	}
}

type wipingBlocklist struct{}

func (wipingBlocklist) Blocked(_ context.Context, password []byte, words []string) (bool, error) {
	clear(password)
	clear(words)
	return false, nil
}

// Attack: a list that wipes the bytes it was given, as careful code wipes a
// secret, leaves Hash a run of NUL bytes to store, which anyone who knows the
// length then signs in with (CWE-374).
func TestBlocklistCannotChangeWhatIsHashed(t *testing.T) {
	t.Parallel()
	p := cheapPolicy(t, func(c *hash.Config) { c.Blocklist = wipingBlocklist{} })
	password, words := []byte("password"), []string{"ada"}
	encoded, err := p.Hash(t.Context(), hash.NewPassword{Password: password, MinRunes: 8, Words: words})
	if err != nil {
		t.Fatal(err)
	}
	if string(password) != "password" || words[0] != "ada" {
		t.Errorf("the caller's password and words became %q and %q", password, words)
	}
	if _, err := p.Verify(t.Context(), []byte("password"), encoded); err != nil {
		t.Errorf("the password that was set: %v", err)
	}
}
