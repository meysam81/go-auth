package attempt_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The attack: two lists of parts that read alike when put together share one
// budget, so one client spends, or refills, another's (CWE-707).
func TestKey_FramingSeparatesParts(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	seen := make(map[attempt.Key][]string)
	for _, parts := range [][]string{{"a", "bc"}, {"ab", "c"}, {"abc"}, {"a", "b", "c"}, {"bc", "a"}} {
		k := keyOf(t, r.Limiter, parts...)
		if other, ok := seen[k]; ok {
			t.Errorf("%q and %q give one key", parts, other)
		}
		seen[k] = parts
		if again := keyOf(t, r.Limiter, parts...); again != k {
			t.Errorf("%q gives two keys", parts)
		}
	}
}

// The attack: the missing /48 of an IPv4 client is an empty part. Accepted, it
// would be one budget that every IPv4 client shares.
func TestKey_RefusesMissingAndEmptyParts(t *testing.T) {
	t.Parallel()
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	_, wide := attempt.Network(addr(t, "192.0.2.1")).Strings()
	for name, parts := range map[string][]string{
		"no part": nil, "an empty part alone": {""}, "first": {"", "a"}, "in the middle": {"a", "", "b"}, "last": {"a", ""},
		"the wide network of an IPv4 client": {wide},
	} {
		k, err := r.Key(parts...)
		requirePlain(t, name, err)
		if k != (attempt.Key{}) {
			t.Errorf("%s: a key beside the error", name)
		}
	}
	_, err := r.Key("a", "", "c")
	requireNames(t, err, "part 2 of 3")
}

// stored returns the key that the store saw when l hit k.
func stored(t *testing.T, l *attempt.Limiter, k attempt.Key) string {
	t.Helper()
	store := &probeStore{}
	if _, err := l.Hit(t.Context(), store, k, future); err != nil {
		t.Fatal(err)
	}
	return store.made()[0].keys[0]
}

// A change of the format resets every budget and orphans every mark.
func TestKey_FormatIsPinned(t *testing.T) {
	t.Parallel()
	rs := newRings(t)
	const shortest = "k" // its keys would need padding
	longest := strings.Repeat("k", 32)
	secret := randomSecret(t)
	alone := func(id string) *keyring.Ring {
		return ringOf(t, keyring.Key{ID: id, Secret: keyring.NewSecret(secret), State: keyring.Active})
	}
	for _, tc := range []struct {
		id, secret string
		ring       *keyring.Ring
		name       string
		parts      []string
	}{
		{"k1", rs.k1, rs.phase1, "mail", []string{"owner@example.com"}},
		{"k2", rs.k2, rs.phase2, "requests", []string{"192.0.2.1/32", "/login"}},
		{shortest, secret, alone(shortest), "n", []string{"a", "b", "c"}},
		{longest, secret, alone(longest), strings.Repeat("n", 48), []string{"\x00\xff", strings.Repeat("p", 1000)}},
	} {
		l := newLimiter(t, attempt.Config{Ring: tc.ring, Audit: audit.Discard(), Name: tc.name, Limit: attempt.Limit{Max: 1, Window: time.Hour}})
		for i := range 16 { // enough digests to hold every letter of the alphabet
			parts := append([]string{fmt.Sprint(i)}, tc.parts...)
			got := stored(t, l, keyOf(t, l, parts...))
			if want := refKey(tc.secret, tc.id, "attempt.limit."+tc.name, parts...); got != want {
				t.Errorf("the key of %.40q under %s differs from the format", parts, tc.id)
			}
			if !regexp.MustCompile(`^v1\.[A-Za-z0-9_-]+$`).MatchString(got) {
				t.Errorf("the key holds something else than v1. and unpadded base64url: %q", got)
			}
			if tc.id == longest && len(got) != 91 {
				t.Errorf("the longest key is %d bytes, want 91", len(got))
			}
		}
	}
}

// A row, a log line and an error name neither the account nor the address
// (CWE-532).
func TestKey_NamesNobody(t *testing.T) {
	t.Parallel()
	const who, where = "owner@example.com", "192.0.2.1/32"
	r := newRig(t, attempt.Limit{Max: 1, Window: time.Hour})
	k := keyOf(t, r.Limiter, who, where)
	texts := []string{stored(t, r.Limiter, k)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		texts = append(texts, fmt.Sprintf(verb, k), fmt.Sprintf(verb, r.Limiter))
	}
	fault := func(method string, err error) {
		if err == nil {
			t.Errorf("%s: no error", method)
			return
		}
		texts = append(texts, err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err))
	}
	for range 2 {
		_, hitErr := r.Hit(t.Context(), r.store, k, future)
		if hitErr != nil {
			fault("Hit over the limit", hitErr)
		}
	}
	_, err := r.Key(who, "")
	fault("Key", err)
	r.store.fail = func(int, call) error { return errStore }
	for method, err := range limiterCalls(t.Context(), r.Limiter, r.store, k, future) {
		fault(method, err)
	}
	r.store.fail = nil
	r.store.answer = func(int, call, attempt.Count) attempt.Count { return attempt.Count{N: -1} }
	_, err = r.Hit(t.Context(), r.store, k, future)
	fault("Hit of a broken store", err)
	for _, text := range texts {
		for _, part := range []string{who, where, "example.com", "192.0.2"} {
			if strings.Contains(text, part) {
				t.Errorf("%q names %q", text, part)
			}
		}
	}
}
