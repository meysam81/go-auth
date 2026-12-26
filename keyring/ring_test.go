package keyring_test

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// secretBytes returns 32 bytes counting up from seed. Seed 0 is the secret of
// the published known answers.
func secretBytes(seed byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func key(id string, seed byte, state keyring.State) keyring.Key {
	return keyring.Key{ID: id, Secret: keyring.NewSecret(string(secretBytes(seed))), State: state}
}

func mustRing(tb testing.TB, keys ...keyring.Key) *keyring.Ring {
	tb.Helper()
	r, err := keyring.New(keys...)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

type refusal struct {
	name string
	keys []keyring.Key
	want []string // parts of the error: the rule, and the key ids it names
}

func refusals() []refusal {
	const a, v = keyring.Active, keyring.VerifyOnly
	with := func(id, secret string, state keyring.State) keyring.Key {
		return keyring.Key{ID: id, Secret: keyring.NewSecret(secret), State: state}
	}
	distinct := func(values, size int) string {
		b := make([]byte, size)
		for i := range b {
			b[i] = 'A' + byte(i%values)
		}
		return string(b)
	}
	good := string(secretBytes(0))

	rows := append(make([]refusal, 0, 56), []refusal{
		{"no key", nil, []string{"1 to 4"}},
		{"five keys", []keyring.Key{key("k1", 0, a), key("k2", 40, v), key("k3", 80, v), key("k4", 120, v), key("k5", 160, v)}, []string{"1 to 4"}},
		{"one key, none active", []keyring.Key{key("k1", 0, v)}, []string{"no active key"}},
		{"two keys, none active", []keyring.Key{key("k1", 0, v), key("k2", 40, v)}, []string{"no active key"}},
		{"two active keys", []keyring.Key{key("k1", 0, a), key("k2", 40, a)}, []string{`"k1"`, `"k2"`, "active"}},
		{"id used twice", []keyring.Key{key("k1", 0, a), key("k1", 40, v)}, []string{`"k1"`, "twice"}},
		{"one secret, adjacent", []keyring.Key{key("k1", 0, a), key("k2", 0, v)}, []string{`"k1"`, `"k2"`, "same secret"}},
		{"one secret, first and fourth", []keyring.Key{key("k1", 0, a), key("k2", 40, v), key("k3", 80, v), key("k4", 0, v)}, []string{`"k1"`, `"k4"`, "same secret"}},
	}...)
	bad := append(make([]refusal, 0, 24), []refusal{
		{"state unset", []keyring.Key{key("bad", 0, keyring.StateUnset)}, []string{`"bad"`, "state"}},
		{"state 3", []keyring.Key{key("bad", 0, 3)}, []string{`"bad"`, "state"}},
		{"state 255", []keyring.Key{key("bad", 0, math.MaxUint8)}, []string{`"bad"`, "state"}},
		{"zero secret", []keyring.Key{{ID: "bad", State: v}}, []string{`"bad"`, "32 bytes"}},
		{"empty secret", []keyring.Key{with("bad", "", v)}, []string{`"bad"`, "32 bytes"}},
		{"31 bytes", []keyring.Key{with("bad", good[:31], v)}, []string{`"bad"`, "32 bytes"}},
		{"1 distinct value", []keyring.Key{with("bad", distinct(1, 32), v)}, []string{`"bad"`, "8 distinct"}},
		{"7 distinct values", []keyring.Key{with("bad", distinct(7, 32), v)}, []string{`"bad"`, "8 distinct"}},
		{"7 distinct values in 64 bytes", []keyring.Key{with("bad", distinct(7, 64), v)}, []string{`"bad"`, "8 distinct"}},
	}...)
	for _, id := range []string{
		"", strings.Repeat("k", 33), "a b", "a/b", "a:b", "a@b", "a[b", "a`b", "a{b", "a,b", "a\x00b", "ab\n", "a\x7fb", "a\x80b", "\u00e9",
	} {
		named := fmt.Sprintf("%q", id)
		if len(id) > 32 {
			named = fmt.Sprintf("of %d bytes", len(id))
		}
		bad = append(bad, refusal{fmt.Sprintf("id %q", id), []keyring.Key{key(id, 0, v)}, []string{named, "key id"}})
	}
	for _, b := range bad {
		alone := b.keys[0]
		if alone.State == v {
			alone.State = a
		}
		rows = append(rows,
			refusal{b.name + ", alone", []keyring.Key{alone}, b.want},
			refusal{b.name + ", last of four", []keyring.Key{key("k1", 40, a), key("k2", 80, v), key("k3", 120, v), b.keys[0]}, b.want},
		)
	}
	return rows
}

// Attack: start with a key that is weak, shared or impossible to rotate
// (CWE-326).
func TestNew_RefusesRingThatCannotRotateOrProtect(t *testing.T) {
	t.Parallel()

	for _, tt := range refusals() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := keyring.New(tt.keys...)
			if r != nil || err == nil {
				t.Fatalf("New = %v, %v, want a nil ring and an error", r, err)
			}
			for _, want := range append(tt.want, "keyring: ") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %q", err, want)
				}
			}
		})
	}
}

// Attack: a refused configuration writes its secret to the start-up log
// (CWE-532).
func TestNew_ErrorNamesKeyAndNeverSecret(t *testing.T) {
	t.Parallel()

	for _, tt := range refusals() {
		_, err := keyring.New(tt.keys...)
		if err == nil {
			t.Fatalf("%s: no error", tt.name)
		}
		for _, k := range tt.keys {
			if k.Secret.IsZero() {
				continue
			}
			if found := spellings(err.Error(), needles(k.Secret.Reveal())); found != nil {
				t.Errorf("%s: the error shows the secret of %q as %v: %q", tt.name, k.ID, found, err)
			}
		}
	}
}

func TestNew_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()

	const a, v = keyring.Active, keyring.VerifyOnly
	sized := func(size int) keyring.Key {
		return keyring.Key{ID: "k1", Secret: keyring.NewSecret(strings.Repeat("01234567", size/8+1)[:size]), State: a}
	}
	rows := map[string][]keyring.Key{
		"one key":                           {key("k1", 0, a)},
		"four keys":                         {key("k1", 0, v), key("k2", 40, v), key("k3", 80, v), key("k4", 120, a)},
		"id of 32":                          {key(strings.Repeat("k", 32), 0, a)},
		"8 distinct values":                 {sized(32)},
		"33 bytes":                          {sized(33)},
		"1024 bytes":                        {sized(1024)},
		"ids that differ in case only":      {key("key", 0, a), key("KEY", 40, v)},
		"secrets that differ in length":     {sized(32), {ID: "k2", Secret: sized(33).Secret, State: v}},
		"secrets that differ in their last": {key("k1", 0, a), {ID: "k2", Secret: keyring.NewSecret(string(secretBytes(0)[:31]) + "x"), State: v}},
	}
	for _, c := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" {
		rows["id "+string(c)] = []keyring.Key{key(string(c), 0, a)}
	}
	for name, keys := range rows {
		if r, err := keyring.New(keys...); err != nil || r == nil {
			t.Errorf("%s: New = %v, %v", name, r, err)
		}
	}
}

func TestNew_CopiesKeys(t *testing.T) {
	t.Parallel()

	keys := []keyring.Key{key("k1", 0, keyring.Active), key("k2", 40, keyring.VerifyOnly)}
	r := mustRing(t, keys...)
	printedBefore := fmt.Sprint(r)
	digestBefore := mustDigest(t, r, "app.x", []byte("abc"))
	for i := range keys {
		keys[i] = key("other", 200, keyring.StateUnset)
	}
	if got := r.ActiveID(); got != "k1" {
		t.Errorf("ActiveID() = %q after the caller changed its slice", got)
	}
	if got := fmt.Sprint(r); got != printedBefore {
		t.Errorf("ring prints %q after the caller changed its slice, was %q", got, printedBefore)
	}
	if !digestBefore.Equal(mustDigest(t, r, "app.x", []byte("abc"))) {
		t.Error("the digest changed after the caller changed its slice")
	}
}

func TestRing_FormatPrintsIDsAndStates(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.VerifyOnly), key("k2", 40, keyring.Active))
	var none *keyring.Ring
	for _, verb := range verbs {
		if verb == 'T' || verb == 'p' {
			continue
		}
		format := "%" + string(verb)
		for _, v := range []any{r, *r} {
			if got, want := fmt.Sprintf(format, v), "keyring.Ring[k2:active k1:verify-only]"; got != want {
				t.Errorf("%T under %s = %q, want %q", v, format, got, want)
			}
		}
		if got, want := fmt.Sprintf(format, keyring.Ring{}), "keyring.Ring[]"; got != want {
			t.Errorf("zero Ring under %s = %q, want %q", format, got, want)
		}
		if got := fmt.Sprintf(format, none); strings.Contains(got, "PANIC") {
			t.Errorf("nil *Ring under %s = %q", format, got)
		}
	}
}

func TestRing_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()

	msg := []byte("abc")
	d := keyring.Digest(unhex(t, digestVector))
	for name, r := range map[string]*keyring.Ring{"nil": nil, "zero": {}} {
		if got := r.ActiveID(); got != "" {
			t.Errorf("%s ring: ActiveID() = %q", name, got)
		}
		if got, err := r.Digest("session.token", msg); got != nil || err == nil {
			t.Errorf("%s ring: Digest = %x, %v", name, got, err)
		}
		if got, err := r.Candidates("session.token", msg); got != nil || err == nil {
			t.Errorf("%s ring: Candidates = %x, %v", name, got, err)
		}
		if r.Verify("session.token", msg, d) || r.VerifyTag("session.token", "k1", msg, d.Tag()) {
			t.Errorf("%s ring: verifies", name)
		}
		if got, err := r.Seal("totp.secret", []byte("owner"), msg); got != nil || err == nil {
			t.Errorf("%s ring: Seal = %x, %v", name, got, err)
		}
		got, err := r.Open("totp.secret", []byte("owner"), unhex(t, sealedVector))
		wantRefused(t, name+" ring: Open", got, err)
	}
}

// Attack: id and secret are swapped in a configuration, and the refusal writes
// the secret to the start-up log (CWE-532).
func TestNew_OverlongIDIsNotEchoed(t *testing.T) {
	t.Parallel()

	swapped := strings.Repeat("0123456789abcdef", 4)
	_, err := keyring.New(keyring.Key{ID: swapped, Secret: keyring.NewSecret("k1"), State: keyring.Active})
	if err == nil {
		t.Fatal("no error")
	}
	if found := spellings(err.Error(), needles(swapped)); found != nil {
		t.Errorf("the error shows the overlong id as %v: %q", found, err)
	}
}

// Attack: id and secret are swapped in a configuration, or a field is left out,
// and the secret is of the shortest length New takes, which is also the longest
// id, so that the refusal writes it whole to the start-up log (CWE-532). Every
// refusal that names an id is made with such an id.
func TestNew_SecretInTheIDFieldIsNotEchoed_CWE532(t *testing.T) {
	t.Parallel()
	const a, v = keyring.Active, keyring.VerifyOnly
	misplaced := func(size int) string {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw)[:size]
	}
	random := func() keyring.Secret {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		return keyring.NewSecret(string(raw))
	}
	good, weak := random(), keyring.NewSecret(strings.Repeat("ab", 16))
	label := keyring.NewSecret("2026-12") // what belongs in the id field
	for _, size := range []int{31, 32} {
		id := misplaced(size)
		for name, keys := range map[string][]keyring.Key{
			"swapped":               {{ID: id, Secret: label, State: a}},
			"the secret left out":   {{ID: id, State: a}},
			"the state left out":    {{ID: id, Secret: good}},
			"a secret not random":   {{ID: id, Secret: weak, State: a}},
			"outside the grammar":   {{ID: id[:size-1] + "+", Secret: good, State: a}},
			"used twice":            {{ID: id, Secret: good, State: a}, {ID: id, Secret: random(), State: v}},
			"active, first of two":  {{ID: id, Secret: good, State: a}, {ID: "k2", Secret: random(), State: a}},
			"active, second of two": {{ID: "k2", Secret: random(), State: a}, {ID: id, Secret: good, State: a}},
			"one secret, first":     {{ID: id, Secret: good, State: a}, {ID: "k2", Secret: good, State: v}},
			"one secret, second":    {{ID: "k2", Secret: good, State: a}, {ID: id, Secret: good, State: v}},
		} {
			_, err := keyring.New(keys...)
			if err == nil {
				t.Fatalf("%s: no error", name)
			}
			held := id[:size-1] // also of the id outside the grammar
			if size < 32 {
				if !strings.Contains(err.Error(), held) {
					t.Errorf("%s: %q does not name the id of %d bytes", name, err, size)
				}
				continue
			}
			if found := spellings(err.Error(), needles(held)); found != nil {
				t.Errorf("%s: the error shows what stood in the id field as %v: %q", name, found, err)
			}
			if !strings.Contains(err.Error(), "key id") || !strings.Contains(err.Error(), "of 32 bytes") {
				t.Errorf("%s: %q does not say how long the id is", name, err)
			}
			if len(keys) == 2 && keys[0].ID != keys[1].ID && !strings.Contains(err.Error(), `"k2"`) {
				t.Errorf("%s: %q does not name the other key", name, err)
			}
		}
	}
}
