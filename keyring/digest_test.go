package keyring_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	digestVector = "01026b31261b0f8d13e19556ca8b452d88dfd543cd3da5fb97bdb266e4ecd13651e88c45"
	macInfo      = "go-auth/keyring/v1/mac/"
)

// rawTag computes a digest tag without any code of the package.
func rawTag(tb testing.TB, secret []byte, info string, msg []byte) []byte {
	tb.Helper()
	subkey, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		tb.Fatal(err)
	}
	mac := hmac.New(sha256.New, subkey)
	mac.Write(msg)
	return mac.Sum(nil)
}

// rawDigest puts the header of the persisted format before tag.
func rawDigest(id string, tag []byte) keyring.Digest {
	return rawValue(id, tag)
}

// rawValue puts the header both persisted formats share before body.
func rawValue(id string, body []byte) []byte {
	return slices.Concat([]byte{0x01, byte(len(id))}, []byte(id), body)
}

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func mustDigest(tb testing.TB, r *keyring.Ring, p keyring.Purpose, msg []byte) keyring.Digest {
	tb.Helper()
	d, err := r.Digest(p, msg)
	if err != nil {
		tb.Fatal(err)
	}
	return d
}

// flips yields b once per bit, with that bit flipped.
func flips(b []byte) [][]byte {
	out := make([][]byte, 0, len(b)*8)
	for bit := range len(b) * 8 {
		flipped := bytes.Clone(b)
		flipped[bit/8] ^= 1 << (bit % 8)
		out = append(out, flipped)
	}
	return out
}

// libraryPurposes is the purpose registry, with a sample name where a purpose
// has one.
func libraryPurposes() []keyring.Purpose {
	return []keyring.Purpose{
		"session.token", "session.fingerprint", "session.successor", "session.attrs", "session.confirm",
		"token.reset", "attempt.limit.reset",
		"attempt.guard.login.pair", "attempt.guard.login.ident", "attempt.guard.login.narrow", "attempt.guard.login.wide",
		"totp.secret", "recovery.code", "challenge.token", "jwtx.access", "app.x",
	}
}

// malformedHeaders returns values whose header a parser must refuse whatever
// body follows it.
func malformedHeaders(body []byte) map[string][]byte {
	good := rawValue("k1", body)
	version := func(v byte) []byte {
		b := bytes.Clone(good)
		b[0] = v
		return b
	}
	rows := map[string][]byte{
		"nil":                 nil,
		"empty":               {},
		"version alone":       {0x01},
		"no id":               {0x01, 0x00},
		"id shorter than n":   {0x01, 0x02, 'k'},
		"n past the end":      {0x01, 0xff, 'k', '1'},
		"version 0":           version(0),
		"version 2":           version(2),
		"version 255":         version(0xff),
		"n of 0":              rawValue("", body),
		"n of 33":             rawValue(strings.Repeat("k", 33), body),
		"header without body": rawValue("k1", nil),
	}
	for _, c := range []byte("\x00\n ,/:@[`{\x7f\x80\xff") {
		rows[fmt.Sprintf("id with %q", c)] = rawValue("k"+string([]byte{c}), body)
	}
	return rows
}

func malformedDigests(tb testing.TB) map[string]keyring.Digest {
	tb.Helper()
	good := unhex(tb, digestVector)
	withN := func(n byte) keyring.Digest {
		b := bytes.Clone(good)
		b[1] = n
		return b
	}
	rows := map[string]keyring.Digest{
		"n one more than the id": withN(3),
		"n one less than the id": withN(1),
		"one byte short":         good[:len(good)-1],
		"one byte long":          append(bytes.Clone(good), 0),
	}
	for name, b := range malformedHeaders(good[4:]) {
		rows[name] = b
	}
	return rows
}

func TestDigest_KnownAnswer(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	d := mustDigest(t, r, "session.token", []byte("abc"))
	if got := hex.EncodeToString(d); got != digestVector {
		t.Fatalf("Digest = %s, want %s", got, digestVector)
	}
	if id, ok := d.KeyID(); !ok || id != "k1" {
		t.Errorf("KeyID() = %q, %v", id, ok)
	}
	if !bytes.Equal(d.Tag(), d[len(d)-32:]) {
		t.Errorf("Tag() = %x", d.Tag())
	}
	if !r.Verify("session.token", []byte("abc"), d) || !r.VerifyTag("session.token", "k1", []byte("abc"), d.Tag()) {
		t.Error("the known answer does not verify")
	}

	long := strings.Repeat("k", 32)
	d = mustDigest(t, mustRing(t, key(long, 7, keyring.Active)), "app.x", []byte("abc"))
	want := rawDigest(long, rawTag(t, secretBytes(7), macInfo+"app.x", []byte("abc")))
	if len(d) != 66 || !bytes.Equal(d, want) {
		t.Errorf("Digest under an id of 32 = %x, want %x", d, want)
	}
}

// Attack: present a value digested for one use at another (CWE-345).
func TestDigest_PurposesNeverCross(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	msg := []byte("value")
	for _, made := range libraryPurposes() {
		d := mustDigest(t, r, made, msg)
		for _, asked := range libraryPurposes() {
			want := made == asked
			if got := r.Verify(asked, msg, d); got != want {
				t.Errorf("Verify(%s) of a digest for %s = %v", asked, made, got)
			}
			if got := r.VerifyTag(asked, "k1", msg, d.Tag()); got != want {
				t.Errorf("VerifyTag(%s) of a digest for %s = %v", asked, made, got)
			}
			if got := d.Equal(mustDigest(t, r, asked, msg)); got != want {
				t.Errorf("the digests for %s and %s: Equal = %v", asked, made, got)
			}
		}
	}
}

// Attack: give one value two spellings, or reach a key with a value of another
// shape (CWE-20).
func TestDigestParser_RefusesMalformed(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active), key("k", 40, keyring.VerifyOnly))
	for name, d := range malformedDigests(t) {
		if id, ok := d.KeyID(); ok || id != "" {
			t.Errorf("%s: KeyID() = %q, %v", name, id, ok)
		}
		if tag := d.Tag(); tag != nil {
			t.Errorf("%s: Tag() = %x", name, tag)
		}
		if r.Verify("session.token", []byte("abc"), d) {
			t.Errorf("%s: verifies", name)
		}
	}
}

// Attack: an empty column matches an empty value (CWE-697).
func TestDigestEqual_NilNeverMatches(t *testing.T) {
	t.Parallel()

	good := keyring.Digest(unhex(t, digestVector))
	for name, d := range malformedDigests(t) {
		for other, o := range map[string]keyring.Digest{"itself": d, "nil": nil, "empty": {}, "a good digest": good} {
			if d.Equal(o) || o.Equal(d) {
				t.Errorf("%s equals %s", name, other)
			}
		}
	}
	for _, same := range []keyring.Digest{good, bytes.Clone(good)} {
		if !good.Equal(same) {
			t.Error("a good digest does not equal itself")
		}
	}
}

func TestDigestEqual_EveryBitFlip(t *testing.T) {
	t.Parallel()

	good := keyring.Digest(unhex(t, digestVector))
	for bit, flipped := range flips(good) {
		if good.Equal(flipped) || keyring.Digest(flipped).Equal(good) {
			t.Errorf("a flip of bit %d is not seen", bit)
		}
	}
	other := mustDigest(t, mustRing(t, key("k2", 40, keyring.Active)), "session.token", []byte("abc"))
	if good.Equal(other) {
		t.Error("digests under two keys are equal")
	}
}

// Attack: append to a tag and overwrite the bytes that follow the digest.
func TestDigestTag_AppendCannotOverwrite(t *testing.T) {
	t.Parallel()

	row := append(unhex(t, digestVector), "next column"...)
	d := keyring.Digest(row[:len(row)-len("next column")])
	if grown := append(d.Tag(), 'X'); len(grown) != 33 {
		t.Fatalf("the grown tag has %d bytes", len(grown))
	}
	if !bytes.HasSuffix(row, []byte("next column")) {
		t.Errorf("the bytes behind the digest are now %q", row[len(d):])
	}
}

// Attack: change a stored digest or the presented value (CWE-354).
func TestVerify_EveryBitFlipAndTruncation(t *testing.T) {
	t.Parallel()

	const p = "session.token"
	r := mustRing(t, key("k1", 0, keyring.Active), key("k3", 40, keyring.VerifyOnly))
	msg := []byte("abc")
	good := mustDigest(t, r, p, msg)
	for bit, flipped := range flips(good) {
		if r.Verify(p, msg, flipped) {
			t.Errorf("verifies with bit %d flipped", bit)
		}
	}
	for n := range len(good) {
		if r.Verify(p, msg, good[:n]) {
			t.Errorf("verifies when cut to %d bytes", n)
		}
	}
	if r.Verify(p, msg, append(bytes.Clone(good), 0)) {
		t.Error("verifies with a byte appended")
	}
	for _, other := range [][]byte{nil, {}, []byte("ab"), []byte("abd"), []byte("abc\x00")} {
		if r.Verify(p, other, good) {
			t.Errorf("verifies for the message %q", other)
		}
	}
	empty := mustDigest(t, r, p, nil)
	if !empty.Equal(mustDigest(t, r, p, []byte{})) || !r.Verify(p, nil, empty) || !r.Verify(p, []byte{}, empty) {
		t.Error("a nil and an empty message do not share one digest")
	}
}

// Attack: name another key, or present a truncated tag that is easier to guess
// (CWE-328).
func TestVerifyTag_RefusesWrongKeyTagOrLength(t *testing.T) {
	t.Parallel()

	const p = "jwtx.access"
	r := mustRing(t, key("k1", 0, keyring.Active), key("k2", 40, keyring.VerifyOnly))
	msg := []byte("header.payload")
	tag := mustDigest(t, r, p, msg).Tag()
	if !r.VerifyTag(p, "k1", msg, tag) {
		t.Fatal("the good tag is refused")
	}
	for _, id := range []string{"", "k3", "k2", "K1", "k1 "} {
		if r.VerifyTag(p, id, msg, tag) {
			t.Errorf("the tag of k1 passes under the key id %q", id)
		}
	}
	for bit, flipped := range flips(tag) {
		if r.VerifyTag(p, "k1", msg, flipped) {
			t.Errorf("passes with bit %d flipped", bit)
		}
	}
	for _, n := range []int{0, 1, 16, 31, 33} {
		if r.VerifyTag(p, "k1", msg, append(bytes.Clone(tag), 0)[:n]) {
			t.Errorf("a tag of %d bytes passes", n)
		}
	}
	if r.VerifyTag(p, "k1", msg, nil) {
		t.Error("a nil tag passes")
	}
	if !r.VerifyTag(p, "k2", msg, rawTag(t, secretBytes(40), macInfo+p, msg)) {
		t.Error("a verify-only key refuses its own tag")
	}
}

func TestCandidates_ActiveFirstOnePerKey(t *testing.T) {
	t.Parallel()

	const p = "session.token"
	msg := []byte("presented token")
	for size := 1; size <= 4; size++ {
		for active := range size {
			keys := make([]keyring.Key, 0, size)
			want := []string{fmt.Sprintf("k%d", active)}
			for i := range size {
				k := key(fmt.Sprintf("k%d", i), byte(40*i), keyring.VerifyOnly)
				if i == active {
					k.State = keyring.Active
				} else {
					want = append(want, k.ID)
				}
				keys = append(keys, k)
			}
			r := mustRing(t, keys...)
			got, err := r.Candidates(p, msg)
			if err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, size)
			for _, d := range got {
				id, _ := d.KeyID()
				ids = append(ids, id)
				if !r.Verify(p, msg, d) {
					t.Errorf("%v: the candidate of %q does not verify", r, id)
				}
			}
			if !slices.Equal(ids, want) {
				t.Fatalf("%v: candidates of %v, want %v", r, ids, want)
			}
			if !got[0].Equal(mustDigest(t, r, p, msg)) {
				t.Errorf("%v: the first candidate is not Digest", r)
			}
			// A row written while another key was active is still found.
			for i, id := range ids {
				older := mustDigest(t, mustRing(t, key(id, 40*(id[1]-'0'), keyring.Active)), p, msg)
				if !bytes.Equal(got[i], older) {
					t.Errorf("%v: the candidate of %s differs from the digest an older ring stored", r, id)
				}
			}
		}
	}
}

// Attack: a purpose that is empty, or that holds the separator of the
// derivation string, reaches the subkey of another use (CWE-20).
func TestPurpose_InvalidRefused(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	msg := []byte("abc")
	for _, p := range keyring.InvalidPurposes() {
		if d, err := r.Digest(p, msg); d != nil || err == nil {
			t.Errorf("Digest(%q) = %x, %v", p, d, err)
		}
		if c, err := r.Candidates(p, msg); c != nil || err == nil {
			t.Errorf("Candidates(%q) = %x, %v", p, c, err)
		}
		// The tag is the authentic one, so only the grammar refuses it.
		tag := rawTag(t, secretBytes(0), macInfo+string(p), msg)
		if r.Verify(p, msg, rawDigest("k1", tag)) {
			t.Errorf("Verify(%q) accepts", p)
		}
		if r.VerifyTag(p, "k1", msg, tag) {
			t.Errorf("VerifyTag(%q) accepts", p)
		}
		if v, err := r.Seal(p, []byte("owner"), msg); v != nil || err == nil {
			t.Errorf("Seal(%q) = %x, %v", p, v, err)
		}
		got, err := r.Open(p, []byte("owner"), unhex(t, sealedVector))
		wantRefused(t, fmt.Sprintf("Open(%q)", p), got, err)
	}
}

func TestPurpose_RegistryAccepted(t *testing.T) {
	t.Parallel()

	r := mustRing(t, key("k1", 0, keyring.Active))
	purposes := append(libraryPurposes(), "a", "z", "a.-_9z", keyring.Purpose(strings.Repeat("a", 64)),
		keyring.Purpose("attempt.limit."+strings.Repeat("n", 48)))
	for _, ending := range []string{".pair", ".ident", ".narrow", ".wide"} {
		purposes = append(purposes, keyring.Purpose("attempt.guard."+strings.Repeat("n", 40)+ending))
	}
	for _, p := range purposes {
		if d := mustDigest(t, r, p, []byte("abc")); !r.Verify(p, []byte("abc"), d) {
			t.Errorf("a digest for %q does not verify", p)
		}
	}
}
