package keyring_test

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

func fuzzRing(tb testing.TB) *keyring.Ring {
	tb.Helper()
	return mustRing(tb, key("k1", 0, keyring.Active), key("k2", 40, keyring.VerifyOnly))
}

// damaged returns b cut by one byte and b with one bit flipped in each field.
func damaged(b []byte, offsets ...int) [][]byte {
	out := append(make([][]byte, 0, 1+len(offsets)), b[:len(b)-1])
	for _, at := range offsets {
		flipped := bytes.Clone(b)
		flipped[at] ^= 1
		out = append(out, flipped)
	}
	return out
}

func FuzzOpen(f *testing.F) {
	type triple struct {
		purpose, aad, sealed string
	}
	nonce := bytes.Repeat([]byte{0xa5}, 24)
	issued := map[triple]string{}
	for _, v := range []struct {
		id        string
		seed      byte
		purpose   keyring.Purpose
		plaintext string
	}{
		{"k1", 0, "totp.secret", "a shared secret"},
		{"k2", 40, "totp.secret", "a shared secret"},
		{"k1", 0, "session.attrs", ""},
	} {
		s, err := keyring.SealWithNonce(v.id, secretBytes(v.seed), nonce, v.purpose, []byte("owner"), []byte(v.plaintext))
		if err != nil {
			f.Fatal(err)
		}
		issued[triple{string(v.purpose), "owner", string(s)}] = v.plaintext
		f.Add(string(v.purpose), []byte("owner"), []byte(s))
		for _, b := range damaged(s, 0, 1, 2, 4, 28, len(s)-1) {
			f.Add(string(v.purpose), []byte("owner"), b)
		}
	}
	vector := unhex(f, sealedVector)
	issued[triple{"totp.secret", "owner", string(vector)}] = "hello"
	f.Add("totp.secret", []byte("owner"), vector)
	f.Add("totp.secret", []byte{}, vector)
	f.Add("Totp.secret", []byte("owner"), vector)
	for _, b := range malformedHeaders(vector[4:]) {
		f.Add("totp.secret", []byte("owner"), b)
	}

	r := fuzzRing(f)
	f.Fuzz(func(t *testing.T, purpose string, aad, sealed []byte) {
		got, err := r.Open(keyring.Purpose(purpose), aad, sealed)
		if err != nil {
			wantRefused(t, "fuzz", got, err)
			return
		}
		want, ok := issued[triple{purpose, string(aad), string(sealed)}]
		if !ok || string(got) != want {
			t.Errorf("opened a value nobody sealed: purpose %q, owner %q, value %x, plaintext %q", purpose, aad, sealed, got)
		}
	})
}

// wellFormed reads a persisted value a second way, sharing no code with the
// package. It returns the key id and the size of what follows it.
func wellFormed(b []byte) (id string, body int, ok bool) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	if len(b) < 3 || b[0] != 1 || b[1] < 1 || b[1] > 32 || len(b)-2 < int(b[1]) {
		return "", 0, false
	}
	id = string(b[2 : 2+int(b[1])])
	return id, len(b) - 2 - len(id), strings.Trim(id, alphabet) == ""
}

func FuzzParseDigest(f *testing.F) {
	r := fuzzRing(f)
	msg := []byte("abc")
	genuine := [][]byte{
		unhex(f, digestVector),
		rawDigest("k2", rawTag(f, secretBytes(40), macInfo+"session.token", msg)),
	}
	for _, d := range genuine {
		f.Add(d)
		for _, b := range damaged(d, 0, 1, 2, 4, len(d)-1) {
			f.Add(b)
		}
	}
	for _, b := range malformedHeaders(genuine[0][4:]) {
		f.Add(b)
	}
	f.Add(unhex(f, sealedVector))

	f.Fuzz(func(t *testing.T, b []byte) {
		id, body, ok := wellFormed(b)
		d, s := keyring.Digest(b), keyring.Sealed(b)

		isDigest := ok && body == 32
		if got, gotOK := d.KeyID(); gotOK != isDigest || (gotOK && got != id) || (!gotOK && got != "") {
			t.Errorf("Digest.KeyID() = %q, %v, want %q, %v", got, gotOK, id, isDigest)
		}
		if tag := d.Tag(); (tag != nil) != isDigest || (isDigest && !bytes.Equal(tag, b[len(b)-32:])) {
			t.Errorf("Tag() = %x", tag)
		}
		if got := d.Equal(bytes.Clone(b)); got != isDigest {
			t.Errorf("a digest equals its copy = %v, want %v", got, isDigest)
		}

		isSealed := ok && body >= 40
		if got, gotOK := s.KeyID(); gotOK != isSealed || (gotOK && got != id) || (!gotOK && got != "") {
			t.Errorf("Sealed.KeyID() = %q, %v, want %q, %v", got, gotOK, id, isSealed)
		}

		want := slices.ContainsFunc(genuine, func(g []byte) bool { return bytes.Equal(g, b) })
		if got := r.Verify("session.token", msg, d); got != want {
			t.Errorf("Verify = %v, want %v", got, want)
		}
	})
}

// unframe reverses Frame.
func unframe(b []byte) ([][]byte, bool) {
	var parts [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint32(b))
		if len(b)-4 < n {
			return nil, false
		}
		parts = append(parts, b[4:4+n])
		b = b[4+n:]
	}
	return parts, true
}

func FuzzFrame_Injective(f *testing.F) {
	f.Add([]byte("a"), []byte("bc"), []byte(nil), uint8(2))
	f.Add([]byte(nil), []byte(nil), []byte(nil), uint8(0))
	f.Add(keyring.Frame([]byte("a")), []byte("b"), []byte("c"), uint8(4))
	f.Fuzz(func(t *testing.T, a, b, c []byte, cut uint8) {
		framed := keyring.Frame(a, b, c)
		parts, ok := unframe(framed)
		if !ok || !slices.EqualFunc(parts, [][]byte{a, b, c}, bytes.Equal) {
			t.Fatalf("Frame(%x, %x, %x) = %x reads back as %x", a, b, c, framed, parts)
		}
		joined := slices.Concat(a, b)
		at := int(cut) % (len(joined) + 1)
		if at != len(a) && bytes.Equal(framed, keyring.Frame(joined[:at], joined[at:], c)) {
			t.Errorf("(%x, %x) cut at %d shares the encoding %x", a, b, at, framed)
		}
	})
}

var purposeGrammar = regexp.MustCompile(`\A[a-z][a-z0-9._-]{0,63}\z`)

func FuzzRing_RoundTrip(f *testing.F) {
	for _, p := range append(keyring.InvalidPurposes(), libraryPurposes()...) {
		f.Add(string(p), []byte("owner"), []byte("message"))
	}
	f.Add("app.x", []byte{}, []byte("message"))
	f.Add("app.x", []byte("owner"), []byte{})

	r := fuzzRing(f)
	f.Fuzz(func(t *testing.T, purpose string, aad, msg []byte) {
		p := keyring.Purpose(purpose)
		usable := purposeGrammar.MatchString(purpose)

		d, err := r.Digest(p, msg)
		if (err == nil) != usable || (d != nil) != usable || r.Verify(p, msg, d) != usable {
			t.Errorf("purpose %q: Digest = %x, %v", p, d, err)
		}
		candidates, err := r.Candidates(p, msg)
		if (err == nil) != usable || (len(candidates) == 2) != usable {
			t.Errorf("purpose %q: Candidates = %x, %v", p, candidates, err)
		}

		sealable := usable && len(aad) > 0
		s, err := r.Seal(p, aad, msg)
		if (err == nil) != sealable || (s != nil) != sealable {
			t.Fatalf("purpose %q, owner %q: Seal = %x, %v", p, aad, s, err)
		}
		got, err := r.Open(p, aad, s)
		if !sealable {
			wantRefused(t, "nothing sealed", got, err)
		} else if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("purpose %q, owner %q: Open = %x, %v, want %x", p, aad, got, err, msg)
		}
	})
}
