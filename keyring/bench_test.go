package keyring_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

func fourKeys(tb testing.TB) *keyring.Ring {
	tb.Helper()
	const v = keyring.VerifyOnly
	return mustRing(tb, key("k1", 0, keyring.Active), key("k2", 40, v), key("k3", 80, v), key("k4", 120, v))
}

// benchMessage has the size of a session token.
var benchMessage = []byte("0123456789abcdef0123456789abcdef0123456789a")

func BenchmarkDigest(b *testing.B) {
	r := fourKeys(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Digest("session.token", benchMessage); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCandidates(b *testing.B) {
	r := fourKeys(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Candidates("session.token", benchMessage); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	r := fourKeys(b)
	d := mustDigest(b, r, "session.token", benchMessage)
	b.ReportAllocs()
	for b.Loop() {
		if !r.Verify("session.token", benchMessage, d) {
			b.Fatal("refused")
		}
	}
}

func BenchmarkVerifyTag(b *testing.B) {
	r := fourKeys(b)
	tag := mustDigest(b, r, "jwtx.access", benchMessage).Tag()
	b.ReportAllocs()
	for b.Loop() {
		if !r.VerifyTag("jwtx.access", "k1", benchMessage, tag) {
			b.Fatal("refused")
		}
	}
}

func BenchmarkDigestEqual(b *testing.B) {
	r := fourKeys(b)
	first, second := mustDigest(b, r, "session.token", benchMessage), mustDigest(b, r, "session.token", benchMessage)
	b.ReportAllocs()
	for b.Loop() {
		if !first.Equal(second) {
			b.Fatal("differs")
		}
	}
}

func BenchmarkSeal(b *testing.B) {
	r := fourKeys(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Seal("totp.secret", []byte("owner"), benchMessage); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	r := fourKeys(b)
	s := mustSeal(b, r, "totp.secret", []byte("owner"), benchMessage)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Open("totp.secret", []byte("owner"), s); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFrame(b *testing.B) {
	owner, name := []byte("owner"), []byte("name")
	b.ReportAllocs()
	for b.Loop() {
		keyring.Frame(owner, name, benchMessage)
	}
}
