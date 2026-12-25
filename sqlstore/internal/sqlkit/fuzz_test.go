package sqlkit_test

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/sqlstore/internal/sqlkit"
)

// What the rule for keys lets through must be storable by every database.
func FuzzCheckKey(f *testing.F) {
	for _, s := range []string{"", "a", "a\x00", "\xff", strings.Repeat("a", 255), strings.Repeat("a", 256), strings.Repeat("é", 128), "\xed\xa0\x80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := len(s) >= 1 && len(s) <= 255 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
		if err := sqlkit.CheckKey("id", s); (err == nil) != want {
			t.Fatalf("CheckKey(%q) = %v, want accepted %v", s, err, want)
		}
		if err := sqlkit.CheckSubject(s); (err == nil) != want {
			t.Fatalf("CheckSubject(%q) = %v, want accepted %v", s, err, want)
		}
	})
}

// An instant is never stored later than it is, never as the zero one, and never
// wrapped around: now >= expiry stays true in the columns.
func FuzzInstant(f *testing.F) {
	for _, s := range []int64{0, -1, 1, 1767323045, 9223372036854, 9223372036855, -9223372036855, -62135596800, 1<<63 - 1, -1 << 63} {
		f.Add(s, int64(0), s, int64(999))
	}
	f.Fuzz(func(t *testing.T, as, an, bs, bn int64) {
		a, b := time.Unix(as, an), time.Unix(bs, bn)
		va, errA := sqlkit.Instant(a)
		vb, errB := sqlkit.Instant(b)
		if errA == nil {
			back := sqlkit.Time(va)
			if back.After(a) || a.Sub(back) >= time.Microsecond || back.IsZero() {
				t.Fatalf("Instant(%v) = %d, which reads %v", a, va, back)
			}
		} else if va != 0 {
			t.Fatalf("Instant(%v) = %d beside %v", a, va, errA)
		}
		if errA == nil && errB == nil && (!a.Before(b) && va < vb) {
			t.Fatalf("%v is not before %v, but %d < %d", a, b, va, vb)
		}
	})
}
