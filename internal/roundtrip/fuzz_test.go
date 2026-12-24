package roundtrip

import (
	"testing"
	"time"
)

// Two instants match exactly when less than a microsecond separates them,
// whatever their zones.
func FuzzDiff_Instant(f *testing.F) {
	for _, offset := range []int64{0, 1, -1, 999, -999, 1000, -1000} {
		f.Add(int64(4_102_444_800), int64(123_457_789), offset, 14*3600)
		f.Add(int64(-62_135_596_800), int64(0), offset, -12*3600)
	}
	f.Fuzz(func(t *testing.T, seconds, nanoseconds, offset int64, zone int) {
		type rec struct{ At time.Time }
		at := time.Unix(seconds%(1<<40), nanoseconds%1_000_000_000).UTC()
		other := at.Add(time.Duration(offset)).In(time.FixedZone("", zone%86_400))
		want := ""
		if offset <= -1000 || offset >= 1000 {
			want = "At"
		}
		if got := Diff(rec{at}, rec{other}); got != want {
			t.Fatalf("Diff of two instants %d ns apart = %q, want %q", offset, got, want)
		}
		if got := Diff(rec{other}, rec{at}); got != want {
			t.Fatalf("Diff the other way, %d ns apart = %q, want %q", offset, got, want)
		}
	})
}
