package attempt_test

import (
	"testing"

	"github.com/meysam81/go-auth/v2/attempt"
)

func TestCount_ExceedsAndReached(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		n, limit         int
		exceeds, reached bool
	}{
		{4, 5, false, false},
		{5, 5, false, true},
		{6, 5, true, true},
		{0, 1, false, false}, // no window is open
		{1, 1, false, true},
		{2, 1, true, true},
	} {
		c := attempt.Count{N: tc.n}
		if got := c.Exceeds(tc.limit); got != tc.exceeds {
			t.Errorf("Count %d Exceeds(%d) = %v, want %v", tc.n, tc.limit, got, tc.exceeds)
		}
		if got := c.Reached(tc.limit); got != tc.reached {
			t.Errorf("Count %d Reached(%d) = %v, want %v", tc.n, tc.limit, got, tc.reached)
		}
	}
}
