//nolint:misspell // Equalise is the published name of a method
package hash_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/hash"
)

// The band the median duration of a case must keep to, as a multiple of the
// median of Equalise, and how the medians are taken.
const (
	lowestRatio, highestRatio = 0.8, 1.25
	durationRounds            = 41
	durationTries             = 3
)

// durationCase is one call whose time must not tell it from the others.
type durationCase struct {
	name string
	call func(t *testing.T)
}

// slowPolicy has the costs of a deployment that imports bcrypt and once wrote
// argon2id at t=3.
func slowPolicy(t *testing.T) *hash.Policy {
	t.Helper()
	if raceEnabled || testing.Short() {
		t.Skip("durations are compared without the race detector and without -short, in a step of their own")
	}
	return realPolicy(t, func(c *hash.Config) {
		c.Bcrypt = hash.ImportBcrypt(10)
		c.Other = hash.StoredAlso(set(19456, 3, 1))
	})
}

func verifying(p *hash.Policy, name, password, encoded string, match bool) durationCase {
	return durationCase{name, func(t *testing.T) {
		t.Helper()
		if _, err := p.Verify(t.Context(), []byte(password), encoded); (err == nil) != match || (err != nil && !errors.Is(err, hash.ErrMismatch)) {
			t.Fatalf("%s: Verify: %v", name, err)
		}
	}}
}

// requireTimeOfEqualise measures the cases beside Equalise, and those outside the
// band again, and fails when a case is outside in every try. A difference in work
// is there every time; the disturbance of a busy machine is not. Only ratios
// count, never a number of seconds.
func requireTimeOfEqualise(t *testing.T, p *hash.Policy, cases []durationCase) {
	t.Helper()
	equalise := durationCase{"Equalise", func(t *testing.T) {
		t.Helper()
		if err := p.Equalise(t.Context(), []byte("password")); !errors.Is(err, hash.ErrMismatch) {
			t.Fatal(err)
		}
	}}
	outside := alwaysOutside(len(cases), func(which []int) []float64 {
		measured := append(make([]durationCase, 0, 1+len(which)), equalise)
		for _, i := range which {
			measured = append(measured, cases[i])
		}
		ratios := ratiosToFirst(measure(t, measured))
		for i, c := range measured {
			t.Logf("%-32s %.3f", c.name, ratios[i])
		}
		return ratios[1:]
	})
	for _, i := range outside {
		t.Errorf("%s does not take the time of Equalise: outside %v to %v times it in %d tries", cases[i].name, lowestRatio, highestRatio, durationTries)
	}
}

// measure returns the durations of each case. Every round runs each case once and
// starts one case later than the round before, so that a change of the load meets
// all of them alike.
func measure(t *testing.T, cases []durationCase) [][]time.Duration {
	t.Helper()
	took := make([][]time.Duration, len(cases))
	for round := range durationRounds {
		for i := range cases {
			at := (round + i) % len(cases)
			start := time.Now()
			cases[at].call(t)
			took[at] = append(took[at], time.Since(start))
		}
	}
	return took
}

// ratiosToFirst returns the median of each case over the median of the first.
func ratiosToFirst(took [][]time.Duration) []float64 {
	ratios := make([]float64, len(took))
	for i := range took {
		ratios[i] = float64(median(took[i])) / float64(median(took[0]))
	}
	return ratios
}

func median(d []time.Duration) time.Duration {
	d = slices.Clone(d)
	slices.Sort(d)
	return d[len(d)/2]
}

// alwaysOutside returns which of n cases are outside the band in every try. ratios
// measures the cases it is given; a case that was inside once is not given again.
func alwaysOutside(n int, ratios func(which []int) []float64) []int {
	left := make([]int, n)
	for i := range left {
		left[i] = i
	}
	for try := 0; try < durationTries && len(left) > 0; try++ {
		var outside []int
		for i, ratio := range ratios(left) {
			if ratio < lowestRatio || ratio > highestRatio {
				outside = append(outside, left[i])
			}
		}
		left = outside
	}
	return left
}

func TestDurationJudge(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		tries    [][]float64 // of every case, measured or not
		want     []int
		measured []int // how many cases each try measures
	}{
		"0.79":                       {[][]float64{{0.79}, {0.79}, {0.79}}, []int{0}, []int{1, 1, 1}},
		"0.8":                        {[][]float64{{0.8}}, nil, []int{1}},
		"1.25":                       {[][]float64{{1.25}}, nil, []int{1}},
		"1.26":                       {[][]float64{{1.26}, {1.26}, {1.26}}, []int{0}, []int{1, 1, 1}},
		"outside once":               {[][]float64{{2, 1}, {1, 1}}, nil, []int{2, 1}},
		"outside twice":              {[][]float64{{2, 1}, {0.5, 1}, {1, 1}}, nil, []int{2, 1, 1}},
		"outside three times":        {[][]float64{{1, 2}, {1, 0.5}, {1, 1.3}}, []int{1}, []int{2, 1, 1}},
		"two cases, never the same":  {[][]float64{{2, 1}, {1, 2}}, nil, []int{2, 1}},
		"two cases, both every time": {[][]float64{{2, 0.5}, {2, 0.5}, {2, 0.5}}, []int{0, 1}, []int{2, 2, 2}},
	} {
		var measured []int
		got := alwaysOutside(len(tc.tries[0]), func(which []int) []float64 {
			try := tc.tries[len(measured)]
			measured = append(measured, len(which))
			ratios := make([]float64, 0, len(which))
			for _, i := range which {
				ratios = append(ratios, try[i])
			}
			return ratios
		})
		if !slices.Equal(got, tc.want) || !slices.Equal(measured, tc.measured) {
			t.Errorf("%s: cases %v are outside, want %v; the tries measured %v cases, want %v", name, got, tc.want, measured, tc.measured)
		}
	}
	took := [][]time.Duration{{3, 1, 200}, {6, 5, 900}, {1, 1, 1}}
	if got, want := ratiosToFirst(took), []float64{1, 2, 1.0 / 3}; !slices.Equal(got, want) {
		t.Errorf("ratios %v, want %v", got, want)
	}
	if took[0][0] != 3 {
		t.Error("the durations were sorted in place")
	}
}

// Attack: a list of addresses is sorted by the time a sign-in takes into those
// with an account, those imported and those that never signed in again (CWE-208).
//
//nolint:paralleltest // it compares durations: nothing else may run beside it
func TestAccountKindIsNotVisibleInTime(t *testing.T) {
	p := slowPolicy(t)
	listed := hash.MadeString(p, "password", set(19456, 3, 1), 16, 32)
	requireTimeOfEqualise(t, p, []durationCase{
		verifying(p, "an unreadable string", "password", "unreadable", false),
		verifying(p, "no string", "password", "", false),
		verifying(p, "a current string", "password", hash.GoldenRecommended, true),
		verifying(p, "a string at the listed set", "password", listed, true),
		verifying(p, "a bcrypt string at dummyCost", "password", hash.GoldenBcrypt10, true),
	})
}

// Attack: past the sign-in ceiling, where Equalise stands in for Verify, the time
// tells whether the ceiling was reached, or whether the guess was right (CWE-208).
//
//nolint:paralleltest // it compares durations: nothing else may run beside it
func TestEqualiseTakesTheTimeOfACompare(t *testing.T) {
	p := slowPolicy(t)
	listed := hash.MadeString(p, "password", set(19456, 3, 1), 16, 32)
	cases := make([]durationCase, 0, 6)
	for _, s := range []struct{ name, encoded string }{
		{"current", hash.GoldenRecommended}, {"listed", listed}, {"bcrypt", hash.GoldenBcrypt10},
	} {
		cases = append(cases,
			verifying(p, s.name+", right password", "password", s.encoded, true),
			verifying(p, s.name+", wrong password", "passwore", s.encoded, false))
	}
	requireTimeOfEqualise(t, p, cases)
}
