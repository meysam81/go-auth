package mutant

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRaces_Problems(t *testing.T) {
	t.Parallel()
	methods := []string{"Put", "Take"}
	for _, tc := range []struct {
		why  string
		r    Races
		want []string // the start of each problem
	}{
		{"all atomic, no seam", Races{methods, methods, false}, nil},
		{"none atomic, a seam", Races{methods, nil, true}, nil},
		{"all atomic, a seam", Races{methods, methods, true}, nil},
		{"one undeclared", Races{methods, []string{"Put"}, false}, []string{"Seam is nil and Atomic does not name Take"}},
		{"nothing declared", Races{methods, nil, false}, []string{"Seam is nil and Atomic does not name Put", "Seam is nil and Atomic does not name Take"}},
		{"an unknown name", Races{methods, []string{"put"}, true}, []string{`Atomic names "put"`}},
	} {
		got := tc.r.Problems()
		if !slices.EqualFunc(got, tc.want, strings.HasPrefix) {
			t.Errorf("%s: Problems = %q, want %q", tc.why, got, tc.want)
		}
	}
}

// interleave returns the suite of a method M in which the seam runs in the
// scenarios reached names, of A and B, and counts the scenarios in ran.
func interleave(r Races, ran *int, reached ...string) func(*testing.T) {
	r.Methods = []string{"M"}
	scenario := func(name string) Scenario {
		return Scenario{Name: name, Run: func(t *testing.T, between func(), race func(first, second func())) {
			*ran++
			calls := 0
			race(func() {
				calls++
				if slices.Contains(reached, name) {
					between()
				}
			}, func() { calls++ })
			if calls != 2 {
				t.Fatalf("%d calls ran, want 2", calls)
			}
		}}
	}
	return func(t *testing.T) { r.Interleave(t, "M", scenario("A"), scenario("B")) }
}

func TestRaces_InterleaveAcceptsWhatIsDeclared(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		why     string
		r       Races
		reached []string
		ran     int // scenarios
	}{
		{"AtomicNeverReached", Races{Atomic: []string{"M"}, Seam: true}, nil, 2},
		{"ReachedInOneScenario", Races{Seam: true}, []string{"B"}, 2},
		{"AtomicWithoutASeamHasNoSubtest", Races{Atomic: []string{"M"}}, []string{"A", "B"}, 0},
	} {
		t.Run(tc.why, func(t *testing.T) {
			t.Parallel()
			ran := 0
			interleave(tc.r, &ran, tc.reached...)(t)
			if ran != tc.ran {
				t.Fatalf("%d scenarios ran, want %d", ran, tc.ran)
			}
		})
	}
}

func TestJudgeSeam(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		atomic bool
		inside int
		all    bool
		want   string // the start of the problem
	}{
		{true, 0, true, ""},
		{true, 1, true, "Atomic names it"},
		{true, 1, false, "Atomic names it"},
		{false, 0, true, "the seam never ran"},
		{false, 0, false, ""}, // a -run pattern left out the scenario that reaches it
		{false, 1, true, ""},
		{false, 2, false, ""},
	} {
		got := judgeSeam(tc.atomic, tc.inside, tc.all)
		if (got == "") != (tc.want == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("judgeSeam(%v, %d, %v) = %q, want %q", tc.atomic, tc.inside, tc.all, got, tc.want)
		}
	}
}

func TestRaces_InterleaveRefusesTheRest(t *testing.T) {
	t.Parallel()
	Run(t,
		Mutant{Name: "SeamNeverRan", Fails: "InterleavedM", Suite: interleave(Races{Seam: true}, new(int))},
		Mutant{Name: "SeamInsideAtomic", Fails: "InterleavedM", Suite: interleave(Races{Atomic: []string{"M"}, Seam: true}, new(int), "A")},
	)
}

// A competitor that never finishes has recorded no outcome, so a scenario that
// went on would judge zero values.
func TestRaces_InterleaveStuckCompetitorFails(t *testing.T) {
	t.Parallel()
	hasty := func() *Seam { return &Seam{window: time.Millisecond, grace: 20 * time.Millisecond} }
	Run(t, Mutant{Name: "Stuck", Fails: "InterleavedM/A", Suite: func(t *testing.T) {
		Races{Methods: []string{"M"}, Seam: true}.interleave(t, hasty, "M", Scenario{
			Name: "A",
			Run: func(t *testing.T, between func(), race func(first, second func())) {
				race(between, func() { <-t.Context().Done() })
			},
		})
	}})
}

func TestRequire(t *testing.T) {
	t.Parallel()
	Run(t, Mutant{Name: "OneProblem", Fails: "Harness", Suite: func(t *testing.T) { Require(t, []string{"New is nil"}) }})
}

// The attack: a harness that is wired wrongly, run with a pattern that leaves
// out the subtest which says so.
func TestRequire_LeftOutStillFails(t *testing.T) {
	t.Parallel()
	if _, child := os.LookupEnv(envName); child {
		Require(t, []string{"New is nil"})
		t.Run("Other", func(*testing.T) {})
		return
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestRequire_LeftOutStillFails$/^Other$") //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), envName+"=left_out")
	if output, exit := cmd.CombinedOutput(); exit == nil || !strings.Contains(string(output), "New is nil") {
		t.Fatalf("a suite with a problem passed under a -run pattern (%v):\n%s", exit, output)
	}
}

func TestWinner(t *testing.T) {
	t.Parallel()
	lost, other := errors.New("lost"), errors.New("busy")
	wrapped := fmt.Errorf("insert: %w", lost)
	for _, tc := range []struct {
		why  string
		errs []error
		won  int
		want string // the start of the error
	}{
		{"the first", []error{nil, lost, wrapped}, 0, ""},
		{"the last", []error{wrapped, lost, nil}, 2, ""},
		{"two", []error{nil, lost, nil}, 0, "2 of 3 succeeded"},
		{"none", []error{lost, lost}, 0, "0 of 2 succeeded"},
		{"another error", []error{nil, other, lost}, 0, `1 answered another error than "lost", the first: busy`},
	} {
		won, err := winner(tc.errs, lost)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.why, err)
		case tc.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.want)):
			t.Errorf("%s: error = %v, want %q", tc.why, err, tc.want)
		case won != tc.won:
			t.Errorf("%s: winner = %d, want %d", tc.why, won, tc.won)
		}
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	lost := errors.New("lost")
	var claimed atomic.Bool
	var claimedBy atomic.Int32
	won := Concurrent(t, "M", 8, lost, func(caller int) error {
		if !claimed.CompareAndSwap(false, true) {
			return lost
		}
		claimedBy.Store(int32(caller)) //nolint:gosec // G115: below 8
		return nil
	})
	if won != int(claimedBy.Load()) {
		t.Fatalf("Concurrent returned caller %d, but %d won", won, claimedBy.Load())
	}
}

func TestConcurrent_TwoWinnersFail(t *testing.T) {
	t.Parallel()
	Run(t, Mutant{Name: "BothWin", Fails: "Race", Suite: func(t *testing.T) {
		t.Run("Race", func(t *testing.T) { //nolint:paralleltest // it runs alone in a child
			Concurrent(t, "M", 2, errors.New("lost"), func(int) error { return nil })
		})
	}})
}
