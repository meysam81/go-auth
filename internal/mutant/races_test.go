package mutant

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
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
// scenarios reached names, of A and B.
func interleave(r Races, reached ...string) func(*testing.T) {
	r.Methods = []string{"M"}
	scenario := func(name string) Scenario {
		return Scenario{Name: name, Run: func(t *testing.T, between func(), race func(first, second func())) {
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
		why string
		run func(*testing.T)
	}{
		{"AtomicNeverReached", interleave(Races{Atomic: []string{"M"}, Seam: true})},
		{"ReachedInOneScenario", interleave(Races{Seam: true}, "B")},
		{"AtomicWithoutASeamHasNoSubtest", interleave(Races{Atomic: []string{"M"}}, "A", "B")},
	} {
		t.Run(tc.why, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}

func TestRaces_InterleaveRefusesTheRest(t *testing.T) {
	t.Parallel()
	Run(t,
		Mutant{Name: "SeamNeverRan", Fails: "InterleavedM", Suite: interleave(Races{Seam: true})},
		Mutant{Name: "SeamInsideAtomic", Fails: "InterleavedM", Suite: interleave(Races{Atomic: []string{"M"}, Seam: true}, "A")},
	)
}

func TestRequire(t *testing.T) {
	t.Parallel()
	Run(t, Mutant{Name: "OneProblem", Fails: "Harness", Suite: func(t *testing.T) { Require(t, []string{"New is nil"}) }})
}

// The attack: a harness that is wired wrongly, run with a pattern that leaves
// out the subtest which says so.
func TestRequire_FilteredOutStillFails(t *testing.T) {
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
	cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestRequire_FilteredOutStillFails$/^Other$") //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), envName+"=filtered")
	if output, exit := cmd.CombinedOutput(); exit == nil || !strings.Contains(string(output), "New is nil") {
		t.Fatalf("a suite with a problem passed under a -run pattern (%v):\n%s", exit, output)
	}
}
