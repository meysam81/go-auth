package mutant

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Races is what a harness declares about the raced methods of its store: each
// one touches the data once, or runs the seam between two of its accesses.
type Races struct {
	Methods []string // the raced methods of the contract
	Atomic  []string // the ones the harness says touch the data once
	Seam    bool     // whether the harness gives a store with a seam
}

// Problems returns what is wrong with the declaration, one sentence each.
func (r Races) Problems() []string {
	var problems []string
	for _, name := range r.Atomic {
		if !slices.Contains(r.Methods, name) {
			problems = append(problems, fmt.Sprintf("Atomic names %q, which is no raced method of this contract (%s)", name, strings.Join(r.Methods, ", ")))
		}
	}
	for _, name := range r.Methods {
		if !r.Seam && !slices.Contains(r.Atomic, name) {
			problems = append(problems, fmt.Sprintf("Seam is nil and Atomic does not name %s: name it when it is one statement or one script, and give Seam when it is not", name))
		}
	}
	return problems
}

// Require runs the subtest Harness, which reports the problems of a harness,
// and ends t when there is one, also when a -run pattern leaves that subtest
// out.
func Require(t *testing.T, problems []string) {
	t.Helper()
	t.Run("Harness", func(t *testing.T) {
		for _, problem := range problems {
			t.Error(problem)
		}
	})
	if len(problems) > 0 {
		t.Fatalf("the harness is not complete, so the suite proves nothing: %s", strings.Join(problems, "; "))
	}
}

// Scenario forces two calls to interleave. Run opens a store that calls
// between between two data accesses, writes its fixtures through it, and hands
// race the two calls. It accepts what either order of them allows.
type Scenario struct {
	Name string
	Run  func(t *testing.T, between func(), race func(first, second func()))
}

// Interleave runs the scenarios of method as subtests of Interleaved<method>.
// It fails when the seam ran inside a method declared atomic, and when it ran in
// no scenario of any other: a method may need one access for a fresh key and two
// for a held one. An atomic method of a harness without a seam has no subtest.
func (r Races) Interleave(t *testing.T, method string, scenarios ...Scenario) {
	t.Helper()
	atomic := slices.Contains(r.Atomic, method)
	if atomic && !r.Seam {
		return
	}
	t.Run("Interleaved"+method, func(t *testing.T) {
		started, inside := 0, 0
		for _, sc := range scenarios {
			t.Run(sc.Name, func(t *testing.T) {
				started++
				seam := NewSeam()
				sc.Run(t, seam.Between, func(first, second func()) {
					t.Helper()
					ran, err := seam.Race(first, second)
					if ran {
						inside++
					}
					if err != nil {
						t.Fatal(err)
					}
				})
			})
		}
		// A -run pattern may have left scenarios out.
		if problem := judgeSeam(atomic, inside, started == len(scenarios)); problem != "" {
			t.Errorf("%s: %s", method, problem)
		}
	})
}

// judgeSeam returns what is wrong when the seam ran inside of a method in as
// many scenarios as inside says, or "".
func judgeSeam(atomic bool, inside int, all bool) string {
	switch {
	case atomic && inside > 0:
		return "Atomic names it, but the seam ran inside it: it touches the data more than once"
	case !atomic && inside == 0 && all:
		return "the seam never ran inside it: call between after its first data access and before its second, or name it in Atomic"
	}
	return ""
}
