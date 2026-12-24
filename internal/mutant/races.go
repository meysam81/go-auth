package mutant

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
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
	r.interleave(t, NewSeam, method, scenarios...)
}

func (r Races) interleave(t *testing.T, newSeam func() *Seam, method string, scenarios ...Scenario) {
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
				seam := newSeam()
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

// Concurrent makes callers calls of method at the same moment and requires that
// one answers nil and every other lost. It returns the caller that won.
func Concurrent(t *testing.T, method string, callers int, lost error, call func(caller int) error) int {
	t.Helper()
	errs := make([]error, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return OneWinner(t, fmt.Sprintf("%d concurrent calls of %s", callers, method), errs, lost)
}

// OneWinner requires one nil in errs, and lost in place of every other. It
// returns the index of the nil.
func OneWinner(t *testing.T, what string, errs []error, lost error) int {
	t.Helper()
	won, err := winner(errs, lost)
	if err != nil {
		t.Fatalf("%s: %v (it must be one atomic step, never a read then a write)", what, err)
	}
	return won
}

func winner(errs []error, lost error) (int, error) {
	won, others := []int{}, []error{}
	for i, err := range errs {
		if err == nil {
			won = append(won, i)
			continue
		}
		if !errors.Is(err, lost) {
			others = append(others, err)
		}
	}
	if len(others) > 0 {
		return 0, fmt.Errorf("%d answered another error than %q, the first: %w", len(others), lost.Error(), others[0])
	}
	if len(won) != 1 {
		return 0, fmt.Errorf("%d of %d succeeded, want exactly 1", len(won), len(errs))
	}
	return won[0], nil
}
