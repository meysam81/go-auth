package attempttest

import (
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// The memory store behind an interface that hides what it does not name.
type (
	countsOnly struct{ attempt.Counter }
	withPeek   struct {
		attempt.Counter
		attempt.Peeker
	}
	withSweep struct {
		attempt.Counter
		attempt.Sweeper
	}
	withMarks struct {
		attempt.Counter
		attempt.Marks
	}
)

// limited is a store that implements exactly its capabilities.
type limited struct {
	name string
	has  Capabilities
	open func(*testing.T) attempt.Counter
}

func limitedStores() []limited {
	return []limited{
		{"None", Capabilities{}, func(*testing.T) attempt.Counter { return countsOnly{NewMemoryStore()} }},
		{"Peek", peeks, func(*testing.T) attempt.Counter { m := NewMemoryStore(); return withPeek{m, m} }},
		{"Sweep", sweeps, func(*testing.T) attempt.Counter { m := NewMemoryStore(); return withSweep{m, m} }},
		{"Marks", marks, func(*testing.T) attempt.Counter { m := NewMemoryStore(); return withMarks{m, m} }},
	}
}

func TestCapabilities_EachAloneAndNonePass(t *testing.T) {
	t.Parallel()
	const core, peek, sweep, mark = 15, 4, 4, 7
	want := map[string]int{"None": core, "Peek": core + peek, "Sweep": core + sweep, "Marks": core + mark}
	for _, s := range limitedStores() {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			atomic := []string{"Hit"}
			if s.has.Sweep {
				atomic = bothAtomic
			}
			var ran []string
			Suite(Harness{Capabilities: s.has, Atomic: atomic, New: func(sub *testing.T) attempt.Counter {
				if sub != t { // the call before the subtests checks the capabilities
					ran = append(ran, strings.TrimPrefix(sub.Name(), t.Name()+"/"))
				}
				return s.open(sub)
			}})(t)
			if len(ran) != want[s.name] {
				t.Errorf("%d subtests ran, want %d: %v", len(ran), want[s.name], ran)
			}
			for _, tc := range allSubtests() {
				if runs := slices.Contains(ran, tc.name); runs != s.has.covers(tc.needs) {
					t.Errorf("%s, which needs %+v: ran = %v", tc.name, tc.needs, runs)
				}
			}
		})
	}
}

// A capability that is offered and not declared would go untested, and one that
// is declared and missing cannot be tested.
func miscapabilities() []mutant.Mutant {
	rows := make([]mutant.Mutant, 0, 6)
	bad := func(name string, h Harness) {
		h.Atomic = []string{"Hit"}
		if h.Capabilities.Sweep {
			h.Atomic = bothAtomic
		}
		rows = append(rows, mutant.Mutant{Name: name, Fails: "Harness", Suite: Suite(h)})
	}
	stores := limitedStores()
	for _, s := range stores[1:] {
		bad(s.name+"DeclaredAndMissing", Harness{New: stores[0].open, Capabilities: s.has})
		bad(s.name+"OfferedAndUndeclared", Harness{New: s.open})
	}
	return rows
}

func TestCapabilities_CheckedBothWays(t *testing.T) {
	t.Parallel()
	mutant.Run(t, miscapabilities()...)
}

// The stores of Seam are checked as the ones of New are.
func TestCapabilities_CheckedOnTheSeam(t *testing.T) {
	t.Parallel()
	stores := limitedStores()
	seam := func(*testing.T, func()) attempt.Counter { return NewMemoryStore() }
	mutant.Run(t, mutant.Mutant{Name: "SeamOffersMore", Fails: "Harness", Suite: Suite(Harness{
		New: stores[0].open, Seam: seam, Atomic: []string{"Hit"},
	})})
}
