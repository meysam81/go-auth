package verdicts_test

import (
	"errors"
	"fmt"
	"maps"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/store"
)

// What the bytes of an input build an error from, the last one built on top.
const (
	leafSentinel = iota // the next byte says which one
	leafMissing
	leafPlain
	leafAnswering // the next byte says for which one
	wrapped
	flattened // its text alone
	joined    // the two on top
	twoWrapped
	kinds
)

// node is an error and what whoever walks its tree finds in it.
type node struct {
	err   error
	finds map[error]bool
}

func both(a, b node, err error) node {
	finds := maps.Clone(a.finds)
	maps.Copy(finds, b.finds)
	return node{err, finds}
}

// built makes one error of the input, or none. It keeps the size of the tree small.
func built(input []byte, sentinels []error) (node, bool) {
	var stack []node
	push := func(n node) { stack = append(stack, n) }
	pop := func() node {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return n
	}
	for i := 0; i < min(len(input), 64); i++ {
		which := func() error {
			i++
			if i < len(input) {
				return sentinels[int(input[i])%len(sentinels)]
			}
			return sentinels[0]
		}
		switch op := input[i] % kinds; {
		case op == leafSentinel:
			s := which()
			push(node{s, map[error]bool{s: true}})
		case op == leafMissing:
			push(node{store.ErrNotFound, map[error]bool{store.ErrNotFound: true}})
		case op == leafPlain:
			push(node{errors.New("plain"), map[error]bool{}})
		case op == leafAnswering:
			s := which()
			push(node{answering{s}, map[error]bool{s: true}})
		case len(stack) == 0:
		case op == wrapped:
			n := pop()
			push(node{fmt.Errorf("wrapped: %w", n.err), n.finds})
		case op == flattened:
			push(node{errors.New(pop().err.Error()), map[error]bool{}})
		case len(stack) == 1:
		case op == joined:
			b, a := pop(), pop()
			push(both(a, b, errors.Join(a.err, b.err)))
		default:
			b, a := pop(), pop()
			push(both(a, b, fmt.Errorf("%w, and %w", a.err, b.err)))
		}
	}
	if len(stack) == 0 {
		return node{}, false
	}
	return pop(), true
}

// Is and Outage agree with a walk of the tree the error was built as.
func FuzzOutage_AgreesWithAPlainModel(f *testing.F) {
	for _, seed := range [][]byte{
		{leafSentinel, 3},
		{leafMissing},
		{leafPlain, wrapped},
		{leafMissing, leafSentinel, 1, joined},
		{leafSentinel, 1, leafMissing, joined},
		{leafSentinel, 0, leafSentinel, 5, twoWrapped},
		{leafAnswering, 4, leafMissing, joined},
		{leafSentinel, 2, wrapped, leafPlain, joined, wrapped, leafMissing, twoWrapped, wrapped},
		{leafSentinel, 2, flattened, leafMissing, joined},
	} {
		f.Add(seed)
	}
	sentinels := verdicts.All()
	f.Fuzz(func(t *testing.T, input []byte) {
		n, ok := built(input, sentinels)
		if !ok {
			return
		}
		carried := 0
		for _, s := range sentinels {
			if n.finds[s] {
				carried++
			}
		}
		for _, named := range append(sentinels[:len(sentinels):len(sentinels)], store.ErrNotFound) {
			others := carried
			if named != store.ErrNotFound && n.finds[named] { //nolint:errorlint // the identity of the sentinel
				others--
			}
			if got, want := verdicts.Is(n.err, named), n.finds[named] && others == 0; got != want {
				t.Fatalf("Is(%q, %v) = %v, want %v", n.err, named, got, want)
			}
		}
		got := verdicts.Outage(n.err)
		if got.Error() != n.err.Error() {
			t.Fatalf("Outage(%q) = %q: another text", n.err, got)
		}
		if carried == 0 {
			if got != n.err && !errors.Is(got, n.err) { //nolint:errorlint // the value itself
				t.Fatalf("Outage(%q) is another error although nothing is in it", n.err)
			}
			return
		}
		matchesNone(t, "Outage of what carries a sentinel", got)
	})
}
