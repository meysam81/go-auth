package amr_test

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

func ids(ss ...string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = []byte(s)
	}
	return out
}

func held(ss ...string) amr.Inputs { return amr.Held(ids(ss...)...) }

// probes are the ids every comparison of two Inputs asks about.
var probes = []string{"", "a", "ab", "b", "c", "abc", "ab\x00", "\x00"}

// describe renders the answer of every method, so that two values that print
// the same cannot be told apart by a caller.
func describe(in amr.Inputs) string {
	contained := []string{}
	for _, p := range probes {
		if in.Contains([]byte(p)) {
			contained = append(contained, p)
		}
	}
	return fmt.Sprintf("answered=%v any=%v contains=%q ids=%q",
		in.Answered(), in.Any(), contained, in.IDs())
}

func wantSame(t *testing.T, name string, got, want amr.Inputs) {
	t.Helper()
	if g, w := describe(got), describe(want); g != w {
		t.Errorf("%s: %s, want %s", name, g, w)
	}
}

func wantUnanswered(t *testing.T, name string, in amr.Inputs) {
	t.Helper()
	wantSame(t, name, in, amr.Inputs{})
	if in.Answered() || in.Any() || len(in.IDs()) != 0 {
		t.Errorf("%s: %s, want an unanswered value", name, describe(in))
	}
}

// A kind nobody answered must not read as "holds none" (CWE-636).
func TestInputs_ZeroValueUnanswered(t *testing.T) {
	t.Parallel()
	var in amr.Inputs
	if in.Answered() {
		t.Error("the zero value is answered")
	}
	if in.Any() {
		t.Error("the zero value holds an id")
	}
	if in.Contains(nil) || in.Contains([]byte{}) || in.Contains([]byte("a")) {
		t.Error("the zero value contains an id")
	}
	if got := in.IDs(); len(got) != 0 {
		t.Errorf("the zero value lists %q", got)
	}
}

func TestHeld_NoIDsIsNoneHeld(t *testing.T) {
	t.Parallel()
	wantSame(t, "Held()", amr.Held(), amr.NoneHeld())
	wantSame(t, "Held().Suspend(a)", amr.Held().Suspend([]byte("a")), amr.NoneHeld().Suspend([]byte("a")))
	if !amr.Held().Answered() || amr.Held().Any() {
		t.Errorf("Held(): %s, want answered and empty", describe(amr.Held()))
	}
}

// A missing id is a fault, not a credential: the whole value is refused, the
// good ids with it (CWE-636).
func TestInputs_EmptyIDUnanswered(t *testing.T) {
	t.Parallel()
	for name, empty := range map[string][]byte{"nil": nil, "zero length": {}} {
		for pos, place := range []string{"first", "middle", "last"} {
			list := slices.Insert(ids("a", "b"), pos, empty)
			t.Run(name+" "+place, func(t *testing.T) {
				t.Parallel()
				wantUnanswered(t, "Held", amr.Held(list...))
				wantUnanswered(t, "NoneHeld.Suspend", amr.NoneHeld().Suspend(list...))
				wantUnanswered(t, "Held(c).Suspend", held("c").Suspend(list...))
			})
		}
		t.Run(name+" alone", func(t *testing.T) {
			t.Parallel()
			wantUnanswered(t, "Held", amr.Held(empty))
			wantUnanswered(t, "Suspend", held("c").Suspend(empty))
		})
	}
}

// Suspending a credential of a kind nobody answered, or that the application
// does not have, contradicts itself and is refused (CWE-636).
func TestSuspend_UnansweredAndNotOffered(t *testing.T) {
	t.Parallel()
	wantUnanswered(t, "zero value", amr.Inputs{}.Suspend([]byte("a")))
	wantUnanswered(t, "NotOffered", amr.NotOffered().Suspend([]byte("a")))
}

func TestSuspend_NoIDsChangesNothing(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]amr.Inputs{
		"zero value":            {},
		"NoneHeld":              amr.NoneHeld(),
		"NotOffered":            amr.NotOffered(),
		"Held(a)":               held("a"),
		"Held(a).Suspend(b)":    held("a").Suspend([]byte("b")),
		"NoneHeld().Suspend(b)": amr.NoneHeld().Suspend([]byte("b")),
	} {
		wantSame(t, name, in.Suspend(), in)
		wantSame(t, name+", empty list", in.Suspend([][]byte{}...), in)
		// The answer behind the methods is kept too: a later suspension tells
		// an offered kind from one that is not.
		wantSame(t, name+", then Suspend(c)", in.Suspend().Suspend([]byte("c")), in.Suspend([]byte("c")))
	}
}

// A suspended credential proves nothing and is still held (CWE-287).
func TestSuspend_IDCannotProveButIsHeld(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		in   amr.Inputs
		want [][]byte
	}{
		"on NoneHeld": {amr.NoneHeld().Suspend([]byte("a")), ids("a")},
		"on Held(b)":  {held("b").Suspend([]byte("a")), ids("a", "b")},
	} {
		if tt.in.Contains([]byte("a")) {
			t.Errorf("%s: a suspended id is contained", name)
		}
		if !tt.in.Answered() || !tt.in.Any() {
			t.Errorf("%s: %s, want answered and holding", name, describe(tt.in))
		}
		if got := tt.in.IDs(); !slices.EqualFunc(got, tt.want, bytes.Equal) {
			t.Errorf("%s: IDs = %q, want %q", name, got, tt.want)
		}
	}
}

func TestSuspend_IDGivenToBothIsSuspended(t *testing.T) {
	t.Parallel()
	in := held("a", "b").Suspend([]byte("a"))
	if in.Contains([]byte("a")) {
		t.Error("an id both held and suspended is contained")
	}
	if !in.Contains([]byte("b")) {
		t.Error("suspending one id suspended the other")
	}
	if got := in.IDs(); !slices.EqualFunc(got, ids("a", "b"), bytes.Equal) {
		t.Errorf("IDs = %q, want a and b once each", got)
	}
}

// Two suspensions derived from one value share nothing (CWE-374).
func TestSuspend_DoesNotChangeReceiver(t *testing.T) {
	t.Parallel()
	base := held("a", "b")
	before := describe(base)
	first := base.Suspend([]byte("a"))
	firstBefore := describe(first)
	second := base.Suspend([]byte("b"), []byte("c"))
	third := first.Suspend([]byte("b"))
	if got := describe(base); got != before {
		t.Errorf("the receiver changed: %s, want %s", got, before)
	}
	if got := describe(first); got != firstBefore {
		t.Errorf("the first suspension changed: %s, want %s", got, firstBefore)
	}
	if !second.Contains([]byte("a")) || second.Contains([]byte("b")) {
		t.Errorf("second: %s", describe(second))
	}
	if third.Contains([]byte("a")) || third.Contains([]byte("b")) {
		t.Errorf("a further suspension lifted an earlier one: %s", describe(third))
	}
}

// A session that proved a credential since removed is refused (CWE-613).
func TestInputs_RemovedIDNotContained(t *testing.T) {
	t.Parallel()
	before, after := held("a", "b"), held("b")
	if !before.Contains([]byte("a")) || !after.Contains([]byte("b")) {
		t.Fatal("a held id is not contained")
	}
	if after.Contains([]byte("a")) || amr.NoneHeld().Contains([]byte("a")) {
		t.Error("a removed id is contained")
	}
}

func TestInputs_ContainsExactIDOnly(t *testing.T) {
	t.Parallel()
	in := held("ab", "c")
	for _, id := range ids("ab", "c") {
		if !in.Contains(id) {
			t.Errorf("Contains(%q) = false, want true", id)
		}
	}
	for _, id := range append(ids("", "a", "abc", "b", "ab\x00", "\x00ab", "AB"), nil) {
		if in.Contains(id) {
			t.Errorf("Contains(%q) = true, want false", id)
		}
	}
}

// A caller that writes to its own slices, or to those it was handed, changes no
// later answer (CWE-374, CWE-375).
func TestInputs_IDsCopiedInAndOut(t *testing.T) {
	t.Parallel()
	list := ids("b", "a")
	in := amr.Held(list...)
	suspended := ids("c")
	in2 := in.Suspend(suspended...)
	want, want2 := describe(in), describe(in2)

	list[0][0], suspended[0][0] = 'x', 'x'
	list[1] = []byte("y")
	if describe(in) != want || describe(in2) != want2 {
		t.Error("writing to the slices given in changed the value")
	}

	for _, v := range []amr.Inputs{in, in2} {
		before := describe(v)
		out := v.IDs()
		for i := range out {
			out[i][0] = 'z'
			out[i] = append(out[i], "tail"...)
		}
		if got := describe(v); got != before {
			t.Errorf("writing to the result of IDs changed the value: %s, want %s", got, before)
		}
		out = v.IDs()
		if len(out) < 2 {
			t.Fatalf("IDs = %q, want at least two", out)
		}
		next := slices.Clone(out[1])
		_ = append(out[0], "tail"...)
		if !bytes.Equal(out[1], next) {
			t.Error("appending to one returned id wrote into the next")
		}
	}
	if describe(in) != want || describe(in2) != want2 {
		t.Error("one value changed through the slices of the other")
	}
}

func TestInputs_IDsSortedUnique(t *testing.T) {
	t.Parallel()
	in := held("b", "\xff", "a", "b", "ab", "\x00", "a").Suspend(ids("c", "a", "\x01", "c")...)
	want := ids("\x00", "\x01", "a", "ab", "b", "c", "\xff")
	if got := in.IDs(); !slices.EqualFunc(got, want, bytes.Equal) {
		t.Errorf("IDs = %q, want %q", got, want)
	}
	for _, id := range want {
		suspended := slices.Contains([]string{"c", "a", "\x01"}, string(id))
		if in.Contains(id) == suspended {
			t.Errorf("Contains(%q) = %v", id, !suspended)
		}
	}
}

// An application that starts to offer a kind signs nobody out.
func TestInputs_NoneHeldAndNotOfferedSameIDs(t *testing.T) {
	t.Parallel()
	none, not := amr.NoneHeld(), amr.NotOffered()
	wantSame(t, "NotOffered", not, none)
	if !none.Answered() || !not.Answered() {
		t.Error("a given answer reads as unanswered")
	}
	if none.Any() || not.Any() || len(none.IDs()) != 0 || len(not.IDs()) != 0 {
		t.Error("an empty answer holds an id")
	}
}

// model is a second, map-based reading of the rules of Inputs.
type model struct {
	answered, offered bool
	suspended         map[string]bool // an id held maps to whether it is suspended
}

func (m model) add(list []string, suspend bool) model {
	if suspend && len(list) == 0 {
		return m
	}
	if suspend && (!m.answered || !m.offered) || slices.Contains(list, "") {
		return model{}
	}
	next := model{answered: true, offered: true, suspended: map[string]bool{}}
	for id, s := range m.suspended {
		next.suspended[id] = s
	}
	for _, id := range list {
		next.suspended[id] = next.suspended[id] || suspend
	}
	return next
}

func (m model) describe() string {
	contained, all := []string{}, make([]string, 0, len(m.suspended))
	for _, p := range probes {
		if s, ok := m.suspended[p]; ok && !s {
			contained = append(contained, p)
		}
	}
	for id := range m.suspended {
		all = append(all, id)
	}
	slices.Sort(all)
	return fmt.Sprintf("answered=%v any=%v contains=%q ids=%q", m.answered, len(all) > 0, contained, all)
}

// lists calls f with every list over alphabet of length 0 to n.
func lists(alphabet []string, n int, f func([]string)) {
	var extend func(prefix []string)
	extend = func(prefix []string) {
		f(prefix)
		if len(prefix) == n {
			return
		}
		for _, a := range alphabet {
			extend(append(slices.Clone(prefix), a))
		}
	}
	extend(nil)
}

func TestInputs_ExhaustiveAgainstModel(t *testing.T) {
	t.Parallel()
	alphabet := []string{"", "a", "ab", "b"}
	check := func(name string, in amr.Inputs, m model) {
		if got, want := describe(in), m.describe(); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	from := func(name string, in amr.Inputs, m model) {
		check(name, in, m)
		lists(alphabet, 2, func(l1 []string) {
			in1, m1 := in.Suspend(ids(l1...)...), m.add(l1, true)
			check(fmt.Sprintf("%s.Suspend(%q)", name, l1), in1, m1)
			lists(alphabet, 2, func(l2 []string) {
				check(fmt.Sprintf("%s.Suspend(%q).Suspend(%q)", name, l1, l2),
					in1.Suspend(ids(l2...)...), m1.add(l2, true))
			})
		})
	}
	from("zero", amr.Inputs{}, model{})
	from("NoneHeld", amr.NoneHeld(), model{answered: true, offered: true})
	from("NotOffered", amr.NotOffered(), model{answered: true})
	lists(alphabet, 3, func(l []string) {
		from(fmt.Sprintf("Held(%q)", l), held(l...), model{}.add(l, false))
	})
}

// One value read from many goroutines: run with -race.
func TestInputs_ConcurrentReaders(t *testing.T) {
	t.Parallel()
	in := held("b", "a").Suspend([]byte("ab"))
	want := describe(in)
	wantNext := describe(in.Suspend([]byte("b")))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if got := describe(in); got != want {
					t.Errorf("a concurrent reader saw %s, want %s", got, want)
				}
				if got := describe(in.Suspend([]byte("b"))); got != wantNext {
					t.Errorf("a concurrent suspension saw %s, want %s", got, wantNext)
				}
			}
		})
	}
	wg.Wait()
}
