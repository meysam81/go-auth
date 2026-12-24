package amr_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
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

// A credential in doubt that is also listed as held proves nothing (CWE-287).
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

// An id both held and suspended is suspended however many ids a subject has, so
// a credential marked as a possible clone never proves (CWE-287, CWE-613). The
// sizes matter: an unstable sort behaves stably on short lists only.
func TestSuspend_IDGivenToBothIsSuspendedInLongLists(t *testing.T) {
	t.Parallel()
	for n := 1; n <= 256; n++ {
		all := make([][]byte, n)
		for i := range all {
			all[i] = fmt.Appendf(nil, "credential-%03d", (i*97)%n)
		}
		marked := make([][]byte, 0, n/3+1)
		for i := 0; i < n; i += 3 {
			marked = append(marked, fmt.Appendf(nil, "credential-%03d", i))
		}
		in := amr.Held(all...).Suspend(marked...)
		for _, id := range marked {
			if in.Contains(id) {
				t.Fatalf("%d held: the suspended %q may prove", n, id)
			}
		}
		if one := amr.Held(all...).Suspend(all[n-1]); one.Contains(all[n-1]) {
			t.Fatalf("%d held: the one suspended id may prove", n)
		}
	}
}

// A suspension holds however many credentials the subject has: with a sort
// that does not keep the order of equal ids, a credential in doubt would prove
// again once a list grows past the few entries that happen to stay in order
// (CWE-287).
func TestInputs_SuspendWinsAmongManyIDs(t *testing.T) {
	t.Parallel()
	for _, n := range []int{2, 12, 13, 32, 64, 257} {
		all := make([]string, n)
		var doubted []string
		for i := range all {
			// Descending, so that the sort has work to do.
			all[i] = fmt.Sprintf("credential-%04d", n-i)
			if i%2 == 0 {
				doubted = append(doubted, all[i])
			}
		}
		in := held(all...).Suspend(ids(doubted...)...)
		if got := len(in.IDs()); got != n {
			t.Errorf("%d ids: IDs lists %d", n, got)
		}
		for i, id := range all {
			if want := i%2 != 0; in.Contains([]byte(id)) != want {
				t.Errorf("%d ids: Contains(%q) = %v, want %v", n, id, !want, want)
			}
		}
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

// An id close to a held one, or a part of it, names no credential (CWE-287).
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

// kinds are the defined credential kinds.
var kinds = []amr.InputKind{
	amr.PasswordInput, amr.PasskeyInput, amr.TOTPInput,
	amr.RecoveryInput, amr.FederatedInput, amr.OtherInput,
}

// noneHeld is a complete state of a subject without a credential.
func noneHeld() amr.CredentialState {
	return amr.CredentialState{
		Epoch:     1,
		Password:  amr.NoneHeld(),
		Passkeys:  amr.NoneHeld(),
		TOTP:      amr.NoneHeld(),
		Recovery:  amr.NotOffered(),
		Federated: amr.NotOffered(),
		Other:     amr.NotOffered(),
	}
}

// field is the field of s that answers kind k.
func field(s *amr.CredentialState, k amr.InputKind) *amr.Inputs {
	switch k {
	case amr.PasswordInput:
		return &s.Password
	case amr.PasskeyInput:
		return &s.Passkeys
	case amr.TOTPInput:
		return &s.TOTP
	case amr.RecoveryInput:
		return &s.Recovery
	case amr.FederatedInput:
		return &s.Federated
	case amr.OtherInput:
		return &s.Other
	default:
		panic(fmt.Sprintf("no field for kind %d", k))
	}
}

// with returns s with the answer for kind k replaced.
func with(s amr.CredentialState, k amr.InputKind, in amr.Inputs) amr.CredentialState {
	*field(&s, k) = in
	return s
}

// idOf is the id the full state holds under kind k.
func idOf(k amr.InputKind) []byte { return fmt.Appendf(nil, "id-%d", k) }

// allHeld is a complete state that holds idOf(k) under every kind k.
func allHeld() amr.CredentialState {
	s := noneHeld()
	for _, k := range kinds {
		s = with(s, k, amr.Held(idOf(k)))
	}
	return s
}

// A read that failed and left the zero value must not read as a subject with
// no second factor (CWE-636, CWE-308).
func TestCredentialState_ZeroValueRefuses(t *testing.T) {
	t.Parallel()
	var s amr.CredentialState
	if s.Complete() {
		t.Error("the zero state is complete")
	}
	if got := s.Floor(); got != amr.Unmeetable {
		t.Errorf("Floor = %d, want Unmeetable", got)
	}
	for _, k := range kinds {
		wantUnanswered(t, fmt.Sprintf("Of(%d)", k), s.Of(k))
	}
}

// A reader that forgot one kind is refused, whatever else it answered
// (CWE-636).
func TestCredentialState_EachKindRequired(t *testing.T) {
	t.Parallel()
	for name, full := range map[string]amr.CredentialState{"none held": noneHeld(), "all held": allHeld()} {
		if !full.Complete() {
			t.Fatalf("%s: a fully answered state is not complete", name)
		}
		for _, k := range kinds {
			for fault, in := range map[string]amr.Inputs{"zero value": {}, "empty id": amr.Held(nil)} {
				s := with(full, k, in)
				if s.Complete() {
					t.Errorf("%s, kind %d %s: complete", name, k, fault)
				}
				if got := s.Floor(); got != amr.Unmeetable {
					t.Errorf("%s, kind %d %s: Floor = %d, want Unmeetable", name, k, fault, got)
				}
			}
		}
	}
}

// An epoch nobody read is an unanswered question, not the first one (CWE-636).
func TestCredentialState_ZeroEpochIsIncomplete(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]amr.CredentialState{"none held": noneHeld(), "all held": allHeld()} {
		s.Epoch = 0
		if s.Complete() {
			t.Errorf("%s: complete with an epoch of zero", name)
		}
		if got := s.Floor(); got != amr.Unmeetable {
			t.Errorf("%s: Floor = %d, want Unmeetable", name, got)
		}
		for _, k := range kinds {
			wantNotBacked(t, name+", epoch zero", set(methodOf[k]), prove(k), s)
		}
		for _, epoch := range []uint64{1, math.MaxUint64} {
			s.Epoch = epoch
			if !s.Complete() || s.Floor() == amr.Unmeetable {
				t.Errorf("%s: epoch %d is refused", name, epoch)
			}
		}
	}
}

func TestCredentialState_OfMapsEachKind(t *testing.T) {
	t.Parallel()
	s := allHeld()
	for _, k := range kinds {
		for _, other := range kinds {
			if got := s.Of(k).Contains(idOf(other)); got != (k == other) {
				t.Errorf("Of(%d) contains the id of kind %d: %v", k, other, got)
			}
		}
	}
	wantUnanswered(t, "Of(NoInput)", s.Of(amr.NoInput))
	for k := 7; k <= math.MaxUint8; k++ {
		wantUnanswered(t, fmt.Sprintf("Of(%d)", k), s.Of(amr.InputKind(k)))
	}
}

// Every combination of held kinds: a TOTP secret or a passkey demands a second
// factor (CWE-308), and nothing else does.
func TestFloor(t *testing.T) {
	t.Parallel()
	for mask := range 1 << len(kinds) {
		s := noneHeld()
		want := amr.AnyFactor
		var holds []amr.InputKind
		for i, k := range kinds {
			if mask&(1<<i) == 0 {
				continue
			}
			s = with(s, k, amr.Held(idOf(k)))
			holds = append(holds, k)
			if k == amr.TOTPInput || k == amr.PasskeyInput {
				want = amr.MultiFactor
			}
		}
		if got := s.Floor(); got != want {
			t.Errorf("holding %v: Floor = %d, want %d", holds, got, want)
		}
	}
}

// A clone mark must not reduce sign-in to a password (CWE-308).
func TestFloor_SuspendedFactorStillRaises(t *testing.T) {
	t.Parallel()
	for _, k := range []amr.InputKind{amr.PasskeyInput, amr.TOTPInput} {
		s := with(noneHeld(), k, amr.NoneHeld().Suspend(idOf(k)))
		if got := s.Floor(); got != amr.MultiFactor {
			t.Errorf("kind %d suspended: Floor = %d, want MultiFactor", k, got)
		}
		s.Password = amr.Held(amr.PasswordVersion(1))
		if got := s.Floor(); got != amr.MultiFactor {
			t.Errorf("kind %d suspended beside a password: Floor = %d, want MultiFactor", k, got)
		}
		if amr.Standard().Satisfies([]amr.Method{amr.PWD}, s.Floor()) {
			t.Errorf("kind %d suspended: a password alone meets the floor", k)
		}
	}
}

// Taking the higher of the floor and another requirement keeps the refusal of
// an incomplete state (CWE-636).
func TestFloor_IncompleteStateNotAbsorbedByMax(t *testing.T) {
	t.Parallel()
	incomplete := map[string]amr.CredentialState{}
	for _, k := range kinds {
		incomplete[fmt.Sprintf("kind %d unanswered", k)] = with(allHeld(), k, amr.Inputs{})
	}
	noEpoch := allHeld()
	noEpoch.Epoch = 0
	incomplete["epoch zero"] = noEpoch

	reqs := []amr.Requirement{
		amr.NoRequirement, amr.AnyFactor, amr.MultiFactor, amr.PhishingResistant, amr.Unmeetable,
	}
	all := []amr.Method{"pwd", "otp", "hwk", "swk", "fed", "mfa", "rc", "xyz"}
	for name, s := range incomplete {
		for _, r := range reqs {
			demanded := max(s.Floor(), r)
			subsets(all, func(set []amr.Method, _ map[amr.Method]bool) {
				if app.Satisfies(set, demanded) {
					t.Errorf("%s: %v meets max(floor, %d)", name, set, r)
				}
			})
		}
	}
}

// The encoding is persisted in fingerprints and proofs.
func TestPasswordVersion_Golden(t *testing.T) {
	t.Parallel()
	for v, want := range map[uint64][]byte{
		0:                  {0, 0, 0, 0, 0, 0, 0, 0},
		1:                  {0, 0, 0, 0, 0, 0, 0, 1},
		0x0102030405060708: {1, 2, 3, 4, 5, 6, 7, 8},
		math.MaxUint64:     {255, 255, 255, 255, 255, 255, 255, 255},
	} {
		if got := amr.PasswordVersion(v); !bytes.Equal(got, want) {
			t.Errorf("PasswordVersion(%d) = %v, want %v", v, got, want)
		}
	}
}

func TestPasswordVersion_RoundTripAndOrder(t *testing.T) {
	t.Parallel()
	values := []uint64{0, 1, math.MaxUint64 - 1, math.MaxUint64}
	for bit := 1; bit < 64; bit++ {
		values = append(values, 1<<bit-1, 1<<bit, 1<<bit+1)
	}
	slices.Sort(values)
	values = slices.Compact(values)
	for i, v := range values {
		b := amr.PasswordVersion(v)
		if len(b) != 8 || binary.BigEndian.Uint64(b) != v {
			t.Errorf("PasswordVersion(%d) = %v does not decode to it", v, b)
		}
		if i > 0 && bytes.Compare(amr.PasswordVersion(values[i-1]), b) >= 0 {
			t.Errorf("PasswordVersion(%d) does not sort after PasswordVersion(%d)", v, values[i-1])
		}
	}
}
