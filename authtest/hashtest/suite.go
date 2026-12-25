package hashtest

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
)

// subtests are the rules of the contract that one store proves alone; a failure
// names the rule.
var subtests = []struct {
	name string
	run  func(t *testing.T, s probe)
}{
	{"AddHasNoPassword", addHasNoPassword},
	{"WriteSetsAndRaisesTheVersion", writeSets},
	{"StringsRoundTrip", stringsRoundTrip},
	{"WriteAtAnotherVersionChangesNothing", writeAtAnotherVersion},
	{"RemovalNeverRestartsTheVersion", removalNeverRestarts},
	{"SwapKeepsTheVersion", swapKeepsTheVersion},
	{"SwapOfAnotherStringChangesNothing", swapOfAnotherString},
	{"SwapNeverSetsAFirstPassword", swapNeverSetsAFirst},
	{"UnknownSubjectCreatesNothing", unknownSubject},
	{"SubjectsAreApart", subjectsAreApart},
	{"ConcurrentSwap_OneWinner", concurrentSwap},
	{"ConcurrentWrite_OneWinner", concurrentWrite},
	{"ConcurrentSwapAndWrite_NewPasswordStands", concurrentSwapAndWrite},
}

// interleaving is one forced interleaving of a raced method; see
// [mutant.Scenario].
type interleaving struct {
	name string
	run  func(t *testing.T, s probe, race func(first, second func()))
}

// raced holds the raced methods of the contract, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each.
var raced = []struct {
	method    string
	scenarios []interleaving
}{
	{"Swap", []interleaving{{"OneWinner", swapInsideSwap}, {"WriteInside", writeInsideSwap}}},
	{"Write", []interleaving{{"OneWinner", writeInsideWrite}, {"SwapInside", swapInsideWrite}}},
}

// Suite returns a test that proves the [Store] of h. Run it from your own test
// against your database:
//
//	func TestPasswordStore(t *testing.T) {
//		hashtest.Suite(hashtest.Harness{
//			New:        func(t *testing.T) hashtest.Store { return newSQLPasswords(t) },
//			NewSubject: func(t *testing.T) string { return rand.Text() },
//			Atomic:     []string{"Write", "Swap"},
//		})(t)
//	}
//
// Each subtest is a rule from the contract; a failure names the rule. Nothing is
// skipped: a harness that is not complete fails in the subtest Harness and ends
// the suite.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range subtests {
			t.Run(tc.name, func(t *testing.T) { tc.run(t, h.probe(t, h.New(t))) })
		}
		for _, m := range raced {
			scenarios := make([]mutant.Scenario, 0, len(m.scenarios))
			for _, sc := range m.scenarios {
				scenarios = append(scenarios, mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						sc.run(t, h.probe(t, h.Seam(t, between)), race)
					},
				})
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx        context.Context // the subtest's
	store      Store
	newSubject func(t *testing.T) string
}

func (h Harness) probe(t *testing.T, s Store) probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	return probe{ctx: t.Context(), store: s, newSubject: h.NewSubject}
}

// add returns a new subject, which has no password.
func (p probe) add(t *testing.T) string {
	t.Helper()
	subject := p.newSubject(t)
	if err := p.store.Add(p.ctx, subject); err != nil {
		t.Fatalf("Add(%q): %v", subject, err)
	}
	return subject
}

// row is what a store holds for a subject.
type row struct {
	encoded string
	version uint64
}

func (p probe) read(t *testing.T, why, subject string) row {
	t.Helper()
	encoded, version, err := p.store.Read(p.ctx, subject)
	if err != nil {
		t.Fatalf("%s: Read: %v", why, err)
	}
	return row{encoded, version}
}

func (p probe) holds(t *testing.T, why, subject string, want row) {
	t.Helper()
	if got := p.read(t, why, subject); got != want {
		t.Fatalf("%s: the store holds %q at version %d, want %q at version %d", why, got.encoded, got.version, want.encoded, want.version)
	}
}

// write requires that Write changed the row, and returns the row after it.
func (p probe) write(t *testing.T, why, subject string, version uint64, encoded string) row {
	t.Helper()
	if ok, err := p.store.Write(p.ctx, subject, version, encoded); err != nil || !ok {
		t.Fatalf("%s: Write at version %d = %v, %v, want true", why, version, ok, err)
	}
	return p.read(t, why, subject)
}

// set gives subject a first password.
func (p probe) set(t *testing.T, subject, encoded string) row {
	t.Helper()
	got := p.write(t, "a first password", subject, p.read(t, "a new subject", subject).version, encoded)
	if got.encoded != encoded {
		t.Fatalf("a first password: the store holds %q, want %q", got.encoded, encoded)
	}
	return got
}

// refused requires that a write judged by its affected-row count changed no row.
func refused(t *testing.T, what string, ok bool, err error) {
	t.Helper()
	if ok || err != nil {
		t.Fatalf("%s = %v, %v, want false and no error", what, ok, err)
	}
}

// swap requires that Swap replaced the string.
func (p probe) swap(t *testing.T, why, subject, old, encoded string) {
	t.Helper()
	if ok, err := p.store.Swap(p.ctx, subject, old, encoded); err != nil || !ok {
		t.Fatalf("%s: Swap = %v, %v, want true", why, ok, err)
	}
}

// argonString returns a string of the form and the greatest length that
// hash.Policy.Hash writes, 101 bytes. It is of random bytes and matches no
// password. No test holds one as a literal: a scanner for leaked secrets cannot
// tell it from a real one.
func argonString(t *testing.T) string {
	t.Helper()
	return "$argon2id$v=19$m=1048576,t=10,p=16$" +
		base64.RawStdEncoding.EncodeToString(roundtrip.Bytes(t, 16)) + "$" +
		base64.RawStdEncoding.EncodeToString(roundtrip.Bytes(t, 32))
}

// bcryptString returns a string of the form of an imported one, 60 bytes, with a
// letter of each case.
func bcryptString(t *testing.T) string {
	t.Helper()
	text := base64.RawStdEncoding.EncodeToString(roundtrip.Bytes(t, 40))[:51]
	return "$2b$10$" + strings.ReplaceAll(text, "+", ".") + "aZ"
}

func addHasNoPassword(t *testing.T, s probe) {
	s.holds(t, "a new subject", s.add(t), row{})
}

func writeSets(t *testing.T, s probe) {
	subject, first, second := s.add(t), argonString(t), argonString(t)
	for i, encoded := range []string{first, second, second} { // the last writes what is there
		version := uint64(i)
		if got, want := s.write(t, "a write at the version", subject, version, encoded), (row{encoded, version + 1}); got != want {
			t.Fatalf("a write at version %d: the store holds %q at version %d, want %q at version %d", version, got.encoded, got.version, encoded, want.version)
		}
	}
}

// A column sized for the strings of one algorithm cuts those of the other, and
// the subject can never sign in again.
func stringsRoundTrip(t *testing.T, s probe) {
	argon, bcrypt := argonString(t), bcryptString(t)
	if len(argon) != 101 || len(bcrypt) != 60 {
		t.Fatalf("the strings have %d and %d bytes, want 101 and 60", len(argon), len(bcrypt))
	}
	for _, encoded := range []string{argon, bcrypt} {
		written, swapped := s.add(t), s.add(t)
		if got := s.write(t, "a string", written, 0, encoded); got.encoded != encoded {
			t.Fatalf("Write of %q: the store holds %q", encoded, got.encoded)
		}
		short := "$2b$" // fits every column
		s.set(t, swapped, short)
		s.swap(t, "a string", swapped, short, encoded)
		if got := s.read(t, "after a Swap", swapped); got.encoded != encoded {
			t.Fatalf("Swap to %q: the store holds %q", encoded, got.encoded)
		}
	}
}

// The attack: a change that began before a reset overwrites the password the
// owner just chose (CWE-367).
func writeAtAnotherVersion(t *testing.T, s probe) {
	subject := s.add(t)
	s.set(t, subject, argonString(t))
	held := s.write(t, "a second password", subject, 1, argonString(t))
	for _, version := range []uint64{0, held.version - 1, held.version + 1} {
		for _, encoded := range []string{argonString(t), ""} {
			ok, err := s.store.Write(s.ctx, subject, version, encoded)
			refused(t, "Write at another version", ok, err)
			s.holds(t, "after a Write at another version", subject, held)
		}
	}
	// Version 0 is a version like any other, not a sign that none was given.
	fresh := s.add(t)
	for _, encoded := range []string{argonString(t), ""} {
		ok, err := s.store.Write(s.ctx, fresh, 1, encoded)
		refused(t, "Write at version 1 for a subject at version 0", ok, err)
		s.holds(t, "after a Write at version 1", fresh, row{})
	}
}

// A version that comes round again gives an old session its old fingerprint
// back (CWE-613).
func removalNeverRestarts(t *testing.T, s probe) {
	subject := s.add(t)
	before := s.set(t, subject, argonString(t))
	removed := s.write(t, "a removal", subject, before.version, "")
	if removed.encoded != "" || removed.version <= before.version {
		t.Fatalf("a removal at version %d: the store holds %q at version %d, want no password at a higher one", before.version, removed.encoded, removed.version)
	}
	ok, err := s.store.Write(s.ctx, subject, before.version, argonString(t))
	refused(t, "Write at the version before the removal", ok, err)
	s.holds(t, "after a refused Write", subject, removed)
	encoded := argonString(t)
	if again := s.write(t, "a password after the removal", subject, removed.version, encoded); again.encoded != encoded || again.version <= removed.version {
		t.Fatalf("a password set at version %d after a removal: the store holds %q at version %d, want the string at a higher one", removed.version, again.encoded, again.version)
	}
}

// A rehash is the same password: a version that moves with it ends every session
// of the subject at a sign-in.
func swapKeepsTheVersion(t *testing.T, s probe) {
	subject, old, encoded := s.add(t), bcryptString(t), argonString(t)
	held := s.set(t, subject, old)
	s.swap(t, "a rehash", subject, old, encoded)
	s.holds(t, "after a rehash", subject, row{encoded, held.version})
	next := argonString(t)
	if got := s.write(t, "a change at the version before the rehash", subject, held.version, next); got.encoded != next {
		t.Fatalf("a change after a rehash: the store holds %q, want %q", got.encoded, next)
	}
}

// Strings compare as bytes. A collation that folds case or trims spaces, or a
// pattern, swaps a string that was not the one verified (CWE-178, CWE-155).
func swapOfAnotherString(t *testing.T, s probe) {
	subject, earlier := s.add(t), argonString(t)
	s.set(t, subject, earlier)
	encoded := bcryptString(t)
	held := s.write(t, "a second password", subject, 1, encoded)
	for what, old := range map[string]string{
		"an earlier string":        earlier,
		"the string in lower case": strings.ToLower(encoded),
		"the string in upper case": strings.ToUpper(encoded),
		"the string but its last":  encoded[:len(encoded)-1],
		"another last byte":        encoded[:len(encoded)-1] + "Y",
		"a space after the string": encoded + " ",
		"a pattern of any string":  "%",
		"a pattern of its start":   encoded[:20] + "%",
		"no string":                "",
	} {
		ok, err := s.store.Swap(s.ctx, subject, old, argonString(t))
		refused(t, "Swap of "+what, ok, err)
		s.holds(t, "after a Swap of "+what, subject, held)
	}
}

// The attack: a sign-in path that reaches the rehash of an account without a
// password gives it one. An error is an answer too.
func swapNeverSetsAFirst(t *testing.T, s probe) {
	never, removed := s.add(t), s.add(t)
	had := s.set(t, removed, argonString(t))
	s.write(t, "a removal", removed, had.version, "")
	for what, subject := range map[string]string{"never set": never, "removed": removed} {
		before := s.read(t, what, subject)
		if ok, err := s.store.Swap(s.ctx, subject, "", argonString(t)); ok {
			t.Fatalf(`Swap of "" on a password %s = true, %v`, what, err)
		}
		s.holds(t, `after a Swap of "" on a password `+what, subject, before)
	}
}

func unknownSubject(t *testing.T, s probe) {
	for what, write := range map[string]func(subject string) (bool, error){
		"Write": func(subject string) (bool, error) { return s.store.Write(s.ctx, subject, 0, argonString(t)) },
		"Swap": func(subject string) (bool, error) {
			return s.store.Swap(s.ctx, subject, argonString(t), argonString(t))
		},
		"Swap of an empty old": func(subject string) (bool, error) { return s.store.Swap(s.ctx, subject, "", argonString(t)) },
	} {
		subject := s.newSubject(t)
		if ok, err := write(subject); ok {
			t.Fatalf("%s for an unknown subject = true, %v", what, err)
		}
		if err := s.store.Add(s.ctx, subject); err != nil {
			t.Fatalf("Add after a %s for the unknown subject: %v, so the %s created it", what, err, what)
		}
		s.holds(t, "a subject first written while unknown", subject, row{})
	}
}

func subjectsAreApart(t *testing.T, s probe) {
	encoded := argonString(t)
	one, other := s.add(t), s.add(t)
	held := s.set(t, one, encoded)
	s.set(t, other, encoded)
	s.write(t, "a change of one subject", other, held.version, argonString(t))
	s.holds(t, "after a change of another subject", one, held)

	third := s.add(t)
	s.set(t, third, encoded)
	s.swap(t, "a rehash of one subject", third, encoded, argonString(t))
	s.holds(t, "after a rehash of another subject", one, held)
}

// raceCallers is how many callers the concurrency subtests start at once.
const raceCallers = 32

// errLost stands for a write that changed no row, so that the callers of a race
// can be judged by one rule.
var errLost = errors.New("the write changed no row")

func lost(ok bool, err error) error {
	if err == nil && !ok {
		return errLost
	}
	return err
}

func argonStrings(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, n)
	for i := range out {
		out[i] = argonString(t)
	}
	return out
}

func concurrentSwap(t *testing.T, s probe) {
	subject, old, next := s.add(t), bcryptString(t), argonStrings(t, raceCallers)
	held := s.set(t, subject, old)
	won := mutant.Concurrent(t, "Swap", raceCallers, errLost, func(i int) error {
		return lost(s.store.Swap(s.ctx, subject, old, next[i]))
	})
	s.holds(t, "after 32 rehashes of one string", subject, row{next[won], held.version})
}

func concurrentWrite(t *testing.T, s probe) {
	subject, next := s.add(t), argonStrings(t, raceCallers)
	held := s.set(t, subject, argonString(t))
	won := mutant.Concurrent(t, "Write", raceCallers, errLost, func(i int) error {
		return lost(s.store.Write(s.ctx, subject, held.version, next[i]))
	})
	s.holds(t, "after 32 changes at one version", subject, row{next[won], held.version + 1})
}

// changeStands requires that a Write that ran beside a Swap won, whichever came
// first, and that its password is the one stored.
func (p probe) changeStands(t *testing.T, subject string, held row, changed string, changeErr, swapErr error) {
	t.Helper()
	if changeErr != nil {
		t.Fatalf("a Write beside a Swap: %v; a rehash must never refuse a change", changeErr)
	}
	if swapErr != nil && !errors.Is(swapErr, errLost) {
		t.Fatalf("a Swap beside a Write: %v", swapErr)
	}
	p.holds(t, "after a Write beside a Swap (it must be one atomic step, never a read then a write)", subject, row{changed, held.version + 1})
}

// The attack: a sign-in with the old password brings it back over a change that
// lands meanwhile (CWE-367).
func concurrentSwapAndWrite(t *testing.T, s probe) {
	for round := range 50 {
		subject, old, rehashed, changed := s.add(t), bcryptString(t), argonString(t), argonString(t)
		held := s.set(t, subject, old)
		var swapErr, changeErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		calls := []func(){
			func() { swapErr = lost(s.store.Swap(s.ctx, subject, old, rehashed)) },
			func() { changeErr = lost(s.store.Write(s.ctx, subject, held.version, changed)) },
		}
		// The scheduler tends to wake them in one order, so each goes first in
		// every other round.
		for i := range calls {
			call := calls[(i+round)%len(calls)]
			wg.Go(func() { <-start; call() })
		}
		close(start)
		wg.Wait()
		s.changeStands(t, subject, held, changed, changeErr, swapErr)
	}
}

func swapInsideSwap(t *testing.T, s probe, race func(first, second func())) {
	subject, old, next := s.add(t), bcryptString(t), argonStrings(t, 2)
	held := s.set(t, subject, old)
	errs := make([]error, 2)
	call := func(i int) func() {
		return func() { errs[i] = lost(s.store.Swap(s.ctx, subject, old, next[i])) }
	}
	race(call(0), call(1))
	won := mutant.OneWinner(t, "two rehashes of one string", errs, errLost)
	s.holds(t, "after two rehashes of one string", subject, row{next[won], held.version})
}

func writeInsideSwap(t *testing.T, s probe, race func(first, second func())) {
	s.swapAndWrite(t, func(swap, write func()) { race(swap, write) })
}

func swapInsideWrite(t *testing.T, s probe, race func(first, second func())) {
	s.swapAndWrite(t, func(swap, write func()) { race(write, swap) })
}

func (p probe) swapAndWrite(t *testing.T, race func(swap, write func())) {
	t.Helper()
	subject, old, rehashed, changed := p.add(t), bcryptString(t), argonString(t), argonString(t)
	held := p.set(t, subject, old)
	var swapErr, changeErr error
	race(
		func() { swapErr = lost(p.store.Swap(p.ctx, subject, old, rehashed)) },
		func() { changeErr = lost(p.store.Write(p.ctx, subject, held.version, changed)) },
	)
	p.changeStands(t, subject, held, changed, changeErr, swapErr)
}

func writeInsideWrite(t *testing.T, s probe, race func(first, second func())) {
	subject, next := s.add(t), argonStrings(t, 2)
	held := s.set(t, subject, argonString(t))
	errs := make([]error, 2)
	call := func(i int) func() {
		return func() { errs[i] = lost(s.store.Write(s.ctx, subject, held.version, next[i])) }
	}
	race(call(0), call(1))
	won := mutant.OneWinner(t, "a change and a reset at one version", errs, errLost)
	s.holds(t, "after a change and a reset at one version", subject, row{next[won], held.version + 1})
}
