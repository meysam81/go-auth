package recoverytest

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	raceCallers = 32 // how many callers the many-caller subtests start at once
	raceRounds  = 20 // how often two calls are run with real concurrency
	raceReads   = 20 // the least number of reads of each reader, and of sheets stored meanwhile
)

// interleaving is one pair of calls that overlap. It accepts what either order of
// them allows, so it holds for a forced interleaving and for two calls that start
// together.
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
	{"Spend", []interleaving{
		{"SameCode", twoSpendsOfOneCode},
		{"OtherCode", twoSpendsOfTwoCodes},
		{"ReplacementInside", replacementInsideSpend},
		{"RemovalInside", removalInsideSpend},
	}},
	{"Replace", []interleaving{
		{"TwoReplaces", twoReplaces},
		{"TwoFirstReplaces", twoFirstReplaces},
		{"SpendInside", spendInsideReplace},
		{"RemovalInside", removalInsideReplace},
	}},
}

// forced holds the pairs whose first call is no raced method: a competitor runs
// inside it when the store touches the data twice there. No harness declares these
// methods, so a store that never calls between here is taken to have one access,
// and the competitor runs after it.
var forced = []interleaving{
	{"RemovalWithReplaceInside", removalHeldOverReplace},
	{"RemovalWithFirstReplaceInside", removalHeldOverFirstReplace},
	{"StatusWithReplaceInside", statusHeldOverReplace},
	{"FindWithReplaceInside", findHeldOverReplace},
}

// The attack: generate while a removal is between two of its accesses (CWE-362).
func removalHeldOverReplace(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	s.replacedAndRemoved(t, old.Subject, func(replace, remove func()) { race(remove, replace) }, old)
}

func removalHeldOverFirstReplace(t *testing.T, s probe, race func(first, second func())) {
	s.replacedAndRemoved(t, s.newSubject(t), func(replace, remove func()) { race(remove, replace) })
}

// The attack: read the id of one sheet with the codes of the next.
func statusHeldOverReplace(t *testing.T, s probe, race func(first, second func())) {
	s.readHeldOverReplace(t, race, func(old, _ recovery.Sheet) (recovery.Status, error) {
		return s.store.Status(s.ctx, old.Subject)
	})
}

func findHeldOverReplace(t *testing.T, s probe, race func(first, second func())) {
	// One code of each sheet, so that whichever is current has one.
	s.readHeldOverReplace(t, race, func(old, fresh recovery.Sheet) (recovery.Status, error) {
		return s.store.Find(s.ctx, old.Subject, []keyring.Digest{old.Digests[0], fresh.Digests[0]}, future)
	})
}

// readHeldOverReplace accepts the old sheet whole, the new one whole, or not
// found, and nothing made of both.
func (s probe) readHeldOverReplace(t *testing.T, race func(first, second func()), read func(old, fresh recovery.Sheet) (recovery.Status, error)) {
	t.Helper()
	old := s.stored(t, s.newSubject(t), 10)
	fresh := s.sheetOf(t, old.Subject, 8)
	var a answer
	var replaced error
	race(
		func() { a.status, a.err = read(old, fresh) },
		func() { replaced = s.replaceOnce(fresh) },
	)
	noError(t, replaced)
	if notFound(a.status, a.err) != "" && wrong(a.status, a.err, statusOf(old, 10)) != "" && wrong(a.status, a.err, statusOf(fresh, 8)) != "" {
		t.Fatalf("a read while the sheet is replaced: %d codes, error = %v, want one of the two sheets, whole, or none", a.status.Remaining, a.err)
	}
}

// together starts every call at the same moment and waits for them.
func together(calls ...func()) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, call := range calls {
		wg.Go(func() {
			<-start
			call()
		})
	}
	close(start)
	wg.Wait()
}

// atOnce returns a race that starts both calls at the same moment. A scheduler
// with few processors tends to run them in the order they were made, so swapped
// makes the second one first.
func atOnce(swapped bool) func(first, second func()) {
	return func(first, second func()) {
		if swapped {
			first, second = second, first
		}
		together(first, second)
	}
}

// noError ends the subtest when a call that raced failed.
func noError(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("a call that raced another failed: %v", err)
	}
}

// answer is what one Spend answered.
type answer struct {
	status recovery.Status
	err    error
}

func (s probe) spendOnce(subject string, d keyring.Digest) answer {
	status, err := s.store.Spend(s.ctx, subject, []keyring.Digest{d}, future)
	return answer{status, err}
}

func (s probe) replaceOnce(sheet recovery.Sheet) error {
	return s.store.Replace(s.ctx, sheet, future)
}

// nothingLeft requires that the subject has no sheet, and that no code of the ones
// it had comes back with a new one.
func (s probe) nothingLeft(t *testing.T, why, subject string, gone ...recovery.Sheet) {
	t.Helper()
	s.noStatus(t, why, subject)
	s.none(t, why, gone...)
	fresh := s.stored(t, subject, 9)
	s.whole(t, why+", then a new sheet", fresh)
	s.none(t, why+", then a new sheet", gone...)
}

// oneOf requires that the subject has exactly one of the sheets, whole, and
// returns its index.
func (s probe) oneOf(t *testing.T, why, subject string, sheets ...recovery.Sheet) int {
	t.Helper()
	got, err := s.store.Status(s.ctx, subject)
	if err != nil {
		t.Fatalf("%s: Status: %v", why, err)
	}
	won := slices.IndexFunc(sheets, func(sheet recovery.Sheet) bool { return sheet.ID == got.SheetID })
	if won < 0 {
		t.Fatalf("%s: the subject has none of the sheets that raced", why)
	}
	s.whole(t, why, sheets[won])
	for i, sheet := range sheets {
		if i != won {
			s.none(t, why, sheet)
		}
	}
	return won
}

// spentOrRefused requires what a Spend of a code of old may answer while the
// sheet is replaced or removed: it came first and spent the code, or it came
// second and found none. An answer that names the new sheet would back a session
// with codes its holder never had.
func spentOrRefused(t *testing.T, why string, a answer, old recovery.Sheet) {
	t.Helper()
	if notFound(a.status, a.err) == "" {
		return
	}
	require(t, why+": Spend, when it does not answer store.ErrNotFound", wrong(a.status, a.err, statusOf(old, len(old.Digests)-1)))
}

// The attack: send one code in two requests at once (CWE-367).
func twoSpendsOfOneCode(t *testing.T, s probe, race func(first, second func())) {
	sheet := s.stored(t, s.newSubject(t), 10)
	var a [2]answer
	race(
		func() { a[0] = s.spendOnce(sheet.Subject, sheet.Digests[0]) },
		func() { a[1] = s.spendOnce(sheet.Subject, sheet.Digests[0]) },
	)
	won := mutant.OneWinner(t, "two calls of Spend for one code", []error{a[0].err, a[1].err}, store.ErrNotFound)
	require(t, "the Spend that won", wrong(a[won].status, nil, statusOf(sheet, 9)))
	require(t, "the Spend that lost", notFound(a[1-won].status, a[1-won].err))
	s.whole(t, "after two calls for one code", sheet, 0)
}

// The attack: use two codes at once, so that one is written back as unused.
func twoSpendsOfTwoCodes(t *testing.T, s probe, race func(first, second func())) {
	sheet := s.stored(t, s.newSubject(t), 10)
	var a [2]answer
	race(
		func() { a[0] = s.spendOnce(sheet.Subject, sheet.Digests[0]) },
		func() { a[1] = s.spendOnce(sheet.Subject, sheet.Digests[1]) },
	)
	noError(t, a[0].err, a[1].err)
	if a[0].status.Remaining < a[1].status.Remaining {
		a[0], a[1] = a[1], a[0]
	}
	require(t, "the first of two codes", wrong(a[0].status, nil, statusOf(sheet, 9)))
	require(t, "the second of two codes", wrong(a[1].status, nil, statusOf(sheet, 8)))
	s.whole(t, "after two codes at once", sheet, 0, 1)
}

func replacementInsideSpend(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	fresh := s.sheetOf(t, old.Subject, 12)
	var a answer
	var replaced error
	race(
		func() { a = s.spendOnce(old.Subject, old.Digests[0]) },
		func() { replaced = s.replaceOnce(fresh) },
	)
	noError(t, replaced)
	spentOrRefused(t, "a new sheet during Spend", a, old)
	s.oneOf(t, "a new sheet during Spend", old.Subject, fresh)
	s.none(t, "a new sheet during Spend", old)
}

func removalInsideSpend(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	var a answer
	var removed error
	race(
		func() { a = s.spendOnce(old.Subject, old.Digests[0]) },
		func() { removed = s.store.Delete(s.ctx, old.Subject, future) },
	)
	noError(t, removed)
	spentOrRefused(t, "a removal during Spend", a, old)
	s.nothingLeft(t, "a removal during Spend", old.Subject, old)
}

// The attack: generate twice at once and keep both lists (CWE-362).
func twoReplaces(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	s.replacedTwice(t, old.Subject, race)
	s.none(t, "after two sheets at once", old)
}

// The same for a subject that has no sheet to lock yet.
func twoFirstReplaces(t *testing.T, s probe, race func(first, second func())) {
	s.replacedTwice(t, s.newSubject(t), race)
}

func (s probe) replacedTwice(t *testing.T, subject string, race func(first, second func())) {
	t.Helper()
	sheets := []recovery.Sheet{s.sheetOf(t, subject, 8), s.sheetOf(t, subject, 12)}
	var errs [2]error
	race(func() { errs[0] = s.replaceOnce(sheets[0]) }, func() { errs[1] = s.replaceOnce(sheets[1]) })
	noError(t, errs[:]...)
	s.oneOf(t, "after two sheets at once", subject, sheets...)
}

func spendInsideReplace(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	fresh := s.sheetOf(t, old.Subject, 8)
	var a answer
	var replaced error
	race(
		func() { replaced = s.replaceOnce(fresh) },
		func() { a = s.spendOnce(old.Subject, old.Digests[0]) },
	)
	noError(t, replaced)
	spentOrRefused(t, "a code during Replace", a, old)
	s.oneOf(t, "a code during Replace", old.Subject, fresh)
	s.none(t, "a code during Replace", old)
}

func removalInsideReplace(t *testing.T, s probe, race func(first, second func())) {
	old := s.stored(t, s.newSubject(t), 10)
	s.replacedAndRemoved(t, old.Subject, race, old)
}

// replacedAndRemoved races a new sheet with a removal: the subject ends with that
// sheet, whole, or with nothing.
func (s probe) replacedAndRemoved(t *testing.T, subject string, race func(first, second func()), gone ...recovery.Sheet) {
	t.Helper()
	fresh := s.sheetOf(t, subject, 8)
	var errs [2]error
	race(
		func() { errs[0] = s.replaceOnce(fresh) },
		func() { errs[1] = s.store.Delete(s.ctx, subject, future) },
	)
	noError(t, errs[:]...)
	const why = "a removal during Replace"
	s.none(t, why, gone...)
	if _, err := s.store.Status(s.ctx, subject); errors.Is(err, store.ErrNotFound) {
		s.nothingLeft(t, why, subject, fresh)
		return
	}
	s.oneOf(t, why, subject, fresh)
}

// The attack: one code sent in many requests at once (CWE-367).
func concurrentSpendOfOneCode(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	answers := make([]answer, raceCallers)
	won := mutant.Concurrent(t, "Spend", raceCallers, store.ErrNotFound, func(i int) error {
		answers[i] = s.spendOnce(sheet.Subject, sheet.Digests[0])
		return answers[i].err
	})
	require(t, "the Spend that won", wrong(answers[won].status, nil, statusOf(sheet, 7)))
	s.whole(t, "after one code from many callers", sheet, 0)
}

func concurrentSpendOfEveryCode(t *testing.T, s probe) {
	const n = 20
	sheet := s.stored(t, s.newSubject(t), n)
	answers, calls := make([]answer, n), make([]func(), n)
	for i := range calls {
		calls[i] = func() { answers[i] = s.spendOnce(sheet.Subject, sheet.Digests[i]) }
	}
	together(calls...)
	slices.SortFunc(answers, func(a, b answer) int { return a.status.Remaining - b.status.Remaining })
	for i, a := range answers {
		noError(t, a.err)
		if problem := wrong(a.status, nil, statusOf(sheet, i)); problem != "" {
			t.Fatalf("%d codes at once: %s, want the answers 0 to %d once each", n, problem, n-1)
		}
	}
	s.status(t, "after every code at once", sheet, 0)
	s.none(t, "after every code at once", sheet)
}

// What is left depends on the calls that come last, and a store that is wrong can
// end up right, so there are several rounds.
func concurrentReplace(t *testing.T, s probe) {
	old := s.stored(t, s.newSubject(t), 10)
	for range 4 {
		sheets := make([]recovery.Sheet, raceCallers)
		errs, calls := make([]error, raceCallers), make([]func(), raceCallers)
		for i := range calls {
			sheets[i] = s.sheetOf(t, old.Subject, 8+i%13)
			calls[i] = func() { errs[i] = s.replaceOnce(sheets[i]) }
		}
		together(calls...)
		noError(t, errs...)
		s.oneOf(t, "after many sheets at once", old.Subject, sheets...)
		s.none(t, "after many sheets at once", old)
	}
}

// A removal that deletes the sheet and then its codes can take the codes of a
// sheet that was stored in between, and leave a sheet that opens nothing.
func concurrentDelete(t *testing.T, s probe) {
	for round := range raceRounds {
		race := atOnce(round%2 == 1)
		removalInsideReplace(t, s, race)
		s.replacedAndRemoved(t, s.newSubject(t), race) // a first sheet, with no row to wait for
	}
}

// concurrentReads replaces a sheet of 8 codes with one of 12 and back while
// others read: the id of one never comes with the count of the other.
func concurrentReads(t *testing.T, s probe) {
	subject := s.newSubject(t)
	sheets := []recovery.Sheet{s.stored(t, subject, 8), s.sheetOf(t, subject, 12)}
	// One of these two is on whichever sheet is current.
	digests := []keyring.Digest{sheets[0].Digests[0], sheets[1].Digests[0]}
	reads := map[string]func() (recovery.Status, error){
		"Status": func() (recovery.Status, error) { return s.store.Status(s.ctx, subject) },
		"Find":   func() (recovery.Status, error) { return s.store.Find(s.ctx, subject, digests, future) },
	}
	var made atomic.Int32 // sheets stored so far
	var over atomic.Bool  // the writer has stopped, or must
	var replaced error
	var readers, writer sync.WaitGroup
	writer.Go(func() {
		defer over.Store(true)
		for i := 1; replaced == nil && !over.Load(); i++ {
			replaced = s.replaceOnce(sheets[i%2])
			made.Add(1)
		}
	})
	for name, read := range reads {
		readers.Go(func() {
			// Reads that ran before the writer or after it would prove nothing.
			for n := int32(0); (n < raceReads || made.Load() < raceReads) && !over.Load(); n++ {
				got, err := read()
				if wrong(got, err, statusOf(sheets[0], 8)) != "" && wrong(got, err, statusOf(sheets[1], 12)) != "" {
					t.Errorf("%s while the sheet is replaced: %d codes, error = %v, want one of the two sheets, whole", name, got.Remaining, err)
					return
				}
			}
		})
	}
	readers.Wait()
	over.Store(true)
	writer.Wait()
	noError(t, replaced)
}
