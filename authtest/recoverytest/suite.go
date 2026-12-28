package recoverytest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// The instants the subtests pass, far from the wall clock on both sides, so a
// store that reads its own clock fails. Both sit at an odd microsecond count with
// a remainder below the microsecond, which a store may drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

// behind and ahead are far from UTC. A server's local clock may give any instant
// in one, and a store that keeps the clock reading and drops the offset moves it
// by hours.
var behind, ahead = time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)

// maxKeys is the most digests one call carries: one for each key of a ring.
const maxKeys = 4

// subtest is one rule of the storage contract; a failure names the rule.
type subtest struct {
	name string
	run  func(t *testing.T, s probe)
}

var subtests = []subtest{
	{"RoundTripsEveryField", roundTripsEveryField},
	{"UnknownIsNotFound", unknownIsNotFound},
	{"WrongCodeIsNotFound", wrongCodeIsNotFound},
	{"DigestsCompareWhole", digestsCompareWhole},
	{"MatchesAnyDigest", matchesAnyDigest},
	{"CodeSpentOnce", codeSpentOnce},
	{"SpendCountsWhatRemains", spendCountsWhatRemains},
	{"LastCodeKeepsTheSheet", lastCodeKeepsTheSheet},
	{"SpendSpendsOnlyThatCode", spendSpendsOnlyThatCode},
	{"FindIgnoresSpentCodes", findIgnoresSpentCodes},
	{"FindSpendsNothing", findSpendsNothing},
	{"ReplaceDropsTheOldCodes", replaceDropsTheOldCodes},
	{"ReplaceStartsUnused", replaceStartsUnused},
	{"ReplaceRefusesADigestTwice", replaceRefusesADigestTwice},
	{"ReplaceRefusesAnEmptyDigest", replaceRefusesAnEmptyDigest},
	{"OtherSubjectUntouched", otherSubjectUntouched},
	{"SubjectsCompareAsBytes", subjectsCompareAsBytes},
	{"DeleteLeavesNothing", deleteLeavesNothing},
	{"NowDecidesNothing", nowDecidesNothing},
	{"ZeroNowRefused", zeroNowRefused},
	{"SubjectOutsideTheRuleRefused", subjectOutsideTheRuleRefused},
	{"SizeFloors", sizeFloors},
	{"ConcurrentSpend_OneWinner", concurrentSpendOfOneCode},
	{"ConcurrentSpend_EveryCode", concurrentSpendOfEveryCode},
	{"ConcurrentReplace_OneSheet", concurrentReplace},
	{"ConcurrentDelete_AWholeSheetOrNone", concurrentDelete},
	{"ConcurrentReads_SeeOneSheet", concurrentReads},
}

// Suite returns a test that proves the store of h. Run it from your own test
// against your database-backed store:
//
//	func TestRecoveryStore(t *testing.T) {
//		recoverytest.Suite(recoverytest.Harness{
//			New:        func(t *testing.T) recovery.Store { return newSQLStore(t) },
//			NewSubject: func(t *testing.T) string { return insertUser(t) },
//			Seam:       func(t *testing.T, between func()) recovery.Store { return newSQLStoreWith(t, between) },
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness, which ends the suite.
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
			t.Run("Concurrent"+m.method, func(t *testing.T) {
				for _, sc := range m.scenarios {
					t.Run(sc.name, func(t *testing.T) {
						s := h.probe(t, h.New(t))
						for round := range raceRounds {
							sc.run(t, s, atOnce(round%2 == 1))
						}
					})
				}
			})
		}
		if h.Seam != nil {
			for _, sc := range forced {
				t.Run(sc.name, func(t *testing.T) {
					seam := mutant.NewSeam()
					sc.run(t, h.probe(t, h.Seam(t, seam.Between)), func(first, second func()) {
						t.Helper()
						if _, err := seam.Race(first, second); err != nil {
							t.Fatal(err)
						}
					})
				})
			}
		}
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx        context.Context // the subtest's
	store      recovery.Store
	newSubject func(t *testing.T) string
	short      *keyring.Ring // its key id has 1 character
	long       *keyring.Ring // its key id has 32
}

func (h Harness) probe(t *testing.T, s recovery.Store) probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	return probe{ctx: t.Context(), store: s, newSubject: h.NewSubject, short: newRing(t, "k"), long: newRing(t, strings.Repeat("k", 32))}
}

func newRing(t *testing.T, id string) *keyring.Ring {
	t.Helper()
	ring, err := keyring.New(keyring.Key{ID: id, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 32))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// digestOf returns a fresh well-formed digest: a store may compare with
// keyring.Digest.Equal, which is false for any other bytes.
func digestOf(t *testing.T, ring *keyring.Ring) keyring.Digest {
	t.Helper()
	d, err := ring.Digest("recovery.code", roundtrip.Bytes(t, 16))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (s probe) digests(t *testing.T, n int) []keyring.Digest {
	t.Helper()
	out := make([]keyring.Digest, n)
	for i := range out {
		ring := s.short
		if i%2 == 1 {
			ring = s.long
		}
		out[i] = digestOf(t, ring)
	}
	return out
}

// newID returns an id of the length the library writes.
func newID(t *testing.T) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(roundtrip.Bytes(t, 16))
}

// sheetOf returns a sheet of n fresh codes that is not stored.
func (s probe) sheetOf(t *testing.T, subject string, n int) recovery.Sheet {
	t.Helper()
	return recovery.Sheet{Subject: subject, ID: newID(t), Digests: s.digests(t, n), CreatedAt: future}
}

func (s probe) replace(t *testing.T, why string, sheet recovery.Sheet) {
	t.Helper()
	if err := s.store.Replace(s.ctx, sheet, future); err != nil {
		t.Fatalf("%s: Replace: %v", why, err)
	}
}

// stored stores and returns a fresh sheet of n codes.
func (s probe) stored(t *testing.T, subject string, n int) recovery.Sheet {
	t.Helper()
	sheet := s.sheetOf(t, subject, n)
	s.replace(t, "the sheet that prepares the subtest", sheet)
	return sheet
}

func statusOf(sheet recovery.Sheet, remaining int) recovery.Status {
	return recovery.Status{SheetID: sheet.ID, Remaining: remaining, CreatedAt: sheet.CreatedAt}
}

// wrong says how an answer is not the status want, or "".
func wrong(got recovery.Status, err error, want recovery.Status) string {
	if err != nil {
		return "error = " + err.Error() + ", want none"
	}
	if field := roundtrip.Diff(got, want); field != "" {
		return "the field " + field + " differs"
	}
	return ""
}

// notFound says how an answer is not store.ErrNotFound alone beside a zero
// status, or "".
func notFound(got recovery.Status, err error) string {
	switch {
	case err == nil:
		return "no error, want store.ErrNotFound"
	case !errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate):
		return "error = " + err.Error() + ", want store.ErrNotFound alone"
	case got != recovery.Status{}:
		return "a status came with store.ErrNotFound"
	}
	return ""
}

// refusal says how an answer is not a plain refusal beside a zero status, or "".
func refusal(got recovery.Status, err error) string {
	switch {
	case err == nil:
		return "no error, want a refusal"
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate):
		return "error = " + err.Error() + ", want one that matches no sentinel"
	case got != recovery.Status{}:
		return "a status came with the refusal"
	}
	return ""
}

func require(t *testing.T, what, problem string) {
	t.Helper()
	if problem != "" {
		t.Fatalf("%s: %s", what, problem)
	}
}

func (s probe) status(t *testing.T, why string, sheet recovery.Sheet, remaining int) {
	t.Helper()
	got, err := s.store.Status(s.ctx, sheet.Subject)
	require(t, why+": Status", wrong(got, err, statusOf(sheet, remaining)))
}

func (s probe) noStatus(t *testing.T, why, subject string) {
	t.Helper()
	require(t, why+": Status", notFound(s.store.Status(s.ctx, subject)))
}

func (s probe) found(t *testing.T, why string, sheet recovery.Sheet, remaining int, digests ...keyring.Digest) {
	t.Helper()
	got, err := s.store.Find(s.ctx, sheet.Subject, digests, future)
	require(t, why+": Find", wrong(got, err, statusOf(sheet, remaining)))
}

func (s probe) notFound(t *testing.T, why, subject string, digests ...keyring.Digest) {
	t.Helper()
	require(t, why+": Find", notFound(s.store.Find(s.ctx, subject, digests, future)))
}

// spend requires the code to be spent with that many left.
func (s probe) spend(t *testing.T, why string, sheet recovery.Sheet, remaining int, digests ...keyring.Digest) {
	t.Helper()
	got, err := s.store.Spend(s.ctx, sheet.Subject, digests, future)
	require(t, why+": Spend", wrong(got, err, statusOf(sheet, remaining)))
}

func (s probe) notSpent(t *testing.T, why, subject string, digests ...keyring.Digest) {
	t.Helper()
	require(t, why+": Spend", notFound(s.store.Spend(s.ctx, subject, digests, future)))
}

func (s probe) remove(t *testing.T, why, subject string) {
	t.Helper()
	if err := s.store.Delete(s.ctx, subject, future); err != nil {
		t.Fatalf("%s: Delete: %v", why, err)
	}
}

// whole requires the sheet to be the subject's, with every code found but those
// at the indexes used, which are not.
func (s probe) whole(t *testing.T, why string, sheet recovery.Sheet, used ...int) {
	t.Helper()
	remaining := len(sheet.Digests) - len(used)
	s.status(t, why, sheet, remaining)
	for i, d := range sheet.Digests {
		if slices.Contains(used, i) {
			s.notFound(t, why+": a used code", sheet.Subject, d)
		} else {
			s.found(t, why+": an unused code", sheet, remaining, d)
		}
	}
}

// none requires that no code of the sheets is found.
func (s probe) none(t *testing.T, why string, sheets ...recovery.Sheet) {
	t.Helper()
	for _, sheet := range sheets {
		for digests := range slices.Chunk(sheet.Digests, maxKeys) {
			s.notFound(t, why+": a code of a sheet that is gone", sheet.Subject, digests...)
		}
	}
}

func roundTripsEveryField(t *testing.T, s probe) {
	var sheet recovery.Sheet
	roundtrip.Fill(t, &sheet)
	sheet.Subject = s.newSubject(t)
	sheet.Digests = s.digests(t, 9)
	sheet.CreatedAt = future.In(behind)
	if err := s.store.Replace(s.ctx, sheet, future.Add(36*time.Hour)); err != nil {
		t.Fatalf("Replace: %v", err)
	}
	s.status(t, "a stored sheet", sheet, 9)
	for _, d := range sheet.Digests {
		s.found(t, "a stored code", sheet, 9, d)
	}
}

func unknownIsNotFound(t *testing.T, s probe) {
	subject := s.newSubject(t)
	s.noStatus(t, "a subject without a sheet", subject)
	digests := s.digests(t, 2)
	s.notFound(t, "a subject without a sheet", subject, digests...)
	s.notSpent(t, "a subject without a sheet", subject, digests...)
}

func wrongCodeIsNotFound(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	for _, d := range s.digests(t, 2) {
		s.notFound(t, "a code the sheet does not hold", sheet.Subject, d)
		s.notSpent(t, "a code the sheet does not hold", sheet.Subject, d)
	}
	s.whole(t, "after wrong codes", sheet)
}

// The attack: a digest that is nearly the stored one, or the same tag under a key
// that has left the ring, spends the code.
func digestsCompareWhole(t *testing.T, s probe) {
	const tag = 32 // bytes at the end of a digest; the key id stands before them
	held := digestOf(t, s.long)
	otherTag := slices.Clone(held)
	otherTag[len(held)-1] ^= 1
	otherID := slices.Clone(held)
	otherID[len(held)-tag-1] = 'j'
	otherKey := digestOf(t, s.short)
	otherKey = append(otherKey[:len(otherKey)-tag:len(otherKey)-tag], held[len(held)-tag:]...)

	sheet := s.sheetOf(t, s.newSubject(t), 8)
	sheet.Digests[3] = held
	s.replace(t, "the sheet that prepares the subtest", sheet)
	for why, near := range map[string]keyring.Digest{
		"another last byte of the tag":           otherTag,
		"another last character of the key id":   otherID,
		"the same tag under another, shorter id": otherKey,
	} {
		if _, ok := near.KeyID(); !ok || bytes.Equal(near, held) {
			t.Fatalf("%s: the suite made no well-formed digest", why)
		}
		s.notFound(t, why, sheet.Subject, near)
		s.notSpent(t, why, sheet.Subject, near)
	}
	s.whole(t, "after digests that are nearly right", sheet)
}

func matchesAnyDigest(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	for place := range maxKeys {
		digests := s.digests(t, maxKeys)
		digests[place] = sheet.Digests[place]
		s.found(t, "the code under one of four keys", sheet, 8-place, digests...)
		s.spend(t, "the code under one of four keys", sheet, 7-place, digests...)
	}
}

// The attack: use one code twice (replay, CWE-294).
func codeSpentOnce(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	s.spend(t, "a code", sheet, 7, sheet.Digests[2])
	for range 2 {
		s.notSpent(t, "the code again", sheet.Subject, sheet.Digests[2])
	}
	s.whole(t, "after a code was sent three times", sheet, 2)
}

func spendCountsWhatRemains(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	for i, d := range sheet.Digests {
		s.spend(t, "one code after another", sheet, 7-i, d)
		s.status(t, "one code after another", sheet, 7-i)
	}
}

// A sheet that disappears with its last code ends the session that code opens.
func lastCodeKeepsTheSheet(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	for _, d := range sheet.Digests {
		if _, err := s.store.Spend(s.ctx, sheet.Subject, []keyring.Digest{d}, future); err != nil {
			t.Fatalf("a code: Spend: %v", err)
		}
	}
	s.status(t, "a sheet with no code left", sheet, 0)
	s.none(t, "a sheet with no code left", sheet)
}

func spendSpendsOnlyThatCode(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	s.spend(t, "one code", sheet, 7, sheet.Digests[5])
	s.whole(t, "after one code", sheet, 5)
	left := 7
	for i, d := range sheet.Digests {
		if i != 5 {
			left--
			s.spend(t, "another code", sheet, left, d)
		}
	}
}

func findIgnoresSpentCodes(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	s.spend(t, "one code", sheet, 7, sheet.Digests[0])
	s.notFound(t, "a spent code", sheet.Subject, sheet.Digests[0])
	s.found(t, "another code", sheet, 7, sheet.Digests[1])
	s.found(t, "a spent code beside another", sheet, 7, sheet.Digests[0], sheet.Digests[1])
}

func findSpendsNothing(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	for range 3 {
		s.found(t, "one code, looked up again", sheet, 8, sheet.Digests[4])
	}
	s.spend(t, "a code that was looked up", sheet, 7, sheet.Digests[4])
}

// The attack: keep a photo of a sheet that its owner has replaced.
func replaceDropsTheOldCodes(t *testing.T, s probe) {
	for _, n := range []int{12, 8} { // more codes than the old sheet has, and fewer
		old := s.stored(t, s.newSubject(t), 10)
		s.spend(t, "a code of the old sheet", old, 9, old.Digests[0])
		fresh := s.sheetOf(t, old.Subject, n)
		fresh.CreatedAt = old.CreatedAt.Add(time.Hour)
		s.replace(t, "a new sheet", fresh)
		s.whole(t, "a new sheet", fresh)
		for i, d := range old.Digests[:2] {
			why := []string{"a spent code of the old sheet", "an unused code of the old sheet"}[i]
			s.notFound(t, why, old.Subject, d)
			s.notSpent(t, why, old.Subject, d)
		}
		s.none(t, "a new sheet", old)
	}
}

func replaceStartsUnused(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	s.spend(t, "a code", sheet, 7, sheet.Digests[1])
	sheet.ID = newID(t)
	s.replace(t, "the same codes on a new sheet", sheet)
	s.whole(t, "the same codes on a new sheet", sheet)
	s.spend(t, "the same codes on a new sheet", sheet, 7, sheet.Digests[1])
}

// The attack: a code that is on the sheet twice opens two sessions (reuse of a
// one-time code, CWE-294). The sheet is refused, for a subject without one and for
// one whose sheet then stays as it was.
func replaceRefusesADigestTwice(t *testing.T, s probe) {
	for why, at := range map[string][2]int{"side by side": {3, 4}, "first and last": {0, 7}} {
		subject := s.newSubject(t)
		twice := s.sheetOf(t, subject, 8)
		twice.Digests[at[1]] = bytes.Clone(twice.Digests[at[0]])
		refuse := func(why string) {
			require(t, why+": Replace", refusal(recovery.Status{}, s.store.Replace(s.ctx, twice, future)))
			for range 2 {
				s.notSpent(t, why+": the code that is on it twice", subject, twice.Digests[at[0]])
			}
			s.none(t, why, twice)
		}
		refuse("a first sheet that names a digest twice, " + why)
		s.noStatus(t, "after a first sheet that was refused, "+why, subject)

		sheet := s.stored(t, subject, 8)
		s.spend(t, "a code", sheet, 7, sheet.Digests[2])
		refuse("a sheet that names a digest twice in place of another, " + why)
		s.whole(t, "the sheet before the one that was refused, "+why, sheet, 2)
	}
}

// No code has an empty digest, so a sheet with one counts a code that nobody can spend.
// Such a sheet is refused, for a subject without one and for one whose sheet then stays
// as it was.
func replaceRefusesAnEmptyDigest(t *testing.T, s probe) {
	for name, empty := range map[string]keyring.Digest{"nil": nil, "no bytes": {}} {
		for _, at := range []int{0, 7} {
			why := name + " at " + strconv.Itoa(at)
			subject := s.newSubject(t)
			hollow := s.sheetOf(t, subject, 8)
			hollow.Digests[at] = empty
			refuse := func(why string) {
				require(t, why+": Replace", refusal(recovery.Status{}, s.store.Replace(s.ctx, hollow, future)))
				s.notSpent(t, why+": a code that is on it", subject, hollow.Digests[3])
			}
			refuse("a first sheet that holds an empty digest, " + why)
			s.noStatus(t, "after a first sheet that was refused, "+why, subject)

			sheet := s.stored(t, subject, 8)
			s.spend(t, "a code", sheet, 7, sheet.Digests[2])
			refuse("a sheet that holds an empty digest in place of another, " + why)
			s.whole(t, "the sheet before the one that was refused, "+why, sheet, 2)
		}
	}
}

// The attack: name another subject and use a code of one's own (CWE-639).
func otherSubjectUntouched(t *testing.T, s probe) {
	mine, theirs := s.stored(t, s.newSubject(t), 8), s.stored(t, s.newSubject(t), 9)
	s.notFound(t, "one subject with a code of the other", theirs.Subject, mine.Digests[0])
	s.notSpent(t, "one subject with a code of the other", theirs.Subject, mine.Digests[0])
	s.whole(t, "the code's owner", mine)
	s.whole(t, "the other subject", theirs)
	s.spend(t, "one subject", mine, 7, mine.Digests[0])
	s.whole(t, "the other subject after Spend", theirs)
	s.replace(t, "one subject", s.sheetOf(t, mine.Subject, 10))
	s.whole(t, "the other subject after Replace", theirs)
	s.remove(t, "one subject", mine.Subject)
	s.whole(t, "the other subject after Delete", theirs)
}

// swapCase returns s with every ASCII letter in the other case.
func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r + 'A' - 'a'
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// The attack: register "Ann" and use the codes of "ann" (CWE-178). Replace is
// left out: a store may tie its subjects to user rows, and the other spelling has
// none. Each method is judged alone, so that one does not hide the next.
func subjectsCompareAsBytes(t *testing.T, s probe) {
	sheet := s.stored(t, s.newSubject(t), 8)
	if len(sheet.Subject) >= maxSubject {
		t.Fatalf("NewSubject gave %d bytes, want at most %d: there is no room for the space this subtest adds", len(sheet.Subject), maxSubject-1)
	}
	spellings := map[string]string{"a space at the end": sheet.Subject + " "}
	if swapped := swapCase(sheet.Subject); swapped != sheet.Subject {
		spellings["the other case"] = swapped
	} else {
		t.Logf("the subject %q has no ASCII letter, so it has no other case to ask for", sheet.Subject)
	}
	for why, other := range spellings {
		check := func(method, problem string) {
			t.Helper()
			if problem != "" {
				t.Errorf("%s under %s: %s", method, why, problem)
			}
			got, err := s.store.Status(s.ctx, sheet.Subject)
			if problem := wrong(got, err, statusOf(sheet, 8)); problem != "" {
				t.Errorf("%s under %s changed the subject's own sheet: %s", method, why, problem)
			}
		}
		check("Status", notFound(s.store.Status(s.ctx, other)))
		check("Find", notFound(s.store.Find(s.ctx, other, sheet.Digests[:1], future)))
		check("Spend", notFound(s.store.Spend(s.ctx, other, sheet.Digests[:1], future)))
		problem := ""
		if err := s.store.Delete(s.ctx, other, future); err != nil {
			problem = "error = " + err.Error() + ", want none"
		}
		check("Delete", problem)
	}
}

func deleteLeavesNothing(t *testing.T, s probe) {
	old := s.stored(t, s.newSubject(t), 8)
	s.spend(t, "a code", old, 7, old.Digests[0])
	s.remove(t, "a held sheet", old.Subject)
	s.noStatus(t, "after Delete", old.Subject)
	for _, d := range old.Digests {
		s.notFound(t, "after Delete", old.Subject, d)
		s.notSpent(t, "after Delete", old.Subject, d)
	}
	s.remove(t, "a sheet that is gone", old.Subject)
	s.remove(t, "a subject that never had one", s.newSubject(t))
	fresh := s.stored(t, old.Subject, 9)
	s.whole(t, "a new sheet after Delete", fresh)
	s.none(t, "a new sheet after Delete", old)
}

// A sheet has no expiry, and two instances may disagree about the time.
func nowDecidesNothing(t *testing.T, s probe) {
	for _, tc := range []struct{ created, now time.Time }{
		{future, past.In(ahead)},
		{future.In(ahead), past.In(behind)},
		{past, future.In(behind)},
		{past.In(behind), future.In(ahead)},
	} {
		sheet := s.sheetOf(t, s.newSubject(t), 8)
		sheet.CreatedAt = tc.created
		if err := s.store.Replace(s.ctx, sheet, tc.created); err != nil {
			t.Fatalf("Replace at %v: %v", tc.created, err)
		}
		why := "a sheet of " + tc.created.String() + " at " + tc.now.String()
		got, err := s.store.Find(s.ctx, sheet.Subject, sheet.Digests[:1], tc.now)
		require(t, why+": Find", wrong(got, err, statusOf(sheet, 8)))
		got, err = s.store.Spend(s.ctx, sheet.Subject, sheet.Digests[:1], tc.now)
		require(t, why+": Spend", wrong(got, err, statusOf(sheet, 7)))
		s.whole(t, why, sheet, 0)
	}
	// An instance with a slow clock replaces or removes what one with a fast clock
	// made: the later call still decides, or the old codes stay spendable.
	subject := s.newSubject(t)
	old := s.stored(t, subject, 8)
	fresh := s.sheetOf(t, subject, 9)
	fresh.CreatedAt = past
	if err := s.store.Replace(s.ctx, fresh, past); err != nil {
		t.Fatalf("Replace by a clock behind: %v", err)
	}
	s.whole(t, "a new sheet from a clock behind", fresh)
	s.none(t, "a new sheet from a clock behind", old)
	later := s.stored(t, s.newSubject(t), 8)
	if err := s.store.Delete(s.ctx, later.Subject, past); err != nil {
		t.Fatalf("Delete by a clock behind: %v", err)
	}
	s.noStatus(t, "after Delete by a clock behind", later.Subject)
	s.none(t, "after Delete by a clock behind", later)
}

// The attack: a caller that forgot the instant writes one that reads as never, on
// a sheet or on a code that then counts as unused (CWE-613).
func zeroNowRefused(t *testing.T, s probe) {
	var zero time.Time
	held, fresh := s.stored(t, s.newSubject(t), 8), s.sheetOf(t, s.newSubject(t), 8)
	for _, sheet := range []recovery.Sheet{held, fresh} {
		err := s.store.Replace(s.ctx, s.sheetOf(t, sheet.Subject, 9), zero)
		require(t, "Replace at a zero now", refusal(recovery.Status{}, err))
		got, err := s.store.Find(s.ctx, sheet.Subject, sheet.Digests[:1], zero)
		require(t, "Find at a zero now", refusal(got, err))
		got, err = s.store.Spend(s.ctx, sheet.Subject, sheet.Digests[:1], zero)
		require(t, "Spend at a zero now", refusal(got, err))
		err = s.store.Delete(s.ctx, sheet.Subject, zero)
		require(t, "Delete at a zero now", refusal(recovery.Status{}, err))
	}
	s.whole(t, "after every call at a zero now", held)
	s.noStatus(t, "after every call at a zero now", fresh.Subject)

	// The same calls at a real instant work, so it was the zero one they refused.
	s.found(t, "at a real instant", held, 8, held.Digests[0])
	s.spend(t, "at a real instant", held, 7, held.Digests[0])
	s.remove(t, "at a real instant", held.Subject)
	s.replace(t, "at a real instant", fresh)
	s.whole(t, "at a real instant", fresh)
}

func subjectOutsideTheRuleRefused(t *testing.T, s probe) {
	for why, subject := range map[string]string{
		"an empty subject":              "",
		"a subject of 256 bytes":        strings.Repeat("s", maxSubject+1),
		"128 characters in 256 bytes":   strings.Repeat("é", 128),
		"a subject that is not UTF-8":   "a\xffb",
		"a subject that holds a NUL":    "a\x00b",
		"a subject that ends in a NUL":  "ab\x00",
		"a subject that starts with it": "\x00ab",
	} {
		sheet := s.sheetOf(t, subject, 8)
		require(t, "Replace of "+why, refusal(recovery.Status{}, s.store.Replace(s.ctx, sheet, future)))
		got, err := s.store.Find(s.ctx, subject, sheet.Digests[:1], future)
		require(t, "Find of "+why, refusal(got, err))
		got, err = s.store.Spend(s.ctx, subject, sheet.Digests[:1], future)
		require(t, "Spend of "+why, refusal(got, err))
		got, err = s.store.Status(s.ctx, subject)
		require(t, "Status of "+why, refusal(got, err))
		require(t, "Delete of "+why, refusal(recovery.Status{}, s.store.Delete(s.ctx, subject, future)))
	}
}

// sizeFloors stores the most and the longest of everything the library writes,
// each value beside one that differs in its last byte.
func sizeFloors(t *testing.T, s probe) {
	sheet := s.sheetOf(t, s.newSubject(t), 20)
	for i := range sheet.Digests {
		if i%2 == 0 {
			sheet.Digests[i] = digestOf(t, s.long)
			continue
		}
		sheet.Digests[i] = slices.Clone(sheet.Digests[i-1])
		sheet.Digests[i][len(sheet.Digests[i])-1] ^= 1
	}
	if longest := len(sheet.Digests[0]); longest != 66 {
		t.Fatalf("the longest digest has %d bytes, want 66", longest)
	}
	s.replace(t, "20 codes of 66 bytes", sheet)
	s.whole(t, "20 codes of 66 bytes", sheet)
	for i, d := range sheet.Digests {
		s.spend(t, "20 codes of 66 bytes", sheet, 19-i, d)
		s.notSpent(t, "a spent code, beside an unused one that differs in the last byte", sheet.Subject, d)
	}
	second := sheet
	last := byte('A')
	if sheet.ID[21] == last {
		last = 'B'
	}
	second.ID = sheet.ID[:21] + string(last)
	s.replace(t, "an id that differs in its last character", second)
	s.whole(t, "an id that differs in its last character", second)
}
