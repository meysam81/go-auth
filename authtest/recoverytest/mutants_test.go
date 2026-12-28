package recoverytest

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/store"
)

// brokenStore keeps the sheets and the codes apart, as two tables do. It breaks
// the one rule its fault names, and none when fault is "". It is wrong in its
// logic only: every access takes the lock, or the race detector would end the
// child for another reason than the suite.
type brokenStore struct {
	mu      sync.Mutex
	rows    map[string]sheetRow
	codes   map[string][]code
	stray   map[string][]code // codes Find accepts for a held sheet and no count holds
	buried  map[string]bool   // subjects whose removal hides every later sheet
	fault   string
	between func() // runs between the two accesses of a method that has two
}

type sheetRow struct {
	id        string
	createdAt time.Time
}

func newBroken(fault string, between func()) *brokenStore {
	return &brokenStore{
		rows: map[string]sheetRow{}, codes: map[string][]code{}, stray: map[string][]code{}, buried: map[string]bool{},
		fault: fault, between: between,
	}
}

func (s *brokenStore) has(faults ...string) bool { return slices.Contains(faults, s.fault) }

// access runs steps as one access.
func (s *brokenStore) access(steps ...func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, step := range steps {
		step()
	}
}

// guard refuses the arguments no store takes.
func (s *brokenStore) guard(op, subject string, now time.Time) error {
	switch {
	case now.IsZero() && s.has(op+"ZeroNowIsNotFound"):
		return store.ErrNotFound
	case now.IsZero() && s.has(op+"AcceptsZeroNow"):
		now = future
	}
	if s.has("SubjectUnchecked") {
		subject = "unchecked"
	}
	return refuse(op, subject, now)
}

// key is what the store looks a subject up by.
func (s *brokenStore) key(subject string) string {
	switch {
	case s.has("SubjectsFoldCase"):
		return strings.ToLower(subject)
	case s.has("SubjectsTrimSpace"):
		return strings.TrimRight(subject, " ")
	}
	return subject
}

// owners are the subjects op reaches: the one that was asked for, and with the
// fault IgnoresSubject every other. The caller holds the lock.
func (s *brokenStore) owners(op, subject string) []string {
	reached := []string{s.key(subject)}
	if s.has(op + "IgnoresSubject") {
		for held := range s.rows {
			if held != reached[0] {
				reached = append(reached, held)
			}
		}
	}
	return reached
}

// stored is what the store keeps of a sheet.
func (s *brokenStore) stored(sheet recovery.Sheet, now time.Time) (sheetRow, []code) {
	row := sheetRow{sheet.ID, sheet.CreatedAt}
	digests := sheet.Digests
	switch s.fault {
	case "SheetIDDropped":
		row.id = ""
	case "SheetIDTruncated":
		row.id = row.id[:min(len(row.id), 21)]
	case "CreatedAtDropped":
		row.createdAt = time.Time{}
	case "CreatedAtIsNow":
		row.createdAt = now
	case "CreatedAtIsTheWallClock":
		row.createdAt = time.Now()
	case "InstantsDropZone": // keeps the clock reading as if it were in UTC
		at := row.createdAt
		row.createdAt = time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
	case "InstantsCutToMillisecond":
		row.createdAt = row.createdAt.Truncate(time.Millisecond)
	case "LastDigestDropped":
		digests = digests[:len(digests)-1]
	case "SheetCutToSixteenCodes":
		digests = digests[:min(len(digests), 16)]
	}
	codes := make([]code, len(digests))
	for i, d := range digests {
		codes[i].digest = bytes.Clone(d)
	}
	return row, codes
}

func (s *brokenStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	if err := s.guard("Replace", sheet.Subject, now); err != nil {
		held := false
		s.access(func() { _, held = s.rows[sheet.Subject] })
		if !held && now.IsZero() && s.has("FirstReplaceWritesThenRefuses") {
			return errors.Join(err, s.Replace(ctx, sheet, future))
		}
		return err
	}
	key := s.key(sheet.Subject)
	if namesTwice(sheet.Digests) {
		switch s.fault {
		case "ReplaceTakesADigestTwice":
		case "ReplaceMergesADigestTwice":
			var once []keyring.Digest
			for _, d := range sheet.Digests {
				if !slices.ContainsFunc(once, d.Equal) {
					once = append(once, d)
				}
			}
			sheet.Digests = once
		case "ReplaceADigestTwiceIsDuplicate":
			return store.ErrDuplicate
		case "RefusedReplaceDropsTheOldSheet":
			s.access(func() { delete(s.rows, key); delete(s.codes, key) })
			return errTwice
		case "RefusedFirstSheetIsStored":
			row, codes := s.stored(sheet, now)
			s.access(func() {
				if _, ok := s.rows[key]; !ok {
					s.rows[key], s.codes[key] = row, codes
				}
			})
			return errTwice
		default:
			return errTwice
		}
	}
	if slices.ContainsFunc(sheet.Digests, empty) {
		switch s.fault {
		case "ReplaceTakesAnEmptyDigest":
		case "ReplaceLeavesOutAnEmptyDigest":
			sheet.Digests = slices.DeleteFunc(slices.Clone(sheet.Digests), empty)
		default:
			return errEmpty
		}
	}
	row, codes := s.stored(sheet, now)
	held := false
	upsert := func() {
		old, ok := s.rows[key]
		switch {
		case ok && s.has("ReplaceKeepsTheOldID"):
			row.id = old.id
		case ok && s.has("ReplaceKeepsTheOldCreatedAt"):
			row.createdAt = old.createdAt
		}
		s.rows[key] = row
	}
	remove := func() {
		_, held = s.rows[key]
		for i := range codes {
			for _, old := range s.codes[key] {
				if s.has("ReplaceKeepsUsedMarks") && old.digest.Equal(codes[i].digest) {
					codes[i].usedAt = old.usedAt
				}
			}
		}
		for _, owner := range s.owners("Replace", sheet.Subject) {
			if !s.has("ReplaceKeepsOldCodes") {
				delete(s.codes, owner)
			}
		}
	}
	insert := func() { s.codes[key] = append(s.codes[key], codes...) }
	switch s.fault {
	case "ReplaceKeepsANewerSheet":
		s.access(func() {
			if !s.rows[key].createdAt.After(row.createdAt) {
				upsert()
				remove()
				insert()
			}
		})
	case "ReplaceAfterARemovalIsHidden":
		s.access(func() {
			if !s.buried[key] {
				upsert()
				remove()
				insert()
			}
		})
	case "ReplaceKeepsTheLastOldCode":
		s.access(func() { s.stray[key] = slices.Clone(s.codes[key][max(0, len(s.codes[key])-1):]) }, upsert, remove, insert)
	case "ReplaceKeepsTheLosersCodes":
		s.access(remove)
		s.between()
		s.access(func() { s.stray[key] = s.codes[key] }, remove, upsert, insert)
	case "ReplaceInTwoAccesses":
		s.access()
		s.between()
		s.access(upsert, remove, insert)
	case "ReplaceWithoutTheSubjectLock", "FirstReplaceWithoutTheSubjectLock", "ReplaceRacesUndeclared":
		s.access(remove)
		if held != s.has("FirstReplaceWithoutTheSubjectLock") {
			s.between()
		}
		s.access(upsert, insert)
	case "ReplaceShowsTheNewIDOverOldCodes":
		s.access(upsert)
		s.between()
		s.access(remove, insert)
	case "ReplaceLosesItsCodesToARemoval":
		s.access(remove, insert)
		s.between()
		s.access(upsert)
	default:
		s.access(upsert, remove, insert)
	}
	return nil
}

// equal is how the store compares a stored digest with a given one.
func (s *brokenStore) equal(held, given keyring.Digest) bool {
	cut := func(d keyring.Digest, n int) keyring.Digest { return d[:max(0, min(n, len(d)))] }
	switch s.fault {
	case "DigestTruncated":
		return bytes.Equal(cut(held, 65), cut(given, 65))
	case "DigestsCompareAPrefix":
		return bytes.Equal(cut(held, len(held)-1), cut(given, len(given)-1))
	case "DigestsCompareTheTagOnly":
		return bytes.Equal(held.Tag(), given.Tag())
	}
	return held.Equal(given)
}

// pick returns the code that op finds: its owner and its index, or -1. The caller
// holds the lock.
func (s *brokenStore) pick(op, subject string, digests []keyring.Digest, now time.Time) (owner string, index int) {
	switch {
	case s.has(op + "LooksAtThreeDigests"):
		digests = digests[:min(len(digests), 3)]
	case s.has(op+"SkipsTheFirstDigest") && len(digests) > 1:
		digests = digests[1:]
	}
	for _, owner := range s.owners(op, subject) {
		row, held := s.rows[owner]
		switch {
		case !held && !s.has("DeleteLeavesCodes"),
			s.has(op+"RefusesAnEarlierNow") && now.Before(row.createdAt),
			s.has(op+"ExpiresAnOldSheet") && now.After(row.createdAt.AddDate(1, 0, 0)):
			continue
		}
		for i, c := range s.codes[owner] {
			usable := c.usedAt.IsZero() || s.has(op+"AcceptsAUsedCode", op+"AcceptsASpentCode")
			if usable && (s.has(op+"AcceptsAnyCode") || slices.ContainsFunc(digests, func(d keyring.Digest) bool { return s.equal(c.digest, d) })) {
				return owner, i
			}
		}
	}
	return "", -1
}

// status is what op answers for the owner's sheet. The caller holds the lock.
func (s *brokenStore) status(op, owner string) recovery.Status {
	row := s.rows[owner]
	remaining := 0
	for _, c := range s.codes[owner] {
		if c.usedAt.IsZero() || s.has(op+"CountsSpentCodes") {
			remaining++
		}
	}
	return recovery.Status{SheetID: row.id, Remaining: remaining, CreatedAt: row.createdAt}
}

// none is what op answers when it found nothing. The caller holds the lock.
func (s *brokenStore) none(op, subject string) (recovery.Status, error) {
	if _, held := s.rows[s.key(subject)]; !held && s.has(op+"UnknownIsNil") {
		return recovery.Status{}, nil
	}
	return recovery.Status{}, store.ErrNotFound
}

// rowFirst is the first of two reads: the sheet row, and then whatever runs
// between it and the codes.
func (s *brokenStore) rowFirst(subject string) (read sheetRow) {
	s.access(func() { read = s.rows[s.key(subject)] })
	s.between()
	return read
}

func (s *brokenStore) Find(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := s.guard("Find", subject, now); err != nil {
		return recovery.Status{}, err
	}
	var read sheetRow
	if s.has("FindReadsTwice") {
		read = s.rowFirst(subject)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, held := s.rows[s.key(subject)]; held && slices.ContainsFunc(s.stray[s.key(subject)], func(c code) bool {
		return slices.ContainsFunc(digests, c.digest.Equal)
	}) {
		return s.status("Find", s.key(subject)), nil
	}
	owner, i := s.pick("Find", subject, digests, now)
	if i < 0 {
		return s.none("Find", subject)
	}
	got := s.status("Find", owner)
	switch s.fault {
	case "FindSpends":
		s.codes[owner][i].usedAt = now
	case "FindReadsTwice":
		got.SheetID, got.CreatedAt = read.id, read.createdAt
	}
	return got, nil
}

func (s *brokenStore) Status(_ context.Context, subject string) (recovery.Status, error) {
	if err := s.guard("Status", subject, future); err != nil {
		return recovery.Status{}, err
	}
	var read sheetRow
	if s.has("StatusReadsTwice") {
		read = s.rowFirst(subject)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := s.key(subject)
	for _, other := range s.owners("Status", subject)[1:] {
		if s.rows[other].id != "" {
			owner = other
		}
	}
	if _, held := s.rows[owner]; !held {
		return s.none("Status", subject)
	}
	got := s.status("Status", owner)
	switch {
	case s.has("StatusReadsTwice"):
		got.SheetID, got.CreatedAt = read.id, read.createdAt
	case s.has("StatusHidesASpentSheet") && got.Remaining == 0:
		return recovery.Status{}, store.ErrNotFound
	}
	return got, nil
}

func (s *brokenStore) Spend(_ context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	if err := s.guard("Spend", subject, now); err != nil {
		if now.IsZero() && s.has("SpendWritesThenRefuses") {
			s.access(func() {
				for i := range s.codes[subject] {
					s.codes[subject][i].usedAt = future
				}
			})
		}
		return recovery.Status{}, err
	}
	if !slices.Contains(spendsInTwo, s.fault) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.spend(subject, digests, now)
	}
	var owner string
	var i int
	var row sheetRow
	var codes []code
	s.access(func() {
		owner, i = s.pick("Spend", subject, digests, now)
		row, codes = s.rows[owner], slices.Clone(s.codes[owner])
	})
	if i < 0 {
		return recovery.Status{}, store.ErrNotFound
	}
	s.between()
	s.mu.Lock()
	defer s.mu.Unlock()
	codes[i].usedAt = now
	current, held := s.rows[owner]
	same := held && current.id == row.id
	switch {
	case same && s.has("SpendReadThenWrite", "SpendRacesUndeclared"): // the code may be used by now
		s.codes[owner][i].usedAt = now
	case same && s.has("SpendWritesTheSheetBack", "SpendLosesUndeclared"),
		held && !same && s.has("SpendRevivesAReplacedSheet"),
		!held && s.has("SpendRevivesARemovedSheet"):
		s.rows[owner], s.codes[owner] = row, codes
	case held && !same && s.has("SpendAnswersAnotherSheet"):
	default:
		return s.spend(subject, digests, now)
	}
	return s.status("Spend", owner), nil
}

// spendsInTwo are the faults of a Spend that reads and then writes. The first one
// is none: it applies the whole condition again.
var spendsInTwo = []string{
	"SpendInTwoAccesses", "SpendReadThenWrite", "SpendRacesUndeclared", "SpendWritesTheSheetBack", "SpendLosesUndeclared",
	"SpendRevivesAReplacedSheet", "SpendAnswersAnotherSheet", "SpendRevivesARemovedSheet",
}

// spend is Spend in one access. The caller holds the lock.
func (s *brokenStore) spend(subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	owner, i := s.pick("Spend", subject, digests, now)
	if i < 0 {
		if codes := s.codes[s.key(subject)]; s.has("RefusedSpendMarksACode") && len(codes) > 0 {
			codes[0].usedAt = now
		}
		return s.none("Spend", subject)
	}
	before := s.status("Spend", owner)
	for at := range s.codes[owner] {
		if at == i && !s.has("SpendNeverMarks") || s.has("SpendMarksEveryCode") {
			s.codes[owner][at].usedAt = now
		}
	}
	if s.has("SpendMarksTheOtherSubjectsToo") {
		for _, codes := range s.codes {
			if i < len(codes) {
				codes[i].usedAt = now
			}
		}
	}
	after := s.status("Spend", owner)
	switch {
	case s.has("SpendAnswersTheCountBefore"):
		return before, nil
	case s.has("LastSpendDropsTheSheet") && after.Remaining == 0:
		delete(s.rows, owner)
	}
	return after, nil
}

func (s *brokenStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := s.guard("Delete", subject, now); err != nil {
		return err
	}
	found := false
	row := func() {
		for _, owner := range s.owners("Delete", subject) {
			_, held := s.rows[owner]
			found = found || held
			if !s.has("DeleteLeavesTheSheet") {
				delete(s.rows, owner)
			}
		}
	}
	codes := func() {
		if !s.has("DeleteLeavesCodes") {
			delete(s.codes, s.key(subject))
		}
	}
	key := s.key(subject)
	switch s.fault {
	case "DeleteTakesHalfANewSheet":
		s.access(row)
		s.between()
		s.access(codes)
	case "DeleteKeepsALaterSheet":
		s.access(func() {
			if !s.rows[key].createdAt.After(now) {
				row()
				codes()
			}
		})
	case "DeleteOnlyHidesTheCodes":
		s.access(func() { s.stray[key] = append(s.stray[key], s.codes[key]...) }, row, codes)
	case "ReplaceAfterARemovalIsHidden":
		s.access(row, codes, func() { s.buried[key] = s.buried[key] || found })
	default:
		s.access(row, codes)
	}
	if !found && s.has("DeleteUnknownFails") {
		return errors.New("no such subject")
	}
	return nil
}

// caught is a fault and the subtest that must fail for it.
type caught struct{ fault, fails string }

// singleCallFaults show in one call at a time.
var singleCallFaults = []caught{
	{"SheetIDDropped", "RoundTripsEveryField"},
	{"CreatedAtDropped", "RoundTripsEveryField"},
	{"CreatedAtIsNow", "RoundTripsEveryField"},
	{"CreatedAtIsTheWallClock", "RoundTripsEveryField"},
	{"InstantsDropZone", "RoundTripsEveryField"},
	{"InstantsCutToMillisecond", "RoundTripsEveryField"},
	{"LastDigestDropped", "RoundTripsEveryField"},
	{"StatusUnknownIsNil", "UnknownIsNotFound"},
	{"FindUnknownIsNil", "UnknownIsNotFound"},
	{"SpendUnknownIsNil", "UnknownIsNotFound"},
	{"FindAcceptsAnyCode", "WrongCodeIsNotFound"},
	{"SpendAcceptsAnyCode", "WrongCodeIsNotFound"},
	{"RefusedSpendMarksACode", "WrongCodeIsNotFound"},
	{"DigestsCompareAPrefix", "DigestsCompareWhole"},
	{"DigestsCompareTheTagOnly", "DigestsCompareWhole"},
	{"FindLooksAtThreeDigests", "MatchesAnyDigest"},
	{"SpendLooksAtThreeDigests", "MatchesAnyDigest"},
	{"FindSkipsTheFirstDigest", "MatchesAnyDigest"},
	{"SpendSkipsTheFirstDigest", "MatchesAnyDigest"},
	{"SpendNeverMarks", "CodeSpentOnce"},
	{"SpendAcceptsAUsedCode", "CodeSpentOnce"},
	{"SpendAnswersTheCountBefore", "SpendCountsWhatRemains"},
	{"SpendCountsSpentCodes", "SpendCountsWhatRemains"},
	{"StatusCountsSpentCodes", "SpendCountsWhatRemains"},
	{"LastSpendDropsTheSheet", "LastCodeKeepsTheSheet"},
	{"StatusHidesASpentSheet", "LastCodeKeepsTheSheet"},
	{"SpendMarksEveryCode", "SpendSpendsOnlyThatCode"},
	{"FindAcceptsASpentCode", "FindIgnoresSpentCodes"},
	{"FindCountsSpentCodes", "FindIgnoresSpentCodes"},
	{"FindSpends", "FindSpendsNothing"},
	{"ReplaceKeepsOldCodes", "ReplaceDropsTheOldCodes"},
	{"ReplaceKeepsTheOldID", "ReplaceDropsTheOldCodes"},
	{"ReplaceKeepsTheOldCreatedAt", "ReplaceDropsTheOldCodes"},
	{"ReplaceKeepsTheLastOldCode", "ReplaceDropsTheOldCodes"},
	{"ReplaceKeepsUsedMarks", "ReplaceStartsUnused"},
	{"ReplaceTakesADigestTwice", "ReplaceRefusesADigestTwice"},
	{"ReplaceMergesADigestTwice", "ReplaceRefusesADigestTwice"},
	{"ReplaceADigestTwiceIsDuplicate", "ReplaceRefusesADigestTwice"},
	{"RefusedReplaceDropsTheOldSheet", "ReplaceRefusesADigestTwice"},
	{"RefusedFirstSheetIsStored", "ReplaceRefusesADigestTwice"},
	{"ReplaceTakesAnEmptyDigest", "ReplaceRefusesAnEmptyDigest"},
	{"ReplaceLeavesOutAnEmptyDigest", "ReplaceRefusesAnEmptyDigest"},
	{"FindIgnoresSubject", "OtherSubjectUntouched"},
	{"SpendIgnoresSubject", "OtherSubjectUntouched"},
	{"StatusIgnoresSubject", "OtherSubjectUntouched"},
	{"ReplaceIgnoresSubject", "OtherSubjectUntouched"},
	{"DeleteIgnoresSubject", "OtherSubjectUntouched"},
	{"SpendMarksTheOtherSubjectsToo", "OtherSubjectUntouched"},
	{"SubjectsFoldCase", "SubjectsCompareAsBytes"},
	{"SubjectsTrimSpace", "SubjectsCompareAsBytes"},
	{"DeleteLeavesCodes", "DeleteLeavesNothing"},
	{"DeleteLeavesTheSheet", "DeleteLeavesNothing"},
	{"DeleteUnknownFails", "DeleteLeavesNothing"},
	{"DeleteOnlyHidesTheCodes", "DeleteLeavesNothing"},
	{"ReplaceAfterARemovalIsHidden", "DeleteLeavesNothing"},
	{"SpendRefusesAnEarlierNow", "NowDecidesNothing"},
	{"FindRefusesAnEarlierNow", "NowDecidesNothing"},
	{"SpendExpiresAnOldSheet", "NowDecidesNothing"},
	{"FindExpiresAnOldSheet", "NowDecidesNothing"},
	{"ReplaceKeepsANewerSheet", "NowDecidesNothing"},
	{"DeleteKeepsALaterSheet", "NowDecidesNothing"},
	{"ReplaceAcceptsZeroNow", "ZeroNowRefused"},
	{"FindAcceptsZeroNow", "ZeroNowRefused"},
	{"SpendAcceptsZeroNow", "ZeroNowRefused"},
	{"DeleteAcceptsZeroNow", "ZeroNowRefused"},
	{"SpendZeroNowIsNotFound", "ZeroNowRefused"},
	{"FindZeroNowIsNotFound", "ZeroNowRefused"},
	{"FirstReplaceWritesThenRefuses", "ZeroNowRefused"},
	{"SpendWritesThenRefuses", "ZeroNowRefused"},
	{"SubjectUnchecked", "SubjectOutsideTheRuleRefused"},
	{"SheetCutToSixteenCodes", "SizeFloors"},
	{"DigestTruncated", "SizeFloors"},
	{"SheetIDTruncated", "SizeFloors"},
}

// race is a fault that shows when calls overlap. The held call of method stops
// between its two accesses until its rivals have run; before is how many calls
// store what they race for.
type race struct {
	fault, method  string
	fails          string // the subtest that forces or starts the race
	before, rivals int
}

// overlapFaults show in one scenario of a raced method, forced through the seam
// or with both calls started at once.
var overlapFaults = []race{
	{"SpendReadThenWrite", "Spend", "SameCode", 1, 1},
	{"SpendWritesTheSheetBack", "Spend", "OtherCode", 1, 1},
	{"SpendRevivesAReplacedSheet", "Spend", "ReplacementInside", 1, 1},
	{"SpendAnswersAnotherSheet", "Spend", "ReplacementInside", 1, 1},
	{"SpendRevivesARemovedSheet", "Spend", "RemovalInside", 1, 1},
	{"ReplaceWithoutTheSubjectLock", "Replace", "TwoReplaces", 1, 1},
	{"ReplaceKeepsTheLosersCodes", "Replace", "TwoReplaces", 1, 1},
	{"FirstReplaceWithoutTheSubjectLock", "Replace", "TwoFirstReplaces", 0, 1},
	{"ReplaceShowsTheNewIDOverOldCodes", "Replace", "SpendInside", 1, 1},
	{"ReplaceLosesItsCodesToARemoval", "Replace", "RemovalInside", 1, 1},
}

// undeclaredFaults touch the data twice in a store without a seam, which only
// calls started at the same moment show.
var undeclaredFaults = []race{
	{"SpendRacesUndeclared", "Spend", "ConcurrentSpend_OneWinner", 1, raceCallers - 1},
	{"SpendLosesUndeclared", "Spend", "ConcurrentSpend_EveryCode", 1, 19},
	{"ReplaceRacesUndeclared", "Replace", "ConcurrentReplace_OneSheet", 1, raceCallers - 1},
	{"DeleteTakesHalfANewSheet", "Delete", "ConcurrentDelete_AWholeSheetOrNone", 1, 1},
	{"StatusReadsTwice", "Status", "ConcurrentReads_SeeOneSheet", 1, 1},
	{"FindReadsTwice", "Find", "ConcurrentReads_SeeOneSheet", 1, 1},
}

// broken opens the store with the race's fault.
func (r race) broken(_ *meeting, between func()) recovery.Store { return newBroken(r.fault, between) }

// throughSeam declares the method not atomic and gives the suite its seam.
func throughSeam(fault, method string) Harness {
	h := undeclared(fault)
	h.Atomic = allBut(method)
	h.Seam = func(_ *testing.T, between func()) recovery.Store { return newBroken(fault, between) }
	return h
}

// undeclared names every raced method in Atomic and gives no seam.
func undeclared(fault string) Harness {
	h := harness()
	h.New = func(*testing.T) recovery.Store { return newBroken(fault, func() {}) }
	return h
}

func TestMutants(t *testing.T) {
	t.Parallel()
	mutants := make([]mutant.Mutant, 0, len(singleCallFaults)+len(overlapFaults)+len(undeclaredFaults))
	for _, f := range singleCallFaults {
		mutants = append(mutants, mutant.Mutant{Name: f.fault, Fails: f.fails, Suite: Suite(undeclared(f.fault))})
	}
	for _, r := range overlapFaults {
		mutants = append(mutants, r.caught(r.fault, "Interleaved"+r.method+"/"+r.fails, throughSeam(r.fault, r.method), r.broken))
	}
	for _, r := range undeclaredFaults {
		mutants = append(mutants, r.caught(r.fault, r.fails, undeclared(r.fault), r.broken))
	}
	mutant.Run(t, mutants...)
}

// The broken store is right when no fault is named, in one access and in two with
// the condition applied again, so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	for fault, method := range map[string]string{"SpendInTwoAccesses": "Spend", "ReplaceInTwoAccesses": "Replace"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			Suite(throughSeam(fault, method))(t)
		})
	}
	t.Run("None", func(t *testing.T) {
		t.Parallel()
		Suite(undeclared(""))(t)
	})
}

// A subtest that no broken store fails is not known to catch anything.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	fails := map[string]bool{}
	for _, f := range singleCallFaults {
		fails[f.fails] = true
	}
	for _, r := range undeclaredFaults {
		fails[r.fails] = true
	}
	for _, r := range splitFaults {
		fails[r.fails] = true
	}
	for _, r := range overlapFaults {
		fails["Interleaved"+r.method+"/"+r.fails] = true
		fails["Concurrent"+r.method+"/"+r.fails] = true // TestDeclaredAtomic_IsRaced
	}
	for _, m := range misuses() {
		fails[m.Fails] = true
	}
	want := []string{"Harness"}
	for _, tc := range subtests {
		want = append(want, tc.name)
	}
	for _, sc := range forced {
		want = append(want, sc.name)
	}
	for _, m := range raced {
		want = append(want, "Interleaved"+m.method)
		for _, sc := range m.scenarios {
			want = append(want, "Interleaved"+m.method+"/"+sc.name, "Concurrent"+m.method+"/"+sc.name)
		}
	}
	for _, name := range want {
		if !fails[name] {
			t.Errorf("no broken store fails the subtest %s", name)
		}
	}
}

// No method returns a Sheet, so a field added to it could be lost by every store
// and no subtest would notice. This one fails until the suite reads the field.
func TestSuite_KnowsEveryField(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		of   any
		want []string
	}{
		{recovery.Sheet{}, []string{"Subject", "ID", "Digests", "CreatedAt"}},
		{recovery.Status{}, []string{"SheetID", "Remaining", "CreatedAt"}},
	} {
		var names []string
		for _, f := range reflect.VisibleFields(reflect.TypeOf(tc.of)) {
			names = append(names, f.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("%T has the fields %v, and the suite reads %v", tc.of, names, tc.want)
		}
	}
}
