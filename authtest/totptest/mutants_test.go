package totptest

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// brokenStore is a store on the map of the memory store that breaks the one rule
// its fault names, and none when fault is "". It is wrong in its logic only:
// every access takes the lock, or the race detector would end the child for
// another reason than the suite.
type brokenStore struct {
	MemoryStore
	fault   string
	between func() // runs between the two accesses of a method that has two
}

func (s *brokenStore) has(faults ...string) bool { return slices.Contains(faults, s.fault) }

// second is what the second access of a method with two does with a record that
// changed since the first.
type second uint8

const (
	oneAccess  second = iota
	rechecks          // applies the whole condition again: correct
	lostUpdate        // writes what follows from the record it read
	unchecked         // applies the change without the condition
	revives           // writes the record it read back over nothing
	overwrites        // writes the record it read over another one
	removes           // Enable: empties the pending slot whoever is in it
)

// seconds holds the faults that show only when two calls overlap. A name begins
// with the operation it breaks.
var seconds = map[string]second{
	"CountRechecks":               rechecks,
	"CountReadThenWrite":          lostUpdate,
	"CountRacesUndeclared":        lostUpdate,
	"CountChecksTheCapFirst":      unchecked,
	"CountRevivesARemoved":        revives,
	"CountWritesOverANewPending":  overwrites,
	"AdvanceRechecks":             rechecks,
	"AdvanceReadThenWrite":        lostUpdate,
	"AdvanceRacesUndeclared":      lostUpdate,
	"AdvanceLowersTheStep":        unchecked,
	"AdvanceLowersUndeclared":     unchecked,
	"AdvanceRevivesARemoved":      revives,
	"AdvanceWritesOverANewSecret": overwrites,
	"EnableRechecks":              rechecks,
	"EnableReadThenWrite":         lostUpdate,
	"EnableRacesUndeclared":       lostUpdate,
	"EnablePromotesANewPending":   unchecked,
	"EnableWritesOverARemoval":    revives,
	"EnableDeletesANewPending":    removes,
	"ResealRechecks":              rechecks,
	"ResealReadThenWrite":         lostUpdate,
	"ResealRacesUndeclared":       lostUpdate,
	"ResealRevivesARemoved":       revives,
	"ResealWritesOverANewSecret":  overwrites,
	"InsertRechecks":              rechecks,
	"InsertReadThenWrite":         lostUpdate,
	"InsertRacesUndeclared":       lostUpdate,
	"InsertWritesOverAnEnrolment": lostUpdate,
}

func (s *brokenStore) second(op string) second {
	if strings.HasPrefix(s.fault, op) {
		return seconds[s.fault]
	}
	return oneAccess
}

// guard refuses the arguments no store takes.
func (s *brokenStore) guard(op, subject string, now time.Time) error {
	switch {
	case now.IsZero() && s.has(op+"ZeroNowIsNotFound"):
		return store.ErrNotFound
	case now.IsZero() && s.has(op+"AcceptsZeroNow"):
		now = exact
	}
	if s.has("SubjectUnchecked") {
		subject = "unchecked"
	}
	return refuse(op, subject, now)
}

// at is the instant the store compares with.
func (s *brokenStore) at(now time.Time) time.Time {
	_, offset := now.Zone()
	switch {
	case s.has("StoreClock"):
		return time.Now()
	case s.has("NowDropsZoneBehindUTC") && offset < 0, s.has("NowDropsZoneAheadOfUTC") && offset > 0:
		return wallClock(now)
	}
	return now
}

// wallClock returns the clock reading of at as if it were in UTC.
func wallClock(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

func (s *brokenStore) live(op string, r *totp.Record, now time.Time) bool {
	now = s.at(now)
	switch {
	case s.has(op + "IgnoresExpiry"):
		return true
	case s.has(op + "ExpiryInclusive"):
		return !r.ExpiresAt.Before(now)
	}
	return r.ExpiresAt.After(now)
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

func (s *brokenStore) sameID(op, held, asked string) bool {
	switch {
	case s.has(op + "IgnoresID"):
		return true
	case s.has("IDsFoldCase"):
		return strings.EqualFold(held, asked)
	}
	return held == asked
}

// save stores r. The caller holds the lock.
func (s *brokenStore) save(key slot, r totp.Record) {
	switch s.fault {
	case "LastStepDropped":
		r.LastStep = 0
	case "FailuresDropped":
		r.Failures = 0
	case "CreatedAtDropped":
		r.CreatedAt = time.Time{}
	case "StepCutTo32Bits":
		r.LastStep = uint64(uint32(r.LastStep))
	case "SecretTruncated":
		r.Secret = r.Secret[:min(len(r.Secret), 137)]
	}
	for _, at := range []*time.Time{&r.CreatedAt, &r.ConfirmedAt, &r.ExpiresAt} {
		switch s.fault {
		case "InstantsDropZone":
			*at = wallClock(*at)
		case "InstantsCutToMillisecond":
			*at = at.Truncate(time.Millisecond)
		}
	}
	s.write(key, r)
}

// subjects are the ones op reaches: the one that was asked for, and with the
// fault IgnoresSubject every other.
func (s *brokenStore) subjects(op, subject string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	reached := []string{s.key(subject)}
	if s.has(op + "IgnoresSubject") {
		for held := range s.records {
			if !slices.Contains(reached, held.subject) {
				reached = append(reached, held.subject)
			}
		}
	}
	return reached
}

func (s *brokenStore) load(key slot) (totp.Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[key]
	return r, ok
}

// update applies next to the record id of the subject, in either slot, when may
// allows it, and returns the last record it wrote.
func (s *brokenStore) update(op, subject, id string, may func(r *totp.Record) bool, next func(r *totp.Record)) (after totp.Record, ok bool) {
	for _, owner := range s.subjects(op, subject) {
		for _, pending := range []bool{true, false} {
			if r, changed := s.updateSlot(op, slot{owner, pending}, id, may, next); changed {
				after, ok = r, true
			}
		}
	}
	return after, ok
}

func (s *brokenStore) updateSlot(op string, key slot, id string, may func(r *totp.Record) bool, next func(r *totp.Record)) (totp.Record, bool) {
	allowed := func(r *totp.Record, held bool) bool { return held && s.sameID(op, r.ID, id) && may(r) }
	then := s.second(op)
	read := totp.Record{}
	if then != oneAccess {
		var held bool
		if read, held = s.load(key); !allowed(&read, held) {
			return totp.Record{}, false
		}
		s.between()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, held := s.records[key]
	same := held && r.ID == read.ID
	switch {
	case then == lostUpdate && same, then == revives && !held, then == overwrites && held && !same:
		r = read
	case then == unchecked && same:
	case !allowed(&r, held):
		return totp.Record{}, false
	}
	next(&r)
	s.save(key, r)
	return r, true
}

func (s *brokenStore) PutPending(_ context.Context, r totp.Record, now time.Time) error {
	if err := s.guard("PutPending", r.Subject, now); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, current := slot{s.key(r.Subject), true}, slot{s.key(r.Subject), false}
	before, held := s.records[pending]
	_, enrolled := s.records[current]
	switch {
	case s.has("PutPendingKeepsTheFirst") && held:
		return nil
	case s.has("PutPendingKeepsFailures") && held:
		r.Failures = before.Failures
	case s.has("PendingIsAlsoCurrent") && !enrolled, s.has("PutPendingOverwritesCurrent") && enrolled:
		s.save(current, r)
	case s.has("PutPendingDeletesCurrent"):
		delete(s.records, current)
	}
	s.save(pending, r)
	return nil
}

func (s *brokenStore) Pending(_ context.Context, subject string, now time.Time) (totp.Record, error) {
	if err := s.guard("Pending", subject, now); err != nil {
		return totp.Record{}, err
	}
	r, held := s.load(slot{s.key(subject), true})
	if !held || !s.live("Pending", &r, now) {
		return totp.Record{}, store.ErrNotFound
	}
	return clone(r), nil
}

func (s *brokenStore) Current(_ context.Context, subject string) (totp.Record, error) {
	if err := s.guard("Current", subject, exact); err != nil {
		return totp.Record{}, err
	}
	r, held := s.load(slot{s.key(subject), false})
	if !held && !s.has("CurrentUnknownIsNil") {
		return totp.Record{}, store.ErrNotFound
	}
	return clone(r), nil
}

func (s *brokenStore) CountAttempt(_ context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	if err := s.guard("Count", subject, now); err != nil {
		return 0, false, err
	}
	pending, isPending := s.load(slot{s.key(subject), true})
	if _, enrolled := s.load(slot{s.key(subject), false}); s.has("CountUnknownFails") && !enrolled && !isPending {
		return 0, false, errors.New("no such record")
	}
	r, counted := s.update("Count", subject, id, func(r *totp.Record) bool {
		switch {
		case r.State == totp.Disabled && !s.has("CountOnDisabled"), r.State == totp.Pending && !s.live("Count", r, now):
			return false
		case s.has("CountPassesMax"):
			return r.Failures <= limit
		case s.has("CountIgnoresALowerMax"):
			return r.Failures != limit
		}
		return r.Failures < limit
	}, func(r *totp.Record) {
		r.Failures++
		last := r.Failures >= limit
		switch s.fault {
		case "CountNeverDisables":
			last = false
		case "CountDisablesEarly":
			last = r.Failures >= limit-1
		case "CountMovesLastStep":
			r.LastStep++
		}
		if last && (r.State == totp.Enabled || s.has("CountDisablesPending")) {
			r.State = totp.Disabled
		}
	})
	switch {
	case counted && s.has("CountAnswersBeforeCounting"):
		return r.Failures - 1, true, nil
	case counted && s.has("CountHitsBothSlots") && isPending && id == pending.ID:
		s.mu.Lock()
		defer s.mu.Unlock()
		if current, enrolled := s.records[slot{s.key(subject), false}]; enrolled {
			current.Failures++
			s.save(slot{s.key(subject), false}, current)
		}
	}
	return r.Failures, counted, nil
}

func (s *brokenStore) AdvanceStep(_ context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	if err := s.guard("Advance", subject, now); err != nil {
		return false, err
	}
	_, ok := s.update("Advance", subject, id, func(r *totp.Record) bool {
		switch {
		case r.State == totp.Pending && !s.has("AdvanceOnPending"), r.State == totp.Disabled && s.has("AdvanceRefusesDisabled"):
			return false
		case s.has("AdvanceLowerStepOnDisabled") && r.State == totp.Disabled:
			return step != r.LastStep
		case s.has("AdvanceAcceptsEqualStep"):
			return step >= r.LastStep && step > 0
		case s.has("AdvanceAcceptsLowerStep"):
			return step != r.LastStep
		case s.has("AdvanceAcceptsFirstZero"):
			return step > r.LastStep || step == 0 && r.LastStep == 0
		}
		return step > r.LastStep
	}, func(r *totp.Record) {
		if s.has("AdvanceNeverStores") {
			return
		}
		r.LastStep = step
		if !s.has("AdvanceLeavesDisabled") {
			r.State = totp.Enabled
		}
		if !s.has("AdvanceKeepsFailures") {
			r.Failures = 0
		}
	})
	if !ok && s.has("RefusedAdvanceClearsFailures") {
		s.update("", subject, id, func(*totp.Record) bool { return true }, func(r *totp.Record) { r.Failures = 0 })
	}
	return ok, nil
}

func (s *brokenStore) Enable(_ context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	if err := s.guard("Enable", subject, now); err != nil {
		return false, err
	}
	ok := false
	for _, owner := range s.subjects("Enable", subject) {
		if s.enable(owner, id, secret, step, now) {
			ok = true
		}
	}
	return ok, nil
}

func (s *brokenStore) enable(owner, id string, secret keyring.Sealed, step uint64, now time.Time) bool {
	from, to := slot{owner, true}, slot{owner, false}
	allowed := func(r *totp.Record, held bool) bool {
		current, _ := s.records[to] //nolint:errcheck // the zero record has no id
		named := s.sameID("Enable", r.ID, id) || s.has("EnableTakesTheCurrentID") && current.ID == id
		if s.has("EnableRefusesOverADisabled") && current.State == totp.Disabled {
			return false
		}
		return held && named && s.live("Enable", r, now)
	}
	then := s.second("Enable")
	read := totp.Record{}
	if then != oneAccess {
		s.mu.Lock()
		var held bool
		read, held = s.records[from]
		held = allowed(&read, held)
		s.mu.Unlock()
		if !held {
			return false
		}
		s.between()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, held := s.records[from]
	same := held && r.ID == read.ID
	switch {
	case then == lostUpdate, then == revives && !held, then == removes && held:
		r = read
	case then == unchecked && held:
	case !allowed(&r, held):
		switch s.fault {
		case "RefusedEnableDeletesCurrent":
			delete(s.records, to)
		case "EnableAgainIsTrue":
			return s.records[to].ID == id
		}
		return false
	}
	if then != lostUpdate || same {
		delete(s.records, from)
	}
	if s.has("EnableLeavesPending") {
		s.save(from, r)
	}
	if old, enrolled := s.records[to]; enrolled && s.has("EnableLeavesTwoCurrent") {
		s.save(slot{owner, true}, old)
	}
	enabled := promoted(r, secret, step, now)
	switch s.fault {
	case "EnableKeepsThePendingSecret":
		enabled.Secret = r.Secret
	case "EnableDropsTheStep":
		enabled.LastStep = 0
	case "EnableKeepsFailures":
		enabled.Failures = r.Failures
	case "EnableKeepsConfirmedAtZero":
		enabled.ConfirmedAt = time.Time{}
	}
	if old, ok := s.records[to]; ok && old.State == totp.Disabled && s.has("EnableKeepsADisabledRecord") {
		return true
	}
	s.save(to, enabled)
	return true
}

func (s *brokenStore) Reseal(_ context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	if err := s.guard("Reseal", subject, now); err != nil {
		return false, err
	}
	_, ok := s.update("Reseal", subject, id, func(r *totp.Record) bool {
		switch {
		case r.State == totp.Pending && s.has("ResealSkipsPending"):
			return false
		case s.has("ResealIgnoresOld"), s.has("ResealIgnoresOldOnDisabled") && r.State == totp.Disabled:
			return true
		case s.has("ResealComparesAPrefix"):
			return bytes.HasPrefix(r.Secret, old)
		}
		return bytes.Equal(r.Secret, old)
	}, func(r *totp.Record) {
		r.Secret = sealed
		switch {
		case s.has("ResealClearsFailures"):
			r.Failures = 0
		case s.has("ResealEnablesDisabled") && r.State == totp.Disabled:
			r.State = totp.Enabled
		}
	})
	return ok, nil
}

func (s *brokenStore) Delete(_ context.Context, subject string, now time.Time) error {
	if err := s.guard("Delete", subject, now); err != nil {
		return err
	}
	owners := s.subjects("Delete", subject)
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, owner := range owners {
		for _, pending := range []bool{true, false} {
			if s.has("DeleteLeavesPending") && pending || s.has("DeleteLeavesCurrent") && !pending {
				continue
			}
			_, held := s.records[slot{owner, pending}]
			found = found || held
			delete(s.records, slot{owner, pending})
		}
	}
	if !found && s.has("DeleteUnknownFails") {
		return errors.New("no such subject")
	}
	return nil
}

func (s *brokenStore) Insert(_ context.Context, r totp.Record, now time.Time) error {
	if err := s.guard("Insert", r.Subject, now); err != nil {
		return err
	}
	key := slot{s.key(r.Subject), false}
	taken := func(held *totp.Record, ok bool) bool {
		return ok && !s.has("InsertOverwrites") && (held.State != totp.Disabled || !s.has("InsertOverwritesDisabled"))
	}
	then := s.second("Insert")
	if then != oneAccess {
		if held, ok := s.load(key); taken(&held, ok) {
			return store.ErrDuplicate
		}
		s.between()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.records[key]; then != lostUpdate && taken(&held, ok) {
		return store.ErrDuplicate
	}
	s.save(key, r)
	if s.has("InsertDeletesPending") {
		delete(s.records, slot{s.key(r.Subject), true})
	}
	return nil
}

// caught is a fault and the subtest that must fail for it.
type caught struct{ fault, fails string }

// singleCallFaults show in one call at a time.
var singleCallFaults = []caught{
	{"PendingIsAlsoCurrent", "PutPendingThenPending"},
	{"LastStepDropped", "RoundTripsEveryField"},
	{"FailuresDropped", "RoundTripsEveryField"},
	{"CreatedAtDropped", "RoundTripsEveryField"},
	{"InstantsDropZone", "RoundTripsEveryField"},
	{"InstantsCutToMillisecond", "RoundTripsEveryField"},
	{"PutPendingKeepsTheFirst", "PutPendingReplacesPending"},
	{"PutPendingKeepsFailures", "PutPendingReplacesPending"},
	{"PutPendingOverwritesCurrent", "PutPendingKeepsCurrent"},
	{"PutPendingDeletesCurrent", "PutPendingKeepsCurrent"},
	{"CurrentUnknownIsNil", "UnknownIsNotFound"},
	{"CountUnknownFails", "UnknownIsNotFound"},
	{"PendingIgnoresExpiry", "PendingExpiryBoundary"},
	{"PendingExpiryInclusive", "PendingExpiryBoundary"},
	{"StoreClock", "InstantsDecideNotTheWallClock"},
	{"NowDropsZoneBehindUTC", "InstantsDecideNotTheWallClock"},
	{"NowDropsZoneAheadOfUTC", "InstantsDecideNotTheWallClock"},
	{"CountAnswersBeforeCounting", "CountsUpToMax"},
	{"CountPassesMax", "CountsUpToMax"},
	{"CountNeverDisables", "LastPlaceDisables"},
	{"CountDisablesEarly", "LastPlaceDisables"},
	{"CountOnDisabled", "LastPlaceDisables"},
	{"CountDisablesPending", "PendingNeverDisables"},
	{"CountHitsBothSlots", "PendingNeverDisables"},
	{"CountIgnoresALowerMax", "LoweredMaxCountsNothing"},
	{"CountIgnoresID", "CountNeedsTheID"},
	{"IDsFoldCase", "CountNeedsTheID"},
	{"CountIgnoresExpiry", "CountExpiryBoundary"},
	{"CountExpiryInclusive", "CountExpiryBoundary"},
	{"CountMovesLastStep", "CountKeepsTheRest"},
	{"AdvanceAcceptsEqualStep", "StepIsAcceptedOnce"},
	{"AdvanceAcceptsLowerStep", "StepIsAcceptedOnce"},
	{"AdvanceNeverStores", "StepIsAcceptedOnce"},
	{"AdvanceAcceptsFirstZero", "StepZeroNeverAdvances"},
	{"AdvanceKeepsFailures", "StepClearsFailures"},
	{"RefusedAdvanceClearsFailures", "StepClearsFailures"},
	{"AdvanceRefusesDisabled", "StepOnDisabledEnables"},
	{"AdvanceLeavesDisabled", "StepOnDisabledEnables"},
	{"AdvanceOnPending", "StepOnPendingRefused"},
	{"AdvanceIgnoresID", "StepNeedsTheID"},
	{"EnableKeepsThePendingSecret", "EnablePromotes"},
	{"EnableDropsTheStep", "EnablePromotes"},
	{"EnableKeepsFailures", "EnablePromotes"},
	{"EnableKeepsConfirmedAtZero", "EnablePromotes"},
	{"EnableLeavesPending", "EnablePromotes"},
	{"EnableLeavesTwoCurrent", "EnableReplacesCurrent"},
	{"EnableIgnoresID", "EnableNeedsThePendingID"},
	{"EnableTakesTheCurrentID", "EnableNeedsThePendingID"},
	{"EnableRefusesOverADisabled", "EnableReplacesCurrent"},
	{"EnableKeepsADisabledRecord", "EnableReplacesCurrent"},
	{"AdvanceLowerStepOnDisabled", "StepOnDisabledEnables"},
	{"ResealIgnoresOldOnDisabled", "ResealNeedsTheOldBytes"},
	{"EnableIgnoresExpiry", "EnableExpiryBoundary"},
	{"EnableExpiryInclusive", "EnableExpiryBoundary"},
	{"RefusedEnableDeletesCurrent", "EnableExpiryBoundary"},
	{"EnableAgainIsTrue", "EnableTwiceIsFalse"},
	{"ResealIgnoresOld", "ResealNeedsTheOldBytes"},
	{"ResealComparesAPrefix", "ResealNeedsTheOldBytes"},
	{"ResealClearsFailures", "ResealKeepsTheRest"},
	{"ResealEnablesDisabled", "ResealKeepsTheRest"},
	{"ResealSkipsPending", "ResealKeepsTheRest"},
	{"ResealIgnoresID", "ResealNeedsTheID"},
	{"DeleteLeavesPending", "DeleteRemovesBothSlots"},
	{"DeleteLeavesCurrent", "DeleteRemovesBothSlots"},
	{"DeleteUnknownFails", "DeleteRemovesBothSlots"},
	{"CountIgnoresSubject", "OtherSubjectUntouched"},
	{"AdvanceIgnoresSubject", "OtherSubjectUntouched"},
	{"EnableIgnoresSubject", "OtherSubjectUntouched"},
	{"ResealIgnoresSubject", "OtherSubjectUntouched"},
	{"DeleteIgnoresSubject", "OtherSubjectUntouched"},
	{"SubjectsFoldCase", "SubjectsCompareAsBytes"},
	{"SubjectsTrimSpace", "SubjectsCompareAsBytes"},
	{"PutPendingAcceptsZeroNow", "ZeroNowRefused"},
	{"PendingAcceptsZeroNow", "ZeroNowRefused"},
	{"CountAcceptsZeroNow", "ZeroNowRefused"},
	{"AdvanceAcceptsZeroNow", "ZeroNowRefused"},
	{"EnableAcceptsZeroNow", "ZeroNowRefused"},
	{"ResealAcceptsZeroNow", "ZeroNowRefused"},
	{"DeleteAcceptsZeroNow", "ZeroNowRefused"},
	{"InsertAcceptsZeroNow", "ZeroNowRefused"},
	{"PendingZeroNowIsNotFound", "ZeroNowRefused"},
	{"SubjectUnchecked", "SubjectOutsideTheRuleRefused"},
	{"SecretTruncated", "SizeFloors"},
	{"StepCutTo32Bits", "SizeFloors"},
	{"InsertDeletesPending", "InsertThenCurrent"},
	{"InsertOverwrites", "InsertHeld_ErrDuplicate"},
	{"InsertOverwritesDisabled", "InsertHeld_ErrDuplicate"},
}

// race is a fault that shows when calls overlap: one call of the method is held
// between its two accesses while its rivals run.
type race struct {
	fault, method string
	before        int // how many calls for the subject the suite makes to prepare the race
	rivals        int
}

// overlap is a race of two calls, in one scenario of one method.
type overlap struct {
	race
	scenario string
}

var overlapFaults = []overlap{
	{race{"CountReadThenWrite", "CountAttempt", 2, 1}, "TwoCounts"},
	{race{"CountChecksTheCapFirst", "CountAttempt", 6, 1}, "LastPlace"},
	{race{"CountRevivesARemoved", "CountAttempt", 2, 1}, "RemovalInside"},
	{race{"CountWritesOverANewPending", "CountAttempt", 2, 1}, "EnrolmentInside"},
	{race{"AdvanceReadThenWrite", "AdvanceStep", 2, 1}, "SameStep"},
	{race{"AdvanceLowersTheStep", "AdvanceStep", 2, 1}, "HigherStepInside"},
	{race{"AdvanceWritesOverANewSecret", "AdvanceStep", 3, 1}, "EnrolmentInside"},
	{race{"AdvanceRevivesARemoved", "AdvanceStep", 2, 1}, "RemovalInside"},
	{race{"EnableReadThenWrite", "Enable", 1, 1}, "OneWinner"},
	{race{"EnableDeletesANewPending", "Enable", 3, 1}, "EnrolmentInside"},
	{race{"EnablePromotesANewPending", "Enable", 3, 1}, "EnrolmentInside"},
	{race{"EnableWritesOverARemoval", "Enable", 1, 1}, "RemovalInside"},
	{race{"ResealReadThenWrite", "Reseal", 2, 1}, "TwoReseals"},
	{race{"ResealWritesOverANewSecret", "Reseal", 3, 1}, "EnrolmentInside"},
	{race{"ResealRevivesARemoved", "Reseal", 2, 1}, "RemovalInside"},
	{race{"InsertReadThenWrite", "Insert", 0, 1}, "OneWinner"},
	{race{"InsertWritesOverAnEnrolment", "Insert", 1, 1}, "EnrolmentInside"},
}

// crowd is a race of many calls, in one subtest.
type crowd struct {
	race
	fails string
}

// undeclaredFaults are named in Atomic and touch the data twice, which only
// calls that really overlap show.
var undeclaredFaults = []crowd{
	{race{"CountRacesUndeclared", "CountAttempt", 2, raceCallers - 1}, "ConcurrentCount_StopsAtMax"},
	{race{"AdvanceRacesUndeclared", "AdvanceStep", 2, raceCallers - 1}, "ConcurrentAdvance_OneWinner"},
	{race{"AdvanceLowersUndeclared", "AdvanceStep", 2, raceCallers - 1}, "ConcurrentAdvance_HighestStays"},
	{race{"EnableRacesUndeclared", "Enable", 1, raceCallers - 1}, "ConcurrentEnable_OneWinner"},
	{race{"ResealRacesUndeclared", "Reseal", 2, raceCallers - 1}, "ConcurrentReseal_OneWinner"},
	{race{"InsertRacesUndeclared", "Insert", 0, raceCallers - 1}, "ConcurrentInsert_OneWinner"},
}

// broken is a harness over a store with this fault, whose two accesses are
// close together.
func broken(fault string) Harness {
	h := harness()
	h.New = func(*testing.T) totp.Store { return &brokenStore{fault: fault, between: func() {}} }
	return h
}

// throughSeam declares the method not atomic and gives the suite its seam.
func throughSeam(fault, method string) Harness {
	h := broken(fault)
	h.Atomic = slices.DeleteFunc(slices.Clone(allAtomic), func(name string) bool { return name == method })
	h.Seam = func(_ *testing.T, between func()) totp.Store { return &brokenStore{fault: fault, between: between} }
	return h
}

func TestMutants(t *testing.T) {
	t.Parallel()
	mutants := make([]mutant.Mutant, 0, len(singleCallFaults)+len(overlapFaults)+len(undeclaredFaults))
	for _, f := range singleCallFaults {
		mutants = append(mutants, mutant.Mutant{Name: f.fault, Fails: f.fails, Suite: Suite(broken(f.fault))})
	}
	for _, f := range overlapFaults {
		mutants = append(mutants, f.caught("Interleaved"+f.method+"/"+f.scenario, throughSeam(f.fault, f.method)))
	}
	for _, f := range undeclaredFaults {
		mutants = append(mutants, f.caught(f.fails, harness()))
	}
	mutant.Run(t, mutants...)
}

// The broken store is right when no fault is named, in one access and in two
// with the condition applied again, so a mutant fails for its fault alone.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	rechecking := map[string]string{
		"CountRechecks": "CountAttempt", "AdvanceRechecks": "AdvanceStep", "EnableRechecks": "Enable",
		"ResealRechecks": "Reseal", "InsertRechecks": "Insert",
	}
	for fault, method := range rechecking {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			Suite(throughSeam(fault, method))(t)
		})
	}
	t.Run("None", func(t *testing.T) {
		t.Parallel()
		Suite(broken(""))(t)
	})
}

// A subtest that no broken store fails is not known to catch anything.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	fails := map[string]bool{}
	for _, f := range singleCallFaults {
		fails[f.fails] = true
	}
	for _, f := range undeclaredFaults {
		fails[f.fails] = true
	}
	for _, f := range overlapFaults {
		fails["Interleaved"+f.method+"/"+f.scenario] = true
		fails["Concurrent"+f.method+"/"+f.scenario] = true // TestDeclaredAtomic_IsRaced
	}
	for _, m := range slices.Concat(misuses(), miscapabilities()) {
		fails[m.Fails] = true
	}
	want := []string{"Harness", "Capabilities"}
	for _, tc := range subtests {
		want = append(want, tc.name)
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
