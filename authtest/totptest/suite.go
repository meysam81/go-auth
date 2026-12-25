package totptest

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// lifetime is how long a pending record lives where a subtest does not say
// otherwise, and limit is the cap on failures.
const (
	lifetime = time.Hour
	limit    = 5
)

// The instants the subtests pass, far from the wall clock on both sides, so a
// store that reads its own clock fails. Both sit at an odd microsecond count
// with a remainder below the microsecond, which a store may drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

// exact is an instant every store keeps as it is, for the subtests that go to
// either side of an expiry.
var exact = future.Truncate(time.Microsecond)

// behind and ahead are far from UTC. A server's local clock may give any now in
// one, and a store that keeps the clock reading and drops the offset moves every
// expiry by hours.
var behind, ahead = time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)

// subtest is one rule of the storage contract that one store proves alone; a
// failure names the rule.
type subtest struct {
	name    string
	imports bool // it needs the capability Import
	run     func(t *testing.T, s probe)
}

var subtests = []subtest{
	{name: "PutPendingThenPending", run: putPendingThenPending},
	{name: "RoundTripsEveryField", run: roundTripsEveryField},
	{name: "PutPendingReplacesPending", run: putPendingReplacesPending},
	{name: "PutPendingKeepsCurrent", run: putPendingKeepsCurrent},
	{name: "UnknownIsNotFound", run: unknownIsNotFound},
	{name: "PendingExpiryBoundary", run: pendingExpiryBoundary},
	{name: "InstantsDecideNotTheWallClock", run: instantsDecide},
	{name: "CountsUpToMax", run: countsUpToMax},
	{name: "LastPlaceDisables", run: lastPlaceDisables},
	{name: "PendingNeverDisables", run: pendingNeverDisables},
	{name: "LoweredMaxCountsNothing", run: loweredMaxCountsNothing},
	{name: "CountNeedsTheID", run: countNeedsTheID},
	{name: "CountExpiryBoundary", run: countExpiryBoundary},
	{name: "CountKeepsTheRest", run: countKeepsTheRest},
	{name: "StepIsAcceptedOnce", run: stepIsAcceptedOnce},
	{name: "StepZeroNeverAdvances", run: stepZeroNeverAdvances},
	{name: "StepClearsFailures", run: stepClearsFailures},
	{name: "StepOnDisabledEnables", run: stepOnDisabledEnables},
	{name: "StepOnPendingRefused", run: stepOnPendingRefused},
	{name: "StepNeedsTheID", run: stepNeedsTheID},
	{name: "EnablePromotes", run: enablePromotes},
	{name: "EnableReplacesCurrent", run: enableReplacesCurrent},
	{name: "EnableNeedsThePendingID", run: enableNeedsThePendingID},
	{name: "EnableExpiryBoundary", run: enableExpiryBoundary},
	{name: "EnableTwiceIsFalse", run: enableTwiceIsFalse},
	{name: "ResealNeedsTheOldBytes", run: resealNeedsTheOldBytes},
	{name: "ResealKeepsTheRest", run: resealKeepsTheRest},
	{name: "ResealNeedsTheID", run: resealNeedsTheID},
	{name: "DeleteRemovesBothSlots", run: deleteRemovesBothSlots},
	{name: "OtherSubjectUntouched", run: otherSubjectUntouched},
	{name: "SubjectsCompareAsBytes", run: subjectsCompareAsBytes},
	{name: "ZeroNowRefused", run: zeroNowRefused},
	{name: "SubjectOutsideTheRuleRefused", run: subjectOutsideTheRuleRefused},
	{name: "SizeFloors", run: sizeFloors},
	{name: "InsertThenCurrent", imports: true, run: insertThenCurrent},
	{name: "InsertHeld_ErrDuplicate", imports: true, run: insertHeld},
	{name: "ConcurrentCount_StopsAtMax", run: concurrentCount},
	{name: "ConcurrentAdvance_OneWinner", run: concurrentAdvance},
	{name: "ConcurrentAdvance_HighestStays", run: concurrentAdvanceHighest},
	{name: "ConcurrentEnable_OneWinner", run: concurrentEnable},
	{name: "ConcurrentReseal_OneWinner", run: concurrentReseal},
	{name: "ConcurrentInsert_OneWinner", imports: true, run: concurrentInsert},
}

// Suite returns a test that proves the store of h. Run it from your own test
// against your database-backed store:
//
//	func TestTOTPStore(t *testing.T) {
//		totptest.Suite(totptest.Harness{
//			New:          func(t *testing.T) totp.Store { return newSQLStore(t) },
//			NewSubject:   func(t *testing.T) string { return insertUser(t) },
//			Capabilities: totptest.Capabilities{Import: true},
//			Seam:         func(t *testing.T, between func()) totp.Store { return newSQLStoreWith(t, between) },
//			Atomic:       []string{"CountAttempt", "AdvanceStep", "Reseal", "Insert"},
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness, one whose store differs from its
// declaration in the subtest Capabilities, and both end the suite. A subtest of
// a capability that is not declared does not exist.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(races))
		if !t.Run("Capabilities", func(t *testing.T) { h.probe(t, h.New(t)) }) {
			t.FailNow()
		}
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range subtests {
			if h.Capabilities.Import || !tc.imports {
				t.Run(tc.name, func(t *testing.T) { tc.run(t, h.probe(t, h.New(t))) })
			}
		}
		for _, m := range raced {
			if m.imports && !h.Capabilities.Import {
				continue
			}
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
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx        context.Context // the subtest's
	store      totp.Store
	importer   totp.Importer // nil unless Import is declared
	newSubject func(t *testing.T) string
}

func (h Harness) probe(t *testing.T, s totp.Store) probe {
	t.Helper()
	if err := h.Capabilities.check(s); err != nil {
		t.Fatal(err)
	}
	importer, _ := s.(totp.Importer) //nolint:errcheck // check has compared it with what is declared
	return probe{ctx: t.Context(), store: s, importer: importer, newSubject: h.NewSubject}
}

// newID returns an id of the length the library writes.
func newID(t *testing.T) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(roundtrip.Bytes(t, 16))
}

// newSecret returns bytes of the length of a sealed secret of 20 bytes.
func newSecret(t *testing.T) keyring.Sealed {
	t.Helper()
	return roundtrip.Bytes(t, 80)
}

// pendingRecord returns a pending record made at now.
func pendingRecord(t *testing.T, subject string, now time.Time) totp.Record {
	t.Helper()
	return totp.Record{
		Subject:   subject,
		ID:        newID(t),
		Secret:    newSecret(t),
		State:     totp.Pending,
		CreatedAt: now,
		ExpiresAt: now.Add(lifetime),
	}
}

// enabledRecord returns an enabled record made at now.
func enabledRecord(t *testing.T, subject string, now time.Time) totp.Record {
	t.Helper()
	r := pendingRecord(t, subject, now)
	return promoted(r, r.Secret, 3, now)
}

func (s probe) put(t *testing.T, r totp.Record, now time.Time) {
	t.Helper()
	if err := s.store.PutPending(s.ctx, r, now); err != nil {
		t.Fatalf("PutPending at %v: %v", now, err)
	}
}

// pending stores and returns a fresh pending record of the subject.
func (s probe) pending(t *testing.T, subject string) totp.Record {
	t.Helper()
	r := pendingRecord(t, subject, exact)
	s.put(t, r, exact)
	return r
}

// enrolled gives the subject a current record whose last step is step, by the
// two calls every store has, and returns it.
func (s probe) enrolled(t *testing.T, subject string, step uint64) totp.Record {
	t.Helper()
	r := s.pending(t, subject)
	secret := newSecret(t)
	s.enable(t, "the enrolment that prepares the subtest", &r, secret, step, exact, true)
	return promoted(r, secret, step, exact)
}

// failed makes n failed attempts on a current record, below the cap, and keeps
// r equal to what is stored.
func (s probe) failed(t *testing.T, r *totp.Record, n int) {
	t.Helper()
	for range n {
		r.Failures++
		s.count(t, "an attempt that prepares the subtest", r.Subject, r.ID, 100, exact, r.Failures)
	}
}

// disabled gives the subject a disabled record and returns it.
func (s probe) disabled(t *testing.T, subject string, step uint64) totp.Record {
	t.Helper()
	r := s.enrolled(t, subject, step)
	s.failed(t, &r, limit-1)
	s.count(t, "the attempt that disables", subject, r.ID, limit, exact, limit)
	r.Failures, r.State = limit, totp.Disabled
	return r
}

// differs says how the pending or current record of want's subject is not
// want, or "".
func (s probe) differs(want *totp.Record) string {
	var got totp.Record
	var err error
	name := "Current"
	if want.State == totp.Pending {
		name = "Pending"
		got, err = s.store.Pending(s.ctx, want.Subject, want.ExpiresAt.Add(-time.Second))
	} else {
		got, err = s.store.Current(s.ctx, want.Subject)
	}
	if err != nil {
		return name + ": " + err.Error()
	}
	if field := roundtrip.Diff(got, *want); field != "" {
		return name + ": the field " + field + " differs"
	}
	return ""
}

// holds requires each record to be stored, field for field.
func (s probe) holds(t *testing.T, why string, records ...totp.Record) {
	t.Helper()
	for i := range records {
		if diff := s.differs(&records[i]); diff != "" {
			t.Fatalf("%s: %s", why, diff)
		}
	}
}

func notFoundAlone(err error) bool {
	return errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrDuplicate)
}

func (s probe) noPending(t *testing.T, why, subject string, now time.Time) {
	t.Helper()
	if _, err := s.store.Pending(s.ctx, subject, now); !notFoundAlone(err) {
		t.Fatalf("%s: Pending at %v error = %v, want store.ErrNotFound alone", why, now, err)
	}
}

func (s probe) noCurrent(t *testing.T, why, subject string) {
	t.Helper()
	if _, err := s.store.Current(s.ctx, subject); !notFoundAlone(err) {
		t.Fatalf("%s: Current error = %v, want store.ErrNotFound alone", why, err)
	}
}

// count requires the attempt to be counted as number want.
func (s probe) count(t *testing.T, why, subject, id string, limit int, now time.Time, want int) {
	t.Helper()
	got, counted, err := s.store.CountAttempt(s.ctx, subject, id, limit, now)
	if err != nil || !counted || got != want {
		t.Fatalf("%s: CountAttempt(max %d) at %v = (%d, %v, %v), want (%d, true, nil)", why, limit, now, got, counted, err, want)
	}
}

func (s probe) notCounted(t *testing.T, why, subject, id string, limit int, now time.Time) {
	t.Helper()
	if got, counted, err := s.store.CountAttempt(s.ctx, subject, id, limit, now); err != nil || counted {
		t.Fatalf("%s: CountAttempt(max %d) at %v = (%d, %v, %v), want not counted and no error", why, limit, now, got, counted, err)
	}
}

func (s probe) advance(t *testing.T, why, subject, id string, step uint64, want bool) {
	t.Helper()
	if got, err := s.store.AdvanceStep(s.ctx, subject, id, step, exact); err != nil || got != want {
		t.Fatalf("%s: AdvanceStep to %d = (%v, %v), want (%v, nil)", why, step, got, err, want)
	}
}

func (s probe) enable(t *testing.T, why string, r *totp.Record, secret keyring.Sealed, step uint64, now time.Time, want bool) {
	t.Helper()
	if got, err := s.store.Enable(s.ctx, r.Subject, r.ID, secret, step, now); err != nil || got != want {
		t.Fatalf("%s: Enable at %v = (%v, %v), want (%v, nil)", why, now, got, err, want)
	}
}

func (s probe) reseal(t *testing.T, why, subject, id string, old, sealed keyring.Sealed, want bool) {
	t.Helper()
	if got, err := s.store.Reseal(s.ctx, subject, id, old, sealed, exact); err != nil || got != want {
		t.Fatalf("%s: Reseal = (%v, %v), want (%v, nil)", why, got, err, want)
	}
}

func (s probe) remove(t *testing.T, why, subject string) {
	t.Helper()
	if err := s.store.Delete(s.ctx, subject, exact); err != nil {
		t.Fatalf("%s: Delete: %v", why, err)
	}
}

// refusal says why err is no refusal of the arguments, or "": an error that a
// caller cannot mistake for a held or an unknown subject.
func refusal(err error) string {
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		return "want a refusal that matches neither store.ErrNotFound nor store.ErrDuplicate"
	}
	return ""
}

func requireRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if want := refusal(err); want != "" {
		t.Fatalf("%s: error = %v, %s", what, err, want)
	}
}

// otherSpellings are ids a loose comparison takes for id (CWE-178).
func otherSpellings(t *testing.T, id string) map[string]string {
	t.Helper()
	return map[string]string{
		"another id": newID(t),
		"a prefix":   id[:len(id)-1],
		"a longer":   id + "A",
		"a space":    id + " ",
		"the case":   swapCase(id),
		"the empty":  "",
	}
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

func putPendingThenPending(t *testing.T, s probe) {
	r := pendingRecord(t, s.newSubject(t), future)
	s.put(t, r, future)
	s.holds(t, "a stored enrolment", r)
	s.noCurrent(t, "a subject with a pending record only", r.Subject)
}

func roundTripsEveryField(t *testing.T, s probe) {
	var r totp.Record
	roundtrip.Fill(t, &r)
	r.Subject, r.ID, r.State, r.Failures = s.newSubject(t), newID(t), totp.Pending, 3
	// In a zone behind UTC, so a store that drops the offset changes the instant.
	for _, at := range []*time.Time{&r.CreatedAt, &r.ConfirmedAt, &r.ExpiresAt} {
		*at = at.In(behind)
	}
	s.put(t, r, past)
	s.holds(t, "every field set, after PutPending", r)
	if s.importer == nil {
		return
	}
	r.State = totp.Enabled
	if err := s.importer.Insert(s.ctx, r, past); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	s.holds(t, "every field set, after Insert", r)
}

func putPendingReplacesPending(t *testing.T, s probe) {
	subject := s.newSubject(t)
	first := s.pending(t, subject)
	s.count(t, "a guess at the first secret", subject, first.ID, limit, exact, 1)
	second := s.pending(t, subject)
	s.holds(t, "the second enrolment", second)
	s.notCounted(t, "the replaced id", subject, first.ID, limit, exact)
	s.enable(t, "the replaced id", &first, first.Secret, 1, exact, false)
	s.holds(t, "after calls for the replaced id", second)
	s.count(t, "a guess at the second secret", subject, second.ID, limit, exact, 1)
}

// Starting an enrolment is not finishing one: until a code confirms it, the
// authenticator the subject holds keeps working.
func putPendingKeepsCurrent(t *testing.T, s probe) {
	enabled := s.enrolled(t, s.newSubject(t), 7)
	s.failed(t, &enabled, 2)
	disabled := s.disabled(t, s.newSubject(t), 7)
	for _, current := range []*totp.Record{&enabled, &disabled} {
		pending := s.pending(t, current.Subject)
		s.holds(t, "after PutPending over a current record", *current, pending)
	}
}

func unknownIsNotFound(t *testing.T, s probe) {
	r := pendingRecord(t, s.newSubject(t), exact)
	s.noPending(t, "an unknown subject", r.Subject, exact)
	s.noCurrent(t, "an unknown subject", r.Subject)
	s.notCounted(t, "an unknown subject", r.Subject, r.ID, limit, exact)
	s.advance(t, "an unknown subject", r.Subject, r.ID, 1, false)
	s.enable(t, "an unknown subject", &r, r.Secret, 1, exact, false)
	s.reseal(t, "an unknown subject", r.Subject, r.ID, r.Secret, newSecret(t), false)
	s.noPending(t, "after calls that found nothing", r.Subject, exact)
	s.noCurrent(t, "after calls that found nothing", r.Subject)
}

// A pending record is usable until its expiry, not at it (CWE-613).
func pendingExpiryBoundary(t *testing.T, s probe) {
	r := s.pending(t, s.newSubject(t))
	got, err := s.store.Pending(s.ctx, r.Subject, r.ExpiresAt.Add(-time.Microsecond))
	if err != nil {
		t.Fatalf("one microsecond before expiry: Pending: %v", err)
	}
	if field := roundtrip.Diff(got, r); field != "" {
		t.Fatalf("one microsecond before expiry: the field %s differs", field)
	}
	s.noPending(t, "at expiry", r.Subject, r.ExpiresAt)
	s.noPending(t, "one microsecond after expiry", r.Subject, r.ExpiresAt.Add(time.Microsecond))
}

// A store that reads its own clock sees every record of 2001 as expired and
// every one of 2100 as live, so it fails here whatever its clock says.
func instantsDecide(t *testing.T, s probe) {
	for _, now := range []time.Time{past, future, past.In(behind), future.In(behind), past.In(ahead), future.In(ahead)} {
		before, after := now.Add(lifetime-time.Minute), now.Add(lifetime+time.Minute)
		r := pendingRecord(t, s.newSubject(t), now)
		s.put(t, r, now)
		got, err := s.store.Pending(s.ctx, r.Subject, before)
		if err != nil {
			t.Fatalf("one minute before expiry: Pending at %v: %v", before, err)
		}
		if field := roundtrip.Diff(got, r); field != "" {
			t.Fatalf("one minute before expiry: the field %s differs", field)
		}
		s.noPending(t, "one minute after expiry", r.Subject, after)
		s.notCounted(t, "one minute after expiry", r.Subject, r.ID, limit, after)
		s.enable(t, "one minute after expiry", &r, r.Secret, 1, after, false)
		s.count(t, "one minute before expiry", r.Subject, r.ID, limit, before, 1)
		s.enable(t, "one minute before expiry", &r, r.Secret, 1, before, true)
		s.holds(t, "the record enabled one minute before its expiry", promoted(r, r.Secret, 1, before))
	}
}

func countsUpToMax(t *testing.T, s probe) {
	enabled, pending := s.enrolled(t, s.newSubject(t), 1), s.pending(t, s.newSubject(t))
	for _, r := range []*totp.Record{&enabled, &pending} {
		for n := 1; n <= limit; n++ {
			s.count(t, "below the cap", r.Subject, r.ID, limit, exact, n)
		}
		s.notCounted(t, "at the cap", r.Subject, r.ID, limit, exact)
	}
}

// The attack: guess for as long as it takes (CWE-307).
func lastPlaceDisables(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	for r.Failures < limit-1 {
		r.Failures++
		s.count(t, "below the cap", r.Subject, r.ID, limit, exact, r.Failures)
	}
	s.holds(t, "one place left", r)
	s.count(t, "the last place", r.Subject, r.ID, limit, exact, limit)
	r.Failures, r.State = limit, totp.Disabled
	s.holds(t, "no place left", r)
	s.notCounted(t, "a disabled record under a higher cap", r.Subject, r.ID, 100, exact)
	s.holds(t, "after an attempt on a disabled record", r)
}

// A pending record is nobody's factor, so nothing is switched off with it.
func pendingNeverDisables(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	s.failed(t, &current, 2)
	pending := s.pending(t, current.Subject)
	for n := 1; n <= limit; n++ {
		s.count(t, "a pending record", pending.Subject, pending.ID, limit, exact, n)
	}
	pending.Failures = limit
	s.holds(t, "a pending record at the cap", pending, current)
}

func loweredMaxCountsNothing(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	s.failed(t, &r, 7)
	for _, lower := range []int{limit, 7, 1, 0, -1} {
		s.notCounted(t, "seven failures", r.Subject, r.ID, lower, exact)
		s.holds(t, "seven failures, after an attempt under a lower cap", r)
	}
}

func countNeedsTheID(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	for _, r := range []*totp.Record{&current, &pending} {
		for why, id := range otherSpellings(t, r.ID) {
			s.notCounted(t, why, r.Subject, id, limit, exact)
		}
	}
	s.holds(t, "after attempts under other ids", current, pending)
}

// The attack: go on guessing at an enrolment the owner gave up (CWE-613).
func countExpiryBoundary(t *testing.T, s probe) {
	r := s.pending(t, s.newSubject(t))
	s.count(t, "one microsecond before expiry", r.Subject, r.ID, limit, r.ExpiresAt.Add(-time.Microsecond), 1)
	r.Failures = 1
	s.notCounted(t, "at expiry", r.Subject, r.ID, limit, r.ExpiresAt)
	s.notCounted(t, "one microsecond after expiry", r.Subject, r.ID, limit, r.ExpiresAt.Add(time.Microsecond))
	s.holds(t, "after attempts on an expired record", r)
}

func countKeepsTheRest(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 10)
	pending := s.pending(t, current.Subject)
	for _, r := range []*totp.Record{&current, &pending} {
		r.Failures++
		s.count(t, "one attempt", r.Subject, r.ID, limit, exact.Add(time.Second), r.Failures)
	}
	s.holds(t, "after one attempt", current, pending)
}

// The attack: use a code again (replay, CWE-294).
func stepIsAcceptedOnce(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 0)
	s.advance(t, "a greater step", r.Subject, r.ID, 10, true)
	s.advance(t, "the same step", r.Subject, r.ID, 10, false)
	s.advance(t, "a lower step", r.Subject, r.ID, 9, false)
	r.LastStep = 10
	s.holds(t, "after two refused steps", r)
	s.advance(t, "the next step", r.Subject, r.ID, 11, true)
	r.LastStep = 11
	s.holds(t, "after the next step", r)
}

func stepZeroNeverAdvances(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 0)
	s.advance(t, "step 0 on a record that accepted none", r.Subject, r.ID, 0, false)
	s.holds(t, "after step 0", r)
}

func stepClearsFailures(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 10)
	s.failed(t, &r, 3)
	s.advance(t, "a step already used", r.Subject, r.ID, 10, false)
	s.holds(t, "after a refused step", r)
	s.advance(t, "the next step", r.Subject, r.ID, 11, true)
	r.LastStep, r.Failures = 11, 0
	s.holds(t, "after an accepted step", r)
}

// An attempt that was counted before a later one took the last place may still
// succeed.
func stepOnDisabledEnables(t *testing.T, s probe) {
	r := s.disabled(t, s.newSubject(t), 10)
	s.advance(t, "a step already used, on a disabled record", r.Subject, r.ID, 10, false)
	s.advance(t, "an earlier step, on a disabled record", r.Subject, r.ID, 9, false)
	s.holds(t, "after a refused step", r)
	s.advance(t, "a greater step on a disabled record", r.Subject, r.ID, 11, true)
	r.LastStep, r.Failures, r.State = 11, 0, totp.Enabled
	s.holds(t, "after an accepted step", r)
}

func stepOnPendingRefused(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	s.advance(t, "the pending id", pending.Subject, pending.ID, 10, false)
	s.holds(t, "after a step on the pending id", pending, current)
}

func stepNeedsTheID(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	for why, id := range otherSpellings(t, r.ID) {
		s.advance(t, why, r.Subject, id, 10, false)
	}
	s.holds(t, "after steps under other ids", r)
}

func enablePromotes(t *testing.T, s probe) {
	r := s.pending(t, s.newSubject(t))
	s.count(t, "a wrong code first", r.Subject, r.ID, limit, exact, 1)
	secret, now := newSecret(t), exact.Add(time.Minute)
	s.enable(t, "a live enrolment", &r, secret, 42, now, true)
	s.holds(t, "the promoted record", promoted(r, secret, 42, now))
	s.noPending(t, "after Enable", r.Subject, exact)
}

func enableReplacesCurrent(t *testing.T, s probe) {
	old := s.enrolled(t, s.newSubject(t), 1)
	replacement := s.enrolled(t, old.Subject, 5)
	s.holds(t, "the second enrolment", replacement)
	s.notCounted(t, "the replaced id", old.Subject, old.ID, limit, exact)
	s.advance(t, "the replaced id", old.Subject, old.ID, 10, false)
	s.reseal(t, "the replaced id", old.Subject, old.ID, old.Secret, newSecret(t), false)
	s.holds(t, "after calls for the replaced id", replacement)
	s.remove(t, "a subject enrolled twice", old.Subject)
	s.noCurrent(t, "after one Delete", old.Subject)

	// A disabled record is enrolled over as an enabled one is, or the guesses
	// of somebody else lock the owner out for good.
	locked := s.disabled(t, s.newSubject(t), 1)
	over := s.enrolled(t, locked.Subject, 5)
	s.holds(t, "an enrolment over a disabled record", over)
}

func enableNeedsThePendingID(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	ids := otherSpellings(t, pending.ID)
	ids["the id of the current record"] = current.ID
	for why, id := range ids {
		s.enable(t, why, &totp.Record{Subject: pending.Subject, ID: id}, newSecret(t), 10, exact, false)
		s.holds(t, "after Enable of "+why, current, pending)
	}
}

func enableExpiryBoundary(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	for why, now := range map[string]time.Time{"at expiry": pending.ExpiresAt, "one microsecond after expiry": pending.ExpiresAt.Add(time.Microsecond)} {
		s.enable(t, why, &pending, newSecret(t), 10, now, false)
		s.holds(t, "after Enable "+why, current)
	}
	secret, last := newSecret(t), pending.ExpiresAt.Add(-time.Microsecond)
	s.enable(t, "one microsecond before expiry", &pending, secret, 10, last, true)
	s.holds(t, "enabled one microsecond before expiry", promoted(pending, secret, 10, last))
}

func enableTwiceIsFalse(t *testing.T, s probe) {
	r := s.pending(t, s.newSubject(t))
	secret := newSecret(t)
	s.enable(t, "the first Enable", &r, secret, 10, exact, true)
	s.enable(t, "the second Enable", &r, newSecret(t), 11, exact, false)
	s.holds(t, "after the second Enable", promoted(r, secret, 10, exact))
}

func resealNeedsTheOldBytes(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	flipped := append(keyring.Sealed(nil), r.Secret...)
	flipped[len(flipped)-1] ^= 1
	for why, old := range map[string]keyring.Sealed{
		"other bytes":          newSecret(t),
		"one bit off":          flipped,
		"truncated":            r.Secret[:len(r.Secret)-1],
		"no bytes":             {},
		"one byte more at end": append(append(keyring.Sealed(nil), r.Secret...), 0),
	} {
		s.reseal(t, why, r.Subject, r.ID, old, newSecret(t), false)
		s.holds(t, "after Reseal over "+why, r)
	}
	old := r.Secret
	r.Secret = newSecret(t)
	s.reseal(t, "the stored bytes", r.Subject, r.ID, old, r.Secret, true)
	s.holds(t, "after Reseal", r)
	s.reseal(t, "the bytes that were replaced", r.Subject, r.ID, old, newSecret(t), false)
	s.holds(t, "after a second Reseal over the first bytes", r)

	locked := s.disabled(t, s.newSubject(t), 1)
	s.reseal(t, "other bytes, on a disabled record", locked.Subject, locked.ID, newSecret(t), newSecret(t), false)
	s.holds(t, "after Reseal over other bytes of a disabled record", locked)
}

func resealKeepsTheRest(t *testing.T, s probe) {
	enabled := s.enrolled(t, s.newSubject(t), 10)
	s.failed(t, &enabled, 2)
	disabled := s.disabled(t, s.newSubject(t), 10)
	pending := s.pending(t, disabled.Subject)
	s.count(t, "a wrong code", pending.Subject, pending.ID, limit, exact, 1)
	pending.Failures = 1
	for _, r := range []*totp.Record{&enabled, &disabled, &pending} {
		old := r.Secret
		r.Secret = newSecret(t)
		s.reseal(t, "the stored bytes", r.Subject, r.ID, old, r.Secret, true)
	}
	s.holds(t, "after Reseal", enabled, disabled, pending)
}

func resealNeedsTheID(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	for _, r := range []*totp.Record{&current, &pending} {
		for why, id := range otherSpellings(t, r.ID) {
			s.reseal(t, why, r.Subject, id, r.Secret, newSecret(t), false)
		}
	}
	s.holds(t, "after Reseal under other ids", current, pending)
}

// A secret that outlives its removal is a factor nobody sees.
func deleteRemovesBothSlots(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	s.remove(t, "a subject with both records", current.Subject)
	s.noPending(t, "after Delete", current.Subject, exact)
	s.noCurrent(t, "after Delete", current.Subject)
	for _, r := range []*totp.Record{&current, &pending} {
		s.notCounted(t, "after Delete", r.Subject, r.ID, limit, exact)
		s.advance(t, "after Delete", r.Subject, r.ID, 10, false)
		s.enable(t, "after Delete", r, r.Secret, 10, exact, false)
		s.reseal(t, "after Delete", r.Subject, r.ID, r.Secret, newSecret(t), false)
	}
	s.noPending(t, "after calls for removed records", current.Subject, exact)
	s.noCurrent(t, "after calls for removed records", current.Subject)
	s.remove(t, "a second Delete", current.Subject)
	s.remove(t, "an unknown subject", s.newSubject(t))
}

// The attack: reach another account through an id it shares (CWE-639).
func otherSubjectUntouched(t *testing.T, s probe) {
	mine := s.enrolled(t, s.newSubject(t), 1)
	mineNew := s.pending(t, mine.Subject)
	theirs, theirsNew := mine, mineNew
	theirs.Subject = s.newSubject(t)
	theirsNew.Subject = theirs.Subject
	first := theirsNew // their current record, before it was enabled
	first.ID, first.Secret = theirs.ID, theirs.Secret
	s.put(t, first, exact)
	s.enable(t, "the same id for another subject", &first, theirs.Secret, theirs.LastStep, exact, true)
	s.put(t, theirsNew, exact)
	s.holds(t, "two subjects with one record id each way", mine, mineNew, theirs, theirsNew)

	s.count(t, "one subject's current record", mine.Subject, mine.ID, limit, exact, 1)
	s.count(t, "one subject's pending record", mine.Subject, mineNew.ID, limit, exact, 1)
	s.holds(t, "the other subject after CountAttempt", theirs, theirsNew)
	s.advance(t, "one subject", mine.Subject, mine.ID, 10, true)
	s.holds(t, "the other subject after AdvanceStep", theirs, theirsNew)
	s.reseal(t, "one subject's current record", mine.Subject, mine.ID, mine.Secret, newSecret(t), true)
	s.reseal(t, "one subject's pending record", mine.Subject, mineNew.ID, mineNew.Secret, newSecret(t), true)
	s.holds(t, "the other subject after Reseal", theirs, theirsNew)
	s.enable(t, "one subject", &mineNew, newSecret(t), 11, exact, true)
	s.holds(t, "the other subject after Enable", theirs, theirsNew)
	s.remove(t, "one subject", mine.Subject)
	s.holds(t, "the other subject after Delete", theirs, theirsNew)
}

// A case-insensitive or padding collation hands one account another's
// authenticator (CWE-178). The other spellings are only asked for, never
// written, because a store may tie its subjects to user rows. Each method is
// judged on its own, so that one failure hides no other.
func subjectsCompareAsBytes(t *testing.T, s probe) {
	current := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, current.Subject)
	if len(current.Subject) >= maxSubject {
		t.Fatalf("NewSubject gave %d bytes, want at most %d: there is no room for the space this subtest adds", len(current.Subject), maxSubject-1)
	}
	spellings := map[string]string{"a space at the end": current.Subject + " "}
	if swapped := swapCase(current.Subject); swapped != current.Subject {
		spellings["the other case"] = swapped
	} else {
		t.Logf("the subject %q has no ASCII letter, so it has no other case to ask for", current.Subject)
	}
	for why, other := range spellings {
		unchanged := func(method string) {
			t.Helper()
			for _, r := range []*totp.Record{&current, &pending} {
				if diff := s.differs(r); diff != "" {
					t.Errorf("%s under %s changed the subject's own record: %s", method, why, diff)
				}
			}
		}
		if _, err := s.store.Pending(s.ctx, other, exact); !notFoundAlone(err) {
			t.Errorf("Pending under %s: error = %v, want store.ErrNotFound alone", why, err)
		}
		if _, err := s.store.Current(s.ctx, other); !notFoundAlone(err) {
			t.Errorf("Current under %s: error = %v, want store.ErrNotFound alone", why, err)
		}
		for _, r := range []*totp.Record{&current, &pending} {
			if _, counted, err := s.store.CountAttempt(s.ctx, other, r.ID, limit, exact); counted || err != nil {
				t.Errorf("CountAttempt under %s = (%v, %v), want not counted and no error", why, counted, err)
			}
			unchanged("CountAttempt")
			if ok, err := s.store.Reseal(s.ctx, other, r.ID, r.Secret, newSecret(t), exact); ok || err != nil {
				t.Errorf("Reseal under %s = (%v, %v), want (false, nil)", why, ok, err)
			}
			unchanged("Reseal")
		}
		if ok, err := s.store.AdvanceStep(s.ctx, other, current.ID, 10, exact); ok || err != nil {
			t.Errorf("AdvanceStep under %s = (%v, %v), want (false, nil)", why, ok, err)
		}
		unchanged("AdvanceStep")
		if ok, err := s.store.Enable(s.ctx, other, pending.ID, newSecret(t), 10, exact); ok || err != nil {
			t.Errorf("Enable under %s = (%v, %v), want (false, nil)", why, ok, err)
		}
		unchanged("Enable")
		if err := s.store.Delete(s.ctx, other, exact); err != nil {
			t.Errorf("Delete under %s: %v", why, err)
		}
		unchanged("Delete")
	}
}

// Every pending record, an expired one included, is unexpired against a zero
// now (CWE-613).
func zeroNowRefused(t *testing.T, s probe) {
	var zero time.Time
	current := s.enrolled(t, s.newSubject(t), 1)
	live := s.pending(t, current.Subject)
	expired := pendingRecord(t, s.newSubject(t), exact.Add(-2*lifetime))
	s.put(t, expired, expired.CreatedAt)
	fresh := s.newSubject(t)

	for _, r := range []*totp.Record{&live, &expired} {
		requireRefusal(t, "PutPending at a zero now", s.store.PutPending(s.ctx, pendingRecord(t, r.Subject, exact), zero))
		got, err := s.store.Pending(s.ctx, r.Subject, zero)
		requireRefusal(t, "Pending at a zero now", err)
		if field := roundtrip.Diff(got, totp.Record{}); field != "" {
			t.Fatalf("Pending at a zero now returned a record with its %s set, want the zero Record", field)
		}
		ok, err := s.store.Enable(s.ctx, r.Subject, r.ID, newSecret(t), 10, zero)
		requireFalse(t, "Enable at a zero now", ok, err)
	}
	for _, r := range []*totp.Record{&current, &live, &expired} {
		failures, counted, err := s.store.CountAttempt(s.ctx, r.Subject, r.ID, limit, zero)
		requireFalse(t, "CountAttempt at a zero now", counted || failures != 0, err)
		ok, err := s.store.Reseal(s.ctx, r.Subject, r.ID, r.Secret, newSecret(t), zero)
		requireFalse(t, "Reseal at a zero now", ok, err)
		requireRefusal(t, "Delete at a zero now", s.store.Delete(s.ctx, r.Subject, zero))
	}
	ok, err := s.store.AdvanceStep(s.ctx, current.Subject, current.ID, 10, zero)
	requireFalse(t, "AdvanceStep at a zero now", ok, err)
	if s.importer != nil {
		requireRefusal(t, "Insert at a zero now", s.importer.Insert(s.ctx, enabledRecord(t, fresh, exact), zero))
		s.noCurrent(t, "after Insert at a zero now", fresh)
	}
	s.holds(t, "after every call at a zero now", current, live, expired)

	// The same calls at a real instant work, so it was the zero one they refused.
	s.count(t, "at a real instant", current.Subject, current.ID, limit, exact, 1)
	s.advance(t, "at a real instant", current.Subject, current.ID, 10, true)
	s.reseal(t, "at a real instant", current.Subject, current.ID, current.Secret, newSecret(t), true)
	s.enable(t, "at a real instant", &live, live.Secret, 1, exact, true)
	s.holds(t, "a PutPending at a real instant", s.pending(t, current.Subject))
	s.remove(t, "at a real instant", current.Subject)
	if s.importer != nil {
		s.insert(t, "at a real instant", enabledRecord(t, fresh, exact))
	}
}

// requireFalse requires a refusal of the arguments beside a zero answer.
func requireFalse(t *testing.T, what string, answer bool, err error) {
	t.Helper()
	requireRefusal(t, what, err)
	if answer {
		t.Fatalf("%s: the error came with an answer that is not zero", what)
	}
}

// PostgreSQL text refuses invalid UTF-8 and NUL, and a column that is too short
// truncates, which merges two subjects. A store that accepts what the next one
// refuses behaves otherwise than the next one.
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
		r := pendingRecord(t, subject, exact)
		requireRefusal(t, "PutPending of "+why, s.store.PutPending(s.ctx, r, exact))
		_, err := s.store.Pending(s.ctx, subject, exact)
		requireRefusal(t, "Pending of "+why, err)
		_, err = s.store.Current(s.ctx, subject)
		requireRefusal(t, "Current of "+why, err)
		_, counted, err := s.store.CountAttempt(s.ctx, subject, r.ID, limit, exact)
		requireFalse(t, "CountAttempt of "+why, counted, err)
		ok, err := s.store.AdvanceStep(s.ctx, subject, r.ID, 1, exact)
		requireFalse(t, "AdvanceStep of "+why, ok, err)
		ok, err = s.store.Enable(s.ctx, subject, r.ID, r.Secret, 1, exact)
		requireFalse(t, "Enable of "+why, ok, err)
		ok, err = s.store.Reseal(s.ctx, subject, r.ID, r.Secret, newSecret(t), exact)
		requireFalse(t, "Reseal of "+why, ok, err)
		requireRefusal(t, "Delete of "+why, s.store.Delete(s.ctx, subject, exact))
		if s.importer != nil {
			requireRefusal(t, "Insert of "+why, s.importer.Insert(s.ctx, enabledRecord(t, subject, exact), exact))
		}
	}
}

// A column sized for a short secret or a small step cuts it, and the secret
// opens no more or an old step is accepted again.
func sizeFloors(t *testing.T, s probe) {
	// A 64-byte secret sealed under a key whose id has 32 characters.
	const largest = 2 + 32 + 24 + 64 + 16
	const step = 1 << 40
	widest := keyring.Sealed(roundtrip.Bytes(t, largest))
	other := append(keyring.Sealed(nil), widest...)
	other[largest-1] ^= 1

	first := pendingRecord(t, s.newSubject(t), exact)
	first.Secret, first.LastStep, first.Failures = widest, step, 100
	second := pendingRecord(t, s.newSubject(t), exact)
	second.Secret, second.LastStep, second.Failures = other, step+1, 99
	s.put(t, first, exact)
	s.put(t, second, exact)
	s.holds(t, "a sealed secret of 138 bytes, step 2^40 and 100 failures", first, second)
	s.notCounted(t, "100 failures of 100", first.Subject, first.ID, 100, exact)
	s.count(t, "99 failures of 100", second.Subject, second.ID, 100, exact, 100)

	for r, sealed := range map[*totp.Record]keyring.Sealed{&first: widest, &second: other} {
		s.enable(t, "a sealed secret of 138 bytes", r, sealed, step, exact, true)
		s.holds(t, "enabled with 138 bytes and step 2^40", promoted(*r, sealed, step, exact))
	}
	s.advance(t, "step 2^40 after itself", first.Subject, first.ID, step, false)
	s.advance(t, "the step after 2^40", first.Subject, first.ID, step+1, true)
	s.reseal(t, "138 bytes that differ in the last one", first.Subject, first.ID, other, widest, false)
	s.reseal(t, "the stored 138 bytes", first.Subject, first.ID, widest, other, true)
	want := promoted(first, other, step+1, exact)
	s.holds(t, "after Reseal and one more step", want)
}

func (s probe) insert(t *testing.T, why string, r totp.Record) {
	t.Helper()
	if err := s.importer.Insert(s.ctx, r, exact); err != nil {
		t.Fatalf("%s: Insert: %v", why, err)
	}
	s.holds(t, why, r)
}

func insertThenCurrent(t *testing.T, s probe) {
	pending := s.pending(t, s.newSubject(t))
	r := enabledRecord(t, pending.Subject, exact)
	s.insert(t, "a subject without a current record", r)
	s.holds(t, "the pending record beside it", pending)
	s.count(t, "the inserted record", r.Subject, r.ID, limit, exact, 1)
}

// The attack: a conversion run a second time puts back a secret that the owner
// has replaced since (CWE-294).
func insertHeld(t *testing.T, s probe) {
	enabled := s.enrolled(t, s.newSubject(t), 7)
	disabled := s.disabled(t, s.newSubject(t), 7)
	for _, held := range []*totp.Record{&enabled, &disabled} {
		r := enabledRecord(t, held.Subject, exact)
		if err := s.importer.Insert(s.ctx, r, exact); !errors.Is(err, store.ErrDuplicate) || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Insert over a current record in state %d: error = %v, want store.ErrDuplicate alone", held.State, err)
		}
		s.holds(t, "after a refused Insert", *held)
		s.remove(t, "the held record", held.Subject)
		s.insert(t, "after Delete", r)
	}
}
