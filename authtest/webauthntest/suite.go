package webauthntest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

const rpID = "example.test"

// The instants every subtest passes, far from the wall clock on both sides, so a
// store that reads its own clock fails. They have a remainder below the
// microsecond, which a store may drop, at an odd microsecond count, so a store
// that keeps a coarser grain (2 µs, 10 µs) moves them.
var (
	past   = time.Date(2001, 1, 2, 3, 4, 5, 123_457_789, time.UTC)
	future = time.Date(2100, 1, 2, 3, 4, 5, 123_457_789, time.UTC)
	t0     = future
	t1     = t0.Add(48 * time.Hour)
)

// subtests are the rules of the two contracts that one store proves alone; a
// failure names the rule.
var subtests = []struct {
	name string
	run  func(t *testing.T, s probe)
}{
	{"InsertThenList", insertThenList},
	{"DuplicateIDSameSubject_ErrDuplicate", duplicateIDSameSubjectErrDuplicate},
	{"DuplicateIDOtherSubject_ErrDuplicate", duplicateIDOtherSubjectErrDuplicate},
	{"ConcurrentInsert_OneWinner", concurrentInsertOneWinner},
	{"ListFiltersByRPID", listFiltersByRPID},
	{"ListOtherSubjectIsEmpty", listOtherSubjectIsEmpty},
	{"RecordAssertion_Applies", recordAssertionApplies},
	{"RecordAssertion_StaleCounter_NotApplied", recordAssertionStaleCounterNotApplied},
	{"RecordAssertion_WrongSubject_NotApplied", recordAssertionWrongSubjectNotApplied},
	{"ConcurrentRecordAssertion_OneWinner", concurrentRecordAssertionOneWinner},
	{"RecordAssertion_UnchangedRow_Applies", recordAssertionUnchangedRowApplies},
	{"RecordAssertion_KeepsCloneMark", recordAssertionKeepsCloneMark},
	{"MarkCloneSuspected_Visible", markCloneSuspectedVisible},
	{"MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", markCloneSuspectedErrNotFoundOnlyWhenUnknown},
	{"ConcurrentMarkCloneSuspected_KeepsAssertion", concurrentMarkCloneSuspectedKeepsAssertion},
	{"ZeroInstantRefused", zeroInstantRefused},
	{"InstantsAreThePassedOnes", instantsAreThePassedOnes},
	{"Insert_OtherRefusal_NotErrDuplicate", insertOtherRefusalNotErrDuplicate},
	{"Ensure_CreatesOnce", ensureCreatesOnce},
	{"ConcurrentEnsure_AllAgree", concurrentEnsureAllAgree},
	{"SubjectByHandle", subjectByHandle},
	{"EnsureHandleOfAnotherSubject_Refused", ensureHandleOfAnotherSubjectRefused},
	{"SubjectByHandle_CaseVariant_ErrNotFound", subjectByHandleCaseVariantErrNotFound},
	{"UnknownHandle_ErrNotFound", unknownHandleErrNotFound},
	{"CredentialRoundTripsEveryField", credentialRoundTripsEveryField},
	{"CredentialRoundTrips_InvertedFlags", credentialRoundTripsInvertedFlags},
	{"CredentialRoundTrips_BackedUpNotUVInitialized", credentialRoundTripsBackedUpNotUVInitialized},
	{"CredentialRoundTrips_DiscoverableUnknown", credentialRoundTripsDiscoverableUnknown},
	{"CredentialRoundTrips_AsRegistered", credentialRoundTripsAsRegistered},
	{"CredentialRoundTrips_LargestValues", credentialRoundTripsLargestValues},
}

// interleaving is one forced interleaving of a raced method; see
// [mutant.Scenario].
type interleaving struct {
	name string
	run  func(t *testing.T, s probe, race func(first, second func()))
}

// raced holds the raced methods of the two contracts, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each. RecordAssertion and
// MarkCloneSuspected race each other in both orders: either one can write a
// record it read earlier over the other.
var raced = []struct {
	method    string
	scenarios []interleaving
}{
	{"Insert", []interleaving{{"OneWinner", insertInsideInsert}}},
	{"RecordAssertion", []interleaving{{"OneWinner", assertionInsideAssertion}, {"KeepsCloneMark", markInsideAssertion}}},
	{"MarkCloneSuspected", []interleaving{{"KeepsAssertion", assertionInsideMark}}},
	{"Ensure", []interleaving{{"AllAgree", ensureInsideEnsure}, {"OneSubjectPerHandle", ensureInsideEnsureOfOneHandle}}},
}

// Suite returns a test that proves the [webauthn.CredentialStore] and
// [webauthn.HandleStore] of h. Each subtest is a contract the application's SQL
// must meet, including the conditional RecordAssertion update and the
// credential-ID uniqueness across subjects; a failure names the rule. Every
// instant is passed, and lies decades from the wall clock: a store that reads a
// clock of its own fails. Nothing is skipped: a harness that is not complete
// fails in the subtest Harness and ends the suite.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range subtests {
			t.Run(tc.name, func(t *testing.T) {
				creds, handles := h.New(t)
				tc.run(t, h.probe(t, creds, handles))
			})
		}
		for _, m := range raced {
			scenarios := make([]mutant.Scenario, 0, len(m.scenarios))
			for _, sc := range m.scenarios {
				scenarios = append(scenarios, mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						creds, handles := h.Seam(t, between)
						sc.run(t, h.probe(t, creds, handles), race)
					},
				})
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the stores under test and states what each call must answer.
type probe struct {
	ctx        context.Context // the subtest's
	creds      webauthn.CredentialStore
	handles    webauthn.HandleStore
	newSubject func(t *testing.T) string
}

func (h Harness) probe(t *testing.T, creds webauthn.CredentialStore, handles webauthn.HandleStore) probe {
	t.Helper()
	if creds == nil || handles == nil {
		t.Fatal("the harness returned a nil store")
	}
	return probe{ctx: t.Context(), creds: creds, handles: handles, newSubject: h.NewSubject}
}

// newCred is a credential with every field non-zero, then pinned to the values
// the tests reason about. Its ID is random.
func newCred(t *testing.T, subject, rp string) webauthn.Credential {
	t.Helper()
	var c webauthn.Credential
	roundtrip.Fill(t, &c)
	c.Subject, c.RPID = subject, rp
	c.ID = roundtrip.Bytes(t, 16)
	c.Version = 1
	c.SignCount = 5
	c.BackupEligible, c.BackupState = false, false
	c.CreatedAt, c.LastUsedAt = t0, t0
	c.CloneSuspectedAt = time.Time{}
	return c
}

func (s probe) insert(t *testing.T, c webauthn.Credential) {
	t.Helper()
	if err := s.creds.Insert(s.ctx, c); err != nil {
		t.Fatalf("Insert: %v", err)
	}
}

func (s probe) list(t *testing.T, subject string) []webauthn.Credential {
	t.Helper()
	got, err := s.creds.List(s.ctx, subject, rpID)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return got
}

// byID lists the subject's credentials and returns the one with id.
func (s probe) byID(t *testing.T, subject string, id []byte) webauthn.Credential {
	t.Helper()
	got := s.list(t, subject)
	for i := range got {
		if bytes.Equal(got[i].ID, id) {
			return got[i]
		}
	}
	t.Fatalf("credential %.16x... (%d bytes) missing from List (%d listed)", id, len(id), len(got))
	return webauthn.Credential{}
}

func assertSame(t *testing.T, got, want webauthn.Credential, why string) {
	t.Helper()
	if field := roundtrip.Diff(got, want); field != "" {
		t.Fatalf("%s: field %s differs: got %+v, want %+v", why, field, got, want)
	}
}

func update(c webauthn.Credential) webauthn.AssertionUpdate {
	return webauthn.AssertionUpdate{
		Subject: c.Subject, CredentialID: c.ID, PrevSignCount: c.SignCount,
		SignCount: c.SignCount + 4, BackupEligible: true, BackupState: true,
		Version: webauthn.CurrentVersion, At: t1,
	}
}

// withSibling inserts c and a second credential of the same subject and RP ID
// whose counter is sibCount. A synced passkey's siblings often share a counter
// of zero, so a write that forgets the credential_id predicate hits them too.
func (s probe) withSibling(t *testing.T, c webauthn.Credential, sibCount uint32) webauthn.Credential {
	t.Helper()
	sib := newCred(t, c.Subject, c.RPID)
	sib.SignCount = sibCount
	s.insert(t, c)
	s.insert(t, sib)
	return sib
}

func insertThenList(t *testing.T, s probe) {
	subject := s.newSubject(t)
	a, b := newCred(t, subject, rpID), newCred(t, subject, rpID)
	s.insert(t, a)
	s.insert(t, b)
	if got := s.list(t, subject); len(got) != 2 {
		t.Fatalf("List returned %d credentials, want 2", len(got))
	}
	assertSame(t, s.byID(t, subject, a.ID), a, "first listed credential")
	assertSame(t, s.byID(t, subject, b.ID), b, "second listed credential")
}

func duplicateIDSameSubjectErrDuplicate(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	if err := s.creds.Insert(s.ctx, c); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("second Insert error = %v, want store.ErrDuplicate", err)
	}
}

func duplicateIDOtherSubjectErrDuplicate(t *testing.T, s probe) {
	owner, intruder := s.newSubject(t), s.newSubject(t)
	c := newCred(t, owner, rpID)
	s.insert(t, c)
	// The same credential ID under another subject, on the same RP ID
	// and on a different one: the unique index is on the ID alone.
	for _, rp := range []string{rpID, "other.test"} {
		stolen := newCred(t, intruder, rp)
		stolen.ID = c.ID
		if err := s.creds.Insert(s.ctx, stolen); !errors.Is(err, store.ErrDuplicate) {
			t.Fatalf("Insert of an ID another subject holds (RP ID %q): error = %v, want store.ErrDuplicate (a unique index on the credential ID alone)", rp, err)
		}
	}
	if got := s.list(t, intruder); len(got) != 0 {
		t.Fatalf("the refused credential was stored for the other subject: %+v", got)
	}
	assertSame(t, s.byID(t, owner, c.ID), c, "the owner's credential")
}

func concurrentInsertOneWinner(t *testing.T, s probe) {
	const callers = 16
	// One credential ID, each caller under its own subject: a SELECT
	// then INSERT, or a unique index on (subject, ID), lets more than
	// one through.
	id := roundtrip.Bytes(t, 16)
	subjects := make([]string, callers)
	for i := range subjects {
		subjects[i] = s.newSubject(t)
	}
	var wg sync.WaitGroup
	var won, duplicate, failed atomic.Int32
	start := make(chan struct{})
	for i := range callers {
		c := newCred(t, subjects[i], rpID)
		c.ID = id
		wg.Go(func() {
			<-start
			switch err := s.creds.Insert(s.ctx, c); {
			case err == nil:
				won.Add(1)
			case errors.Is(err, store.ErrDuplicate):
				duplicate.Add(1)
			default:
				failed.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if won.Load() != 1 || duplicate.Load() != callers-1 || failed.Load() != 0 {
		t.Fatalf("%d concurrent Inserts of one credential ID: %d stored, %d store.ErrDuplicate, %d other errors; want exactly 1, %d, 0 (a unique index on the credential ID alone)",
			callers, won.Load(), duplicate.Load(), failed.Load(), callers-1)
	}
	held := 0
	for _, subject := range subjects {
		held += len(s.list(t, subject))
	}
	if held != 1 {
		t.Fatalf("%d subjects list the credential ID, want 1", held)
	}
}

func listFiltersByRPID(t *testing.T, s probe) {
	subject := s.newSubject(t)
	here, there := newCred(t, subject, rpID), newCred(t, subject, "other.test")
	s.insert(t, here)
	s.insert(t, there)
	if got := s.list(t, subject); len(got) != 1 {
		t.Fatalf("List returned %d credentials for the asked RP ID, want 1", len(got))
	}
	assertSame(t, s.byID(t, subject, here.ID), here, "credential for the asked RP ID")
}

func listOtherSubjectIsEmpty(t *testing.T, s probe) {
	owner, other := s.newSubject(t), s.newSubject(t)
	s.insert(t, newCred(t, owner, rpID))
	if got := s.list(t, other); len(got) != 0 {
		t.Fatalf("List for a subject with no credentials returned %+v", got)
	}
}

func recordAssertionApplies(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	c.SignCount = 0
	sib := s.withSibling(t, c, 0)

	// First assertion: backup eligible, not yet backed up. Comparing the
	// whole credential also proves nothing else moved.
	u := update(c)
	u.BackupEligible, u.BackupState = true, false
	applied, err := s.creds.RecordAssertion(s.ctx, u)
	if err != nil || !applied {
		t.Fatalf("RecordAssertion = (%v, %v), want (true, nil)", applied, err)
	}
	want := c
	want.SignCount, want.BackupEligible, want.BackupState = u.SignCount, true, false
	want.Version, want.LastUsedAt = u.Version, u.At
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after the first assertion")
	assertSame(t, s.byID(t, subject, sib.ID), sib, "sibling credential after the first assertion")

	// Second assertion: the credential is now backed up too.
	u2 := update(want)
	u2.BackupEligible, u2.BackupState = true, true
	u2.At = t1.Add(time.Hour)
	applied, err = s.creds.RecordAssertion(s.ctx, u2)
	if err != nil || !applied {
		t.Fatalf("second RecordAssertion = (%v, %v), want (true, nil)", applied, err)
	}
	want.SignCount, want.BackupState, want.LastUsedAt = u2.SignCount, true, u2.At
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after the second assertion")
	assertSame(t, s.byID(t, subject, sib.ID), sib, "sibling credential after the second assertion")
}

func recordAssertionStaleCounterNotApplied(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	c.SignCount = 0
	// The sibling's counter equals the stale PrevSignCount below, so a
	// write that ignores the credential ID would update it.
	sib := s.withSibling(t, c, 1)
	u := update(c)
	u.PrevSignCount = 1 // the counter moved since the library read it
	applied, err := s.creds.RecordAssertion(s.ctx, u)
	if err != nil || applied {
		t.Fatalf("RecordAssertion with a stale counter = (%v, %v), want (false, nil)", applied, err)
	}
	assertSame(t, s.byID(t, subject, c.ID), c, "credential after a stale assertion")
	assertSame(t, s.byID(t, subject, sib.ID), sib, "sibling credential after a stale assertion")
}

func recordAssertionWrongSubjectNotApplied(t *testing.T, s probe) {
	owner, other := s.newSubject(t), s.newSubject(t)
	c := newCred(t, owner, rpID)
	s.insert(t, c)
	u := update(c)
	u.Subject = other // right credential ID, wrong subject
	applied, err := s.creds.RecordAssertion(s.ctx, u)
	if err != nil || applied {
		t.Fatalf("RecordAssertion for another subject = (%v, %v), want (false, nil)", applied, err)
	}
	assertSame(t, s.byID(t, owner, c.ID), c, "credential after another subject's assertion")
}

func concurrentRecordAssertionOneWinner(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	const callers = 16
	var wg sync.WaitGroup
	var applied, refused, failed atomic.Int32
	start := make(chan struct{})
	for i := range callers {
		u := update(c)
		u.SignCount = c.SignCount + 1 + uint32(i) // each caller verified a different assertion
		wg.Go(func() {
			<-start
			switch ok, err := s.creds.RecordAssertion(s.ctx, u); {
			case err != nil:
				failed.Add(1)
			case ok:
				applied.Add(1)
			default:
				refused.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if applied.Load() != 1 || refused.Load() != callers-1 || failed.Load() != 0 {
		t.Fatalf("%d concurrent assertions: %d applied, %d refused, %d errors; want exactly 1, %d, 0 (the update must be conditional on the counter)",
			callers, applied.Load(), refused.Load(), failed.Load(), callers-1)
	}
}

// A counter that stays 0 and a last-used time equal to the stored one
// leave the row unchanged: it still matches, so the update applies. A
// driver that counts changed rows rather than matched ones (MySQL
// without clientFoundRows) reports it as lost to a concurrent assertion.
func recordAssertionUnchangedRowApplies(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := asRegistered(t, subject, rpID)
	s.insert(t, c)
	u := webauthn.AssertionUpdate{
		Subject: subject, CredentialID: c.ID, Version: webauthn.CurrentVersion, At: t1,
	}
	for _, attempt := range []string{"first", "identical second"} {
		applied, err := s.creds.RecordAssertion(s.ctx, u)
		if err != nil || !applied {
			t.Fatalf("%s RecordAssertion = (%v, %v), want (true, nil): a matched row applies whether or not a value changed", attempt, applied, err)
		}
	}
	want := c
	want.LastUsedAt = t1
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after two identical assertions")
}

func markCloneSuspectedVisible(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	c.SignCount = 0
	sib := s.withSibling(t, c, 0)
	if err := s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, t1); err != nil {
		t.Fatalf("MarkCloneSuspected: %v", err)
	}
	want := c
	want.CloneSuspectedAt = t1
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after MarkCloneSuspected")
	assertSame(t, s.byID(t, subject, sib.ID), sib, "sibling credential after MarkCloneSuspected")
}

// The library reads store.ErrNotFound as a credential removed during the
// ceremony: a store that answers nil for an unknown credential has it
// report a clone of a credential that is gone, and one that counts
// changed rows answers ErrNotFound to the second of two concurrent
// regressions that mark the same instant, which then reports no clone.
func markCloneSuspectedErrNotFoundOnlyWhenUnknown(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	if err := s.creds.MarkCloneSuspected(s.ctx, subject, roundtrip.Bytes(t, 16), t1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("MarkCloneSuspected of an unknown credential ID: error = %v, want store.ErrNotFound", err)
	}
	for _, attempt := range []string{"first", "identical second"} {
		if err := s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, t1); err != nil {
			t.Fatalf("%s MarkCloneSuspected = %v, want nil: a matched row is marked whether or not a value changed", attempt, err)
		}
	}
	want := c
	want.CloneSuspectedAt = t1
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after two identical marks")

	// The attack: a subject that names another's credential locks its owner out
	// (CWE-639).
	held := newCred(t, subject, rpID)
	s.insert(t, held)
	if err := s.creds.MarkCloneSuspected(s.ctx, s.newSubject(t), held.ID, t1); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("MarkCloneSuspected of a credential another subject holds: error = %v, want store.ErrNotFound", err)
	}
	assertSame(t, s.byID(t, subject, held.ID), held, "the owner's credential after another subject's mark")
}

// A mark that an assertion clears lets a cloned key sign in again (CWE-693).
func recordAssertionKeepsCloneMark(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	c.CloneSuspectedAt = t0.Add(time.Hour)
	s.insert(t, c)
	s.record(t, update(c))
	assertSame(t, s.byID(t, subject, c.ID), after(c, update(c)), "a marked credential after an assertion")
}

// record applies u and requires that it was applied.
func (s probe) record(t *testing.T, u webauthn.AssertionUpdate) {
	t.Helper()
	if applied, err := s.creds.RecordAssertion(s.ctx, u); err != nil || !applied {
		t.Fatalf("RecordAssertion = (%v, %v), want (true, nil)", applied, err)
	}
}

// after returns c as a store holds it once u was applied.
func after(c webauthn.Credential, u webauthn.AssertionUpdate) webauthn.Credential {
	c.SignCount, c.BackupEligible, c.BackupState = u.SignCount, u.BackupEligible, u.BackupState
	c.Version, c.LastUsedAt = u.Version, u.At
	return c
}

// A mark at the zero time reads back as no mark, and an assertion at it as one
// that never happened, so a store that accepts one fails open (CWE-636).
func zeroInstantRefused(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	u := update(c)
	u.At = time.Time{}
	applied, err := s.creds.RecordAssertion(s.ctx, u)
	if applied {
		t.Fatal("RecordAssertion at the zero time was applied")
	}
	requireRefusal(t, "RecordAssertion at the zero time", err)
	assertSame(t, s.byID(t, subject, c.ID), c, "credential after an assertion at the zero time")

	requireRefusal(t, "MarkCloneSuspected at the zero time", s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, time.Time{}))
	assertSame(t, s.byID(t, subject, c.ID), c, "credential after a mark at the zero time")

	s.record(t, update(c))
	if err := s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, t1); err != nil {
		t.Fatalf("MarkCloneSuspected after the refused one: %v", err)
	}
	want := after(c, update(c))
	want.CloneSuspectedAt = t1
	assertSame(t, s.byID(t, subject, c.ID), want, "credential after both calls with a real instant")
}

// requireRefusal fails unless err is a refusal of the arguments: an error a
// caller cannot mistake for an answer about the credential.
func requireRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: error = %v, want a refusal that matches neither store.ErrNotFound nor store.ErrDuplicate", what, err)
	}
}

// A store that sets a time itself, or keeps the clock reading of the one it is
// given and drops the zone, stores another instant.
func instantsAreThePassedOnes(t *testing.T, s probe) {
	behind, ahead := time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)
	for _, now := range []time.Time{past, future, past.In(behind), future.In(behind), past.In(ahead), future.In(ahead)} {
		subject := s.newSubject(t)
		c := newCred(t, subject, rpID)
		c.CreatedAt, c.LastUsedAt = now, time.Time{}
		s.insert(t, c)
		u := update(c)
		u.At = now.Add(time.Hour)
		s.record(t, u)
		if err := s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, now.Add(2*time.Hour)); err != nil {
			t.Fatalf("MarkCloneSuspected: %v", err)
		}
		want := after(c, u)
		want.CloneSuspectedAt = now.Add(2 * time.Hour)
		assertSame(t, s.byID(t, subject, c.ID), want, "a credential created at "+now.Format(time.RFC3339))
	}
}

// The race of a mark and an assertion on one credential: the attacker's clone
// is found by a counter that went back while the owner signs in. Neither may
// undo the other.
func concurrentMarkCloneSuspectedKeepsAssertion(t *testing.T, s probe) {
	const credentials = 16
	subject := s.newSubject(t)
	creds := make([]webauthn.Credential, credentials)
	var markErrs, recordErrs [credentials]error
	var applied [credentials]bool
	for i := range creds {
		creds[i] = newCred(t, subject, rpID)
		s.insert(t, creds[i])
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range creds {
		wg.Go(func() {
			<-start
			markErrs[i] = s.creds.MarkCloneSuspected(s.ctx, subject, creds[i].ID, t1)
		})
		wg.Go(func() {
			<-start
			applied[i], recordErrs[i] = s.creds.RecordAssertion(s.ctx, update(creds[i]))
		})
	}
	close(start)
	wg.Wait()
	for i := range creds {
		if markErrs[i] != nil || recordErrs[i] != nil || !applied[i] {
			t.Fatalf("credential %d: MarkCloneSuspected = %v, RecordAssertion = (%v, %v); want both to succeed", i, markErrs[i], applied[i], recordErrs[i])
		}
		want := after(creds[i], update(creds[i]))
		want.CloneSuspectedAt = t1
		assertSame(t, s.byID(t, subject, creds[i].ID), want, "a credential after a concurrent mark and assertion")
	}
}

// FinishRegistration returns store.ErrDuplicate to the application as
// "this credential ID is already registered". A store that maps every
// constraint violation to it reports a CHECK or a NOT NULL as that. Each
// credential below, under a fresh ID, is one the library never writes:
// a store may accept it, but a refusal must not be store.ErrDuplicate.
// The application's own unique indexes fall under the same rule; the
// suite cannot see them.
func insertOtherRefusalNotErrDuplicate(t *testing.T, s probe) {
	for _, tc := range []struct {
		name string
		edit func(c *webauthn.Credential)
	}{
		{"a 1024-byte credential ID", func(c *webauthn.Credential) { c.ID = roundtrip.Bytes(t, 1024) }},
		{"an empty public key", func(c *webauthn.Credential) { c.PublicKey = nil }},
		{"an empty RP ID", func(c *webauthn.Credential) { c.RPID = "" }},
		{"a zero creation time", func(c *webauthn.Credential) { c.CreatedAt = time.Time{} }},
		{"a version above CurrentVersion", func(c *webauthn.Credential) { c.Version = math.MaxUint16 }},
	} {
		c := newCred(t, s.newSubject(t), rpID)
		tc.edit(&c)
		if err := s.creds.Insert(s.ctx, c); errors.Is(err, store.ErrDuplicate) {
			t.Errorf("Insert of a credential with %s under a fresh ID: error = %v; store.ErrDuplicate means the credential ID is held, and only that", tc.name, err)
		}
	}
}

func ensureCreatesOnce(t *testing.T, s probe) {
	subject := s.newSubject(t)
	first, second := roundtrip.Bytes(t, 64), roundtrip.Bytes(t, 64)
	got, err := s.handles.Ensure(s.ctx, subject, first)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("first Ensure = (%x, %v), want (%x, nil)", got, err, first)
	}
	got, err = s.handles.Ensure(s.ctx, subject, second)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("second Ensure = (%x, %v), want the first handle %x", got, err, first)
	}
	if _, err := s.handles.Subject(s.ctx, second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Subject of the discarded handle error = %v, want store.ErrNotFound", err)
	}
}

func concurrentEnsureAllAgree(t *testing.T, s probe) {
	subject := s.newSubject(t)
	const callers = 16
	var wg sync.WaitGroup
	results := make([][]byte, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	for i := range callers {
		proposed := roundtrip.Bytes(t, 64)
		wg.Go(func() {
			<-start
			results[i], errs[i] = s.handles.Ensure(s.ctx, subject, proposed)
		})
	}
	close(start)
	wg.Wait()
	for i := range callers {
		if errs[i] != nil {
			t.Fatalf("Ensure %d: %v", i, errs[i])
		}
		if !bytes.Equal(results[i], results[0]) {
			t.Fatalf("Ensure %d returned %x, Ensure 0 returned %x; concurrent callers must get one handle", i, results[i], results[0])
		}
	}
	if got, err := s.handles.Subject(s.ctx, results[0]); err != nil || got != subject {
		t.Fatalf("Subject(%x) = (%q, %v), want %q", results[0], got, err, subject)
	}
}

func subjectByHandle(t *testing.T, s probe) {
	a, b := s.newSubject(t), s.newSubject(t)
	ha, hb := roundtrip.Bytes(t, 64), roundtrip.Bytes(t, 64)
	// Each Ensure returns the handle it stored, not another subject's.
	for _, e := range []struct {
		subject string
		handle  []byte
	}{{a, ha}, {b, hb}} {
		got, err := s.handles.Ensure(s.ctx, e.subject, e.handle)
		if err != nil || !bytes.Equal(got, e.handle) {
			t.Fatalf("Ensure(%q) = (%x, %v), want (%x, nil)", e.subject, got, err, e.handle)
		}
	}
	for _, e := range []struct {
		subject string
		handle  []byte
	}{{a, ha}, {b, hb}} {
		if got, err := s.handles.Subject(s.ctx, e.handle); err != nil || got != e.subject {
			t.Fatalf("Subject(%x) = (%q, %v), want %q", e.handle, got, err, e.subject)
		}
	}
	// Handles match exactly: a prefix and an extension are other handles.
	for name, near := range map[string][]byte{
		"a prefix":    ha[:len(ha)-1],
		"an extended": append(bytes.Clone(ha), 0),
	} {
		if got, err := s.handles.Subject(s.ctx, near); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Subject(%s handle) = (%q, %v), want store.ErrNotFound", name, got, err)
		}
	}
}

// A handle resolves to one subject. An Ensure that replaces on conflict
// moves the handle, and its owner's passkeys then resolve to the other
// subject.
func ensureHandleOfAnotherSubjectRefused(t *testing.T, s probe) {
	owner, other := s.newSubject(t), s.newSubject(t)
	held := roundtrip.Bytes(t, 64)
	if got, err := s.handles.Ensure(s.ctx, owner, held); err != nil || !bytes.Equal(got, held) {
		t.Fatalf("Ensure(owner) = (%x, %v), want (%x, nil)", got, err, held)
	}
	if got, err := s.handles.Ensure(s.ctx, other, held); err == nil {
		t.Fatalf("Ensure of the owner's handle for a subject with none = (%x, nil), want an error", got)
	}
	if got, err := s.handles.Subject(s.ctx, held); err != nil || got != owner {
		t.Fatalf("Subject of the owner's handle after the refused Ensure = (%q, %v), want %q", got, err, owner)
	}
	fresh := roundtrip.Bytes(t, 64)
	if got, err := s.handles.Ensure(s.ctx, other, fresh); err != nil || !bytes.Equal(got, fresh) {
		t.Fatalf("Ensure(other) after the refusal = (%x, %v), want its own fresh handle %x: the refusal stored nothing", got, err, fresh)
	}
}

// Handles are bytes. Kept as text under a case-insensitive collation,
// raw or base64-encoded, a handle matches others that differ only in
// the case of a letter. Both handles here are 64 bytes, the length the
// library creates.
func subjectByHandleCaseVariantErrNotFound(t *testing.T, s probe) {
	raw := randLetters(t, 64)
	// 64 bytes encode to 86 base64 characters and "==". The 86th carries
	// the last byte's two low bits and four zero bits, so it is one of A,
	// Q, g and w, and the variant keeps it.
	text := append(randLetters(t, 85), "AQgw"[roundtrip.Bytes(t, 1)[0]%4], '=', '=')
	variant := append(swapCase(text[:85]), text[85:]...)
	b64, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	b64Variant, err := base64.StdEncoding.Strict().DecodeString(string(variant))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, tc := range []struct {
		form            string
		handle, variant []byte
	}{
		{"raw", raw, swapCase(raw)},
		{"base64-encoded", b64, b64Variant},
	} {
		subject := s.newSubject(t)
		if got, err := s.handles.Ensure(s.ctx, subject, tc.handle); err != nil || !bytes.Equal(got, tc.handle) {
			t.Fatalf("Ensure(%s) = (%x, %v), want (%x, nil)", tc.form, got, err, tc.handle)
		}
		if got, err := s.handles.Subject(s.ctx, tc.variant); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("Subject of a handle whose %s form differs only in letter case = (%q, %v), want store.ErrNotFound (compare bytes exactly)", tc.form, got, err)
		}
	}
}

func unknownHandleErrNotFound(t *testing.T, s probe) {
	if _, err := s.handles.Subject(s.ctx, roundtrip.Bytes(t, 64)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Subject of an unknown handle error = %v, want store.ErrNotFound", err)
	}
}

// roundTrip inserts a fully populated credential, shaped by shape, and
// expects List to return it unchanged.
func (s probe) roundTrip(t *testing.T, shape func(c *webauthn.Credential)) {
	t.Helper()
	subject := s.newSubject(t)
	var want webauthn.Credential
	roundtrip.Fill(t, &want)
	want.Subject, want.RPID = subject, rpID
	want.ID = roundtrip.Bytes(t, 16)
	shape(&want)
	s.insert(t, want)
	assertSame(t, s.byID(t, subject, want.ID), want, "round trip")
}

func credentialRoundTripsEveryField(t *testing.T, s probe) {
	s.roundTrip(t, func(c *webauthn.Credential) {
		c.SignCount = math.MaxUint32 // the top of an unsigned 32-bit counter
		c.Algorithm = -257           // a negative COSE algorithm
		// Instants in zones on both sides of UTC: a store that keeps the
		// wall clock and drops the offset moves them.
		c.CreatedAt = c.CreatedAt.In(time.FixedZone("+14", 14*3600))
		c.LastUsedAt = c.LastUsedAt.In(time.FixedZone("-12", -12*3600))
		// On an exact microsecond: a store may drop what lies below it in
		// either direction, but one that shifts every time by a microsecond
		// moves this one by a whole one.
		c.CloneSuspectedAt = c.CloneSuspectedAt.Truncate(time.Microsecond).In(time.FixedZone("+5:45", 5*3600+45*60))
	})
}

func credentialRoundTripsInvertedFlags(t *testing.T, s probe) {
	s.roundTrip(t, func(c *webauthn.Credential) {
		no := false
		c.BackupEligible, c.BackupState, c.UVInitialized = true, false, false
		c.Discoverable = &no
	})
}

func credentialRoundTripsBackedUpNotUVInitialized(t *testing.T, s probe) {
	s.roundTrip(t, func(c *webauthn.Credential) {
		c.BackupEligible, c.BackupState, c.UVInitialized = false, true, true
	})
}

func credentialRoundTripsDiscoverableUnknown(t *testing.T, s probe) {
	s.roundTrip(t, func(c *webauthn.Credential) { c.Discoverable = nil })
}

// FinishRegistration stores a credential never used, often with no
// transports, AAGUID or credProps reported: a NOT NULL last-used column,
// or nil transports written as JSON null, refuses real registrations.
func credentialRoundTripsAsRegistered(t *testing.T, s probe) {
	subject := s.newSubject(t)
	c := asRegistered(t, subject, rpID)
	s.insert(t, c)
	assertSame(t, s.byID(t, subject, c.ID), c, "credential as FinishRegistration stores it")
}

func credentialRoundTripsLargestValues(t *testing.T, s probe) {
	s.roundTrip(t, func(c *webauthn.Credential) {
		c.ID = roundtrip.Bytes(t, 1023) // WebAuthn's longest credential ID
		// Past any key the configured algorithms produce (an RSA-4096
		// COSE key is about 550 bytes): a fixed-width column truncates.
		c.PublicKey = roundtrip.Bytes(t, 2048)
	})
}

// randLetters returns n ASCII letters drawn from crypto/rand, so a harness
// whose stores share one database still sees unique handles.
func randLetters(t *testing.T, n int) []byte {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := roundtrip.Bytes(t, n)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return b
}

// swapCase returns b with the case of every letter swapped; b holds ASCII
// letters only, as randLetters returns.
func swapCase(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0x20 // 'a' ^ 0x20 == 'A'
	}
	return out
}

// asRegistered is a credential as FinishRegistration may store it: every
// field the library can leave unset is zero (no transports, AAGUID or
// credProps reported, a zero counter, never used, no backup flags).
func asRegistered(t *testing.T, subject, rpID string) webauthn.Credential {
	t.Helper()
	return webauthn.Credential{
		Version:   webauthn.CurrentVersion,
		ID:        roundtrip.Bytes(t, 16),
		Subject:   subject,
		RPID:      rpID,
		PublicKey: roundtrip.Bytes(t, 77),
		Algorithm: -7,
		CreatedAt: t0,
	}
}

// The interleaved subtests write their fixtures through the store with the
// seam, so each begins with a call that must not spend it. They accept the
// outcome of either order.

func insertInsideInsert(t *testing.T, s probe, race func(first, second func())) {
	bystander := newCred(t, s.newSubject(t), rpID)
	s.insert(t, bystander)
	creds := [2]webauthn.Credential{newCred(t, s.newSubject(t), rpID), newCred(t, s.newSubject(t), rpID)}
	creds[1].ID = creds[0].ID
	var errs [2]error
	race(
		func() { errs[0] = s.creds.Insert(s.ctx, creds[0]) },
		func() { errs[1] = s.creds.Insert(s.ctx, creds[1]) },
	)
	won := oneWinner(t, "Insert inside an Insert of one credential ID", errs)
	assertSame(t, s.byID(t, creds[won].Subject, creds[won].ID), creds[won], "the credential whose Insert answered nil")
	if got := s.list(t, creds[1-won].Subject); len(got) != 0 {
		t.Fatalf("the credential of the refused Insert was stored: %+v", got)
	}
	assertSame(t, s.byID(t, bystander.Subject, bystander.ID), bystander, "a credential under another ID")
}

// oneWinner requires one nil and one store.ErrDuplicate of errs, and returns the
// index of the nil.
func oneWinner(t *testing.T, what string, errs [2]error) int {
	t.Helper()
	switch {
	case errs[0] == nil && errors.Is(errs[1], store.ErrDuplicate):
		return 0
	case errs[1] == nil && errors.Is(errs[0], store.ErrDuplicate):
		return 1
	}
	t.Fatalf("%s: errors = %v and %v, want one nil and one store.ErrDuplicate", what, errs[0], errs[1])
	return 0
}

// Two assertions verified against one counter: the second one to be stored is a
// replay of the state the first one moved (CWE-367).
func assertionInsideAssertion(t *testing.T, s probe, race func(first, second func())) {
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	updates := [2]webauthn.AssertionUpdate{update(c), update(c)}
	updates[1].SignCount++
	updates[1].BackupState = false
	updates[1].At = t1.Add(time.Hour)
	var applied [2]bool
	var errs [2]error
	race(
		func() { applied[0], errs[0] = s.creds.RecordAssertion(s.ctx, updates[0]) },
		func() { applied[1], errs[1] = s.creds.RecordAssertion(s.ctx, updates[1]) },
	)
	if errs[0] != nil || errs[1] != nil || applied[0] == applied[1] {
		t.Fatalf("RecordAssertion inside a RecordAssertion = (%v, %v) and (%v, %v), want one applied and no error (the update must be conditional on the counter)",
			applied[0], errs[0], applied[1], errs[1])
	}
	won := updates[0]
	if applied[1] {
		won = updates[1]
	}
	assertSame(t, s.byID(t, subject, c.ID), after(c, won), "the credential after the assertion that was applied")
}

func markInsideAssertion(t *testing.T, s probe, race func(first, second func())) {
	s.raceMarkAndAssertion(t, func(mark, assertion func()) { race(assertion, mark) })
}

// A mark that writes the record it read back whole rolls the counter back, and a
// used assertion counts again (CWE-362).
func assertionInsideMark(t *testing.T, s probe, race func(first, second func())) {
	s.raceMarkAndAssertion(t, race)
}

func (s probe) raceMarkAndAssertion(t *testing.T, race func(mark, assertion func())) {
	t.Helper()
	subject := s.newSubject(t)
	c := newCred(t, subject, rpID)
	s.insert(t, c)
	var applied bool
	var markErr, recordErr error
	race(
		func() { markErr = s.creds.MarkCloneSuspected(s.ctx, subject, c.ID, t1.Add(time.Hour)) },
		func() { applied, recordErr = s.creds.RecordAssertion(s.ctx, update(c)) },
	)
	if markErr != nil || recordErr != nil || !applied {
		t.Fatalf("interleaved: MarkCloneSuspected = %v, RecordAssertion = (%v, %v); want both to succeed", markErr, applied, recordErr)
	}
	want := after(c, update(c))
	want.CloneSuspectedAt = t1.Add(time.Hour)
	assertSame(t, s.byID(t, subject, c.ID), want, "the credential after an interleaved mark and assertion")
}

// ensure stores handle for a new subject and returns the subject.
func (s probe) ensure(t *testing.T, handle []byte) string {
	t.Helper()
	subject := s.newSubject(t)
	if got, err := s.handles.Ensure(s.ctx, subject, handle); err != nil || !bytes.Equal(got, handle) {
		t.Fatalf("Ensure = (%x, %v), want (%x, nil)", got, err, handle)
	}
	return subject
}

func (s probe) resolves(t *testing.T, handle []byte, want string) {
	t.Helper()
	if got, err := s.handles.Subject(s.ctx, handle); err != nil || got != want {
		t.Fatalf("Subject(%x) = (%q, %v), want %q", handle, got, err, want)
	}
}

func ensureInsideEnsure(t *testing.T, s probe, race func(first, second func())) {
	other := roundtrip.Bytes(t, 64)
	bystander, subject := s.ensure(t, other), s.newSubject(t)
	proposed := [2][]byte{roundtrip.Bytes(t, 64), roundtrip.Bytes(t, 64)}
	var got [2][]byte
	var errs [2]error
	race(
		func() { got[0], errs[0] = s.handles.Ensure(s.ctx, subject, proposed[0]) },
		func() { got[1], errs[1] = s.handles.Ensure(s.ctx, subject, proposed[1]) },
	)
	if errs[0] != nil || errs[1] != nil || !bytes.Equal(got[0], got[1]) {
		t.Fatalf("Ensure inside an Ensure of one subject = (%x, %v) and (%x, %v), want one handle for both", got[0], errs[0], got[1], errs[1])
	}
	discarded := proposed[1]
	if bytes.Equal(got[0], proposed[1]) {
		discarded = proposed[0]
	}
	s.resolves(t, got[0], subject)
	if found, err := s.handles.Subject(s.ctx, discarded); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Subject of the discarded handle = (%q, %v), want store.ErrNotFound", found, err)
	}
	s.resolves(t, other, bystander)
}

// Two subjects that both hold one handle: the passkeys of one sign in as the
// other.
func ensureInsideEnsureOfOneHandle(t *testing.T, s probe, race func(first, second func())) {
	other, handle := roundtrip.Bytes(t, 64), roundtrip.Bytes(t, 64)
	bystander := s.ensure(t, other)
	subjects := [2]string{s.newSubject(t), s.newSubject(t)}
	var got [2][]byte
	var errs [2]error
	race(
		func() { got[0], errs[0] = s.handles.Ensure(s.ctx, subjects[0], handle) },
		func() { got[1], errs[1] = s.handles.Ensure(s.ctx, subjects[1], handle) },
	)
	won := 0
	if errs[0] != nil {
		won = 1
	}
	if errs[won] != nil || errs[1-won] == nil || !bytes.Equal(got[won], handle) {
		t.Fatalf("Ensure inside an Ensure of one handle for two subjects = (%x, %v) and (%x, %v), want one handle and one error", got[0], errs[0], got[1], errs[1])
	}
	s.resolves(t, handle, subjects[won])
	s.resolves(t, other, bystander)
}
