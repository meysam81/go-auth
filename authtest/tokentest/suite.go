package tokentest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

// The purposes of the suite. The two are one character apart, and that one is a
// wildcard of LIKE.
const (
	suitePurpose = token.Purpose("suite.a")
	otherPurpose = token.Purpose("suite_a")
)

// The instants every subtest passes, far from the wall clock on both sides, so a
// store that reads its own clock fails. Both sit at an odd microsecond count
// with a remainder below the microsecond, which a store may drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)

	behind = time.FixedZone("-12", -12*3600)
	ahead  = time.FixedZone("+14", 14*3600)
)

// subtest is one rule of the storage contract that one store proves alone; a
// failure names the rule.
type subtest struct {
	name  string
	needs Capabilities
	run   func(t *testing.T, s *probe)
}

func subtests() []subtest {
	find, imports, units := Capabilities{Find: true}, Capabilities{Import: true}, Capabilities{Units: true}
	return []subtest{
		{name: "InsertThenConsume", run: insertThenConsume},
		{name: "RoundTripsEveryField", run: roundTripsEveryField},
		{name: "UsedRecordStaysUsed", run: usedRecordStaysUsed},
		{name: "EmptyBinding", run: emptyBinding},
		{name: "SecondConsumeIsNotFound", run: secondConsumeIsNotFound},
		{name: "UnknownIsNotFound", run: unknownIsNotFound},
		{name: "DigestsCompareAsBytes", run: digestsCompareAsBytes},
		{name: "OtherPurposeLeavesTokenUsable", run: otherPurposeLeavesTokenUsable},
		{name: "ExpiredIsNotFound", run: expiredIsNotFound},
		{name: "ExpiryBoundary", run: expiryBoundary},
		{name: "InstantsDecideNotTheWallClock", run: instantsDecide},
		{name: "RefusedConsumeWritesNothing", run: refusedConsumeWritesNothing},
		{name: "ConsumeTwoLiveMatches_GrantsNeither", run: consumeTwoLiveMatches},
		{name: "ConsumeMatchesAnyDigest", run: consumeMatchesAnyDigest},
		{name: "ConsumeRepeatedDigest_IsOneRecord", run: consumeRepeatedDigest},
		{name: "InsertKeepsOlder", run: insertKeepsOlder},
		{name: "InsertHeldDigest_ErrDuplicate", run: insertHeldDigest},
		{name: "ReplaceLeavesOnlyTheNew", run: replaceLeavesOnlyTheNew},
		{name: "ReplaceKeepsOthers", run: replaceKeepsOthers},
		{name: "ReplaceHeldDigest_ChangesNothing", run: replaceHeldDigest},
		{name: "InvalidateSpendsAndCounts", run: invalidateSpendsAndCounts},
		{name: "InvalidateCountsLiveOnly", run: invalidateCountsLiveOnly},
		{name: "InvalidateKeepsOthers", run: invalidateKeepsOthers},
		{name: "ZeroNowRefused", run: zeroNowRefused},
		{name: "SubjectOutsideTheRuleRefused", run: subjectOutsideTheRule},
		{name: "SizeFloors", run: sizeFloors},
		{name: "FindNeverSpends", needs: find, run: findNeverSpends},
		{name: "FindMatchesAnyDigest", needs: find, run: findMatchesAnyDigest},
		{name: "FindTwoLiveMatches_GrantsNeither", needs: find, run: findTwoLiveMatches},
		{name: "FindRepeatedDigest_IsOneRecord", needs: find, run: findRepeatedDigest},
		{name: "FindRefusals", needs: find, run: findRefusals},
		{name: "ImportThenConsume", needs: imports, run: importThenConsume},
		{name: "ImportHeldDigest_ErrDuplicate", needs: imports, run: importHeldDigest},
		{name: "ConcurrentInsert_OneWinner", run: concurrentInsert},
		{name: "ConcurrentConsume_OneWinner", run: concurrentConsume},
		{name: "ConcurrentConsume_TwoKeysNoWinner", run: concurrentConsumeTwoKeys},
		{name: "ConcurrentImport_OneWinner", needs: imports, run: concurrentImport},
		{name: "ConcurrentImport_TwoKeysOneWinner", needs: imports, run: concurrentImportTwoKeys},
		{name: "ConcurrentReplace_OneLeft", run: concurrentReplace},
		{name: "ConcurrentReplace_SameDigestOneWinner", run: concurrentReplaceSameDigest},
		{name: "ConcurrentInvalidate_CountsOnce", run: concurrentInvalidate},
		{name: "ConcurrentConsumeAndInvalidate", run: concurrentConsumeAndInvalidate},
		{name: "ConcurrentReplaceAndInvalidate", run: concurrentReplaceAndInvalidate},
		{name: "ConcurrentConsumeAndReplace", run: concurrentConsumeAndReplace},
		{name: "UnitHoldsTheSubjectLock", needs: units, run: unitHoldsTheSubjectLock},
		{name: "UnitConsumeThenInvalidate_ReplaceWaits", needs: units, run: unitConsumeThenInvalidate},
		{name: "UnitRollsBack", needs: units, run: unitRollsBack},
		{name: "UnitRefusedReplaceLeavesNothing", needs: units, run: unitRefusedReplace},
	}
}

// Suite returns a test that proves the [token.Store] of h, and its
// [token.Finder] and [token.Importer] when h declares them. Run it from your own
// test against your database-backed store:
//
//	func TestTokenStore(t *testing.T) {
//		tokentest.Suite(tokentest.Harness{
//			New:          func(t *testing.T) token.Store { return newSQLTokenStore(t) },
//			NewSubject:   func(t *testing.T) string { return newAccount(t) },
//			Capabilities: tokentest.Capabilities{Find: true, Import: true, Units: true},
//			Seam:         newSQLTokenStoreWithSeam,
//			Unit:         inTransaction,
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness, one that declares its store wrongly
// fails in the subtest Capabilities, and either ends the suite.
//
// It cannot test two subjects that differ only in case or in a trailing space,
// because every subject comes from NewSubject. Subjects compare as bytes: test
// that beside it.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		mutant.Require(t, h.problems())
		requireCapabilities(t, &h)
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range subtests() {
			if h.Capabilities.has(tc.needs) {
				t.Run(tc.name, func(t *testing.T) { tc.run(t, newProbe(t, &h, h.New(t))) })
			}
		}
		races := h.races()
		for _, m := range raced[:len(races.Methods)] {
			scenarios := make([]mutant.Scenario, 0, len(m.scenarios))
			for _, sc := range m.scenarios {
				scenarios = append(scenarios, mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						sc.run(t, newProbe(t, &h, h.Seam(t, between)), race)
					},
				})
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// requireCapabilities runs the subtest Capabilities, which opens one store and
// reports where the harness describes it wrongly, and ends t when it does.
func requireCapabilities(t *testing.T, h *Harness) {
	t.Helper()
	var problems []string
	t.Run("Capabilities", func(t *testing.T) {
		problems = h.Capabilities.problems(h.New(t))
		for _, problem := range problems {
			t.Error(problem)
		}
	})
	if len(problems) > 0 {
		t.Fatalf("the harness declares another store than it returns, so the suite proves nothing: %s", strings.Join(problems, "; "))
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx     context.Context // the subtest's
	h       *Harness
	store   token.Store
	finder  token.Finder   // nil unless declared
	imports token.Importer // nil unless declared
	ring    *keyring.Ring
	now     time.Time // the instant of a call that names no other
}

func newProbe(t *testing.T, h *Harness, st token.Store) *probe {
	t.Helper()
	if problems := h.Capabilities.problems(st); len(problems) > 0 {
		t.Fatal(strings.Join(problems, "; "))
	}
	s := &probe{ctx: t.Context(), h: h, store: st, ring: newRing(t, "suite-a", "suite-b"), now: future}
	if h.Capabilities.Find {
		s.finder, _ = st.(token.Finder) //nolint:errcheck // problems has just asserted it
	}
	if h.Capabilities.Import {
		s.imports, _ = st.(token.Importer) //nolint:errcheck // problems has just asserted it
	}
	return s
}

// newRing returns a ring of two keys with random secrets, the first one active.
func newRing(t *testing.T, active, other string) *keyring.Ring {
	t.Helper()
	ring, err := keyring.New(
		keyring.Key{ID: active, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 32))), State: keyring.Active},
		keyring.Key{ID: other, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 32))), State: keyring.VerifyOnly},
	)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// secret returns the digests of a fresh secret, one for each key of the ring.
func secret(t *testing.T, ring *keyring.Ring) []keyring.Digest {
	t.Helper()
	digests, err := ring.Candidates("token.suite", roundtrip.Bytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	return digests
}

// record returns an unused record of a fresh secret that lives from s.now for an
// hour.
func (s *probe) record(t *testing.T, subject string) token.Record {
	t.Helper()
	return token.Record{
		Digest:    secret(t, s.ring)[0],
		Purpose:   suitePurpose,
		Subject:   subject,
		Binding:   roundtrip.Bytes(t, 16),
		IssuedAt:  s.now,
		ExpiresAt: s.now.Add(time.Hour),
	}
}

// inserted returns a record like record's that the store holds.
func (s *probe) inserted(t *testing.T, subject string) token.Record {
	t.Helper()
	r := s.record(t, subject)
	s.insert(t, r, s.now)
	return r
}

func (s *probe) subject(t *testing.T) string {
	t.Helper()
	return s.h.NewSubject(t)
}

func only(r token.Record) []keyring.Digest { return []keyring.Digest{r.Digest} }

// must fails when a call that has to succeed does not.
func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func (s *probe) insert(t *testing.T, r token.Record, now time.Time) {
	t.Helper()
	must(t, "Insert", s.store.Insert(s.ctx, r, now))
}

func (s *probe) replace(t *testing.T, r token.Record, now time.Time) {
	t.Helper()
	must(t, "Replace", s.store.Replace(s.ctx, r, now))
}

// invalidate requires the count of live records want.
func (s *probe) invalidate(t *testing.T, why string, p token.Purpose, subject string, now time.Time, want int) {
	t.Helper()
	n, err := s.store.Invalidate(s.ctx, p, subject, now)
	must(t, why+": Invalidate", err)
	if n != want {
		t.Fatalf("%s: Invalidate at %v counted %d live records, want %d", why, now, n, want)
	}
}

// same requires that got is want. A store may leave the mark of this Consume in
// it, so UsedAt is zero or now.
func same(t *testing.T, why string, got, want token.Record, now time.Time) {
	t.Helper()
	if !got.UsedAt.IsZero() && roundtrip.Diff(got.UsedAt, now) != "" {
		t.Fatalf("%s: UsedAt = %v, want zero or the now that was passed, %v", why, got.UsedAt, now)
	}
	got.UsedAt = want.UsedAt
	if field := roundtrip.Diff(got, want); field != "" {
		t.Fatalf("%s: field %s did not round-trip: got %.300v, want %.300v", why, field, []any{got}, []any{want})
	}
}

// consume spends one of digests and requires the record want.
func (s *probe) consume(t *testing.T, why string, digests []keyring.Digest, want token.Record, now time.Time) {
	t.Helper()
	got, err := s.store.Consume(s.ctx, want.Purpose, digests, now)
	must(t, why+": Consume", err)
	same(t, why, got, want, now)
}

func (s *probe) find(t *testing.T, why string, digests []keyring.Digest, want token.Record, now time.Time) {
	t.Helper()
	got, err := s.finder.Find(s.ctx, want.Purpose, digests, now)
	must(t, why+": Find", err)
	if !got.UsedAt.IsZero() {
		t.Fatalf("%s: Find returned a used record", why)
	}
	same(t, why, got, want, now)
}

// requireAlone fails unless err matches want and no other sentinel of the store
// package.
func requireAlone(t *testing.T, what string, err, want error) {
	t.Helper()
	for _, sentinel := range []error{store.ErrNotFound, store.ErrDuplicate} {
		if errors.Is(err, sentinel) != errors.Is(want, sentinel) {
			t.Fatalf("%s: error = %v, want %v alone", what, err, want)
		}
	}
}

func (s *probe) consumeNotFound(t *testing.T, why string, p token.Purpose, digests []keyring.Digest, now time.Time) {
	t.Helper()
	_, err := s.store.Consume(s.ctx, p, digests, now)
	requireAlone(t, why+": Consume", err, store.ErrNotFound)
}

func (s *probe) findNotFound(t *testing.T, why string, p token.Purpose, digests []keyring.Digest, now time.Time) {
	t.Helper()
	_, err := s.finder.Find(s.ctx, p, digests, now)
	requireAlone(t, why+": Find", err, store.ErrNotFound)
}

// spent requires that nothing consumes r, at s.now or while it was fresh.
func (s *probe) spent(t *testing.T, why string, r token.Record) {
	t.Helper()
	s.consumeNotFound(t, why, r.Purpose, only(r), r.IssuedAt)
}

// held requires that the store holds the digest of r, in whatever state.
func (s *probe) held(t *testing.T, why string, r token.Record) {
	t.Helper()
	requireAlone(t, why+": Insert of a held digest", s.store.Insert(s.ctx, r, s.now), store.ErrDuplicate)
}

// errRefusal stands for a refusal of the arguments, which matches no sentinel.
var errRefusal = errors.New("a refusal that matches neither store.ErrNotFound nor store.ErrDuplicate")

// refused fails unless err is a refusal of the arguments, one that a caller
// cannot mistake for an answer about a token.
func refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error, want %v", what, errRefusal)
	}
	requireAlone(t, what, err, errRefusal)
}

func insertThenConsume(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	s.consume(t, "a stored token", only(r), r, s.now)
}

func roundTripsEveryField(t *testing.T, s *probe) {
	writes := []struct {
		name string
		call func(r token.Record, now time.Time) error
	}{
		{"Insert", func(r token.Record, now time.Time) error { return s.store.Insert(s.ctx, r, now) }},
		{"Replace", func(r token.Record, now time.Time) error { return s.store.Replace(s.ctx, r, now) }},
		{"Import", func(r token.Record, now time.Time) error { return s.imports.Import(s.ctx, r, only(r), now) }},
	}
	if s.imports == nil {
		writes = writes[:2]
	}
	for _, write := range writes {
		var r token.Record
		roundtrip.Fill(t, &r)
		r.Digest, r.Purpose, r.Subject, r.UsedAt = secret(t, s.ring)[0], suitePurpose, s.subject(t), time.Time{}
		r.Binding = []byte{0x00, 0x01, 0xff, 0x7f, 0x00, 0xfe, 0xff}
		// In a zone behind UTC, so a store that drops the offset changes the instant.
		r.IssuedAt, r.ExpiresAt = r.IssuedAt.In(behind), r.ExpiresAt.In(behind)
		now := r.IssuedAt.Add(time.Minute) // so a store that writes now in place of IssuedAt fails
		must(t, write.name, write.call(r, now))
		if s.finder != nil {
			s.find(t, "every field set, after "+write.name, only(r), r, now)
		}
		s.consume(t, "every field set, after "+write.name, only(r), r, now)
	}
}

// The attack: a store that clears the mark of a record on its way in gives a
// spent token a new life (replay, CWE-294).
func usedRecordStaysUsed(t *testing.T, s *probe) {
	subject := s.subject(t)
	r := s.record(t, subject)
	r.UsedAt = s.now.Add(-time.Minute)
	s.insert(t, r, s.now)
	s.consumeNotFound(t, "a record inserted as used", r.Purpose, only(r), s.now)
	s.invalidate(t, "a record inserted as used", r.Purpose, subject, s.now, 0)
	s.held(t, "a record inserted as used", r)
	for name, write := range s.writers() {
		used := s.record(t, s.subject(t))
		used.UsedAt = s.now.Add(-time.Minute)
		must(t, name+" of a used record", write(used, s.now))
		s.consumeNotFound(t, "a record written as used by "+name, used.Purpose, only(used), s.now)
	}
}

func emptyBinding(t *testing.T, s *probe) {
	for _, binding := range [][]byte{nil, {}} {
		r := s.record(t, s.subject(t))
		r.Binding = binding
		s.insert(t, r, s.now)
		s.consume(t, "an empty binding", only(r), r, s.now)
	}
}

// The attack: a link is opened again (replay, CWE-294).
func secondConsumeIsNotFound(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	s.consume(t, "the first Consume", only(r), r, s.now)
	s.consumeNotFound(t, "the second Consume", r.Purpose, only(r), s.now)
}

func unknownIsNotFound(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	last := len(r.Digest) - 1
	for why, d := range map[string]keyring.Digest{
		"the digest of another secret":     secret(t, s.ring)[0],
		"the digest without its last byte": r.Digest[:last:last],
		"the digest with a byte more":      append(bytes.Clone(r.Digest), 'x'),
	} {
		s.consumeNotFound(t, why, r.Purpose, []keyring.Digest{d}, s.now)
	}
	s.consume(t, "the whole digest after the others", only(r), r, s.now)
}

// A column that compares digests as text, under a collation or in a spelling
// that folds case, takes two tokens for one (CWE-178).
func digestsCompareAsBytes(t *testing.T, s *probe) {
	// A digest is a version, the length of the key id, the id and the tag. The id
	// of seven characters puts the tag at 9, on a boundary of base64.
	const id, tag = 2, 9
	for _, tc := range []struct {
		why  string
		pair func(a, b keyring.Digest) // edits two copies of one digest
	}{
		{"the case of the key id", func(_, b keyring.Digest) { b[id] -= 'a' - 'A' }},
		{"one byte of the tag, 0x41 and 0x61", func(a, b keyring.Digest) { a[tag+5], b[tag+5] = 0x41, 0x61 }},
		{"the case of their base64", func(a, b keyring.Digest) {
			copy(a[tag:], []byte{0x00, 0x00, 0x00}) // "AAAA"
			copy(b[tag:], []byte{0x69, 0xa6, 0x9a}) // "aaaa"
		}},
		{"a byte behind a NUL byte", func(a, b keyring.Digest) { a[tag+3], b[tag+3], b[tag+10] = 0, 0, ^b[tag+10] }},
		{"the last byte", func(_, b keyring.Digest) { b[len(b)-1] ^= 1 }},
	} {
		first, second := s.record(t, s.subject(t)), s.record(t, s.subject(t))
		second.Digest = bytes.Clone(first.Digest)
		tc.pair(first.Digest, second.Digest)
		s.insert(t, first, s.now)
		must(t, "Insert of a digest that differs in "+tc.why, s.store.Insert(s.ctx, second, s.now))
		s.consume(t, "digests that differ in "+tc.why, only(second), second, s.now)
		s.consume(t, "digests that differ in "+tc.why, only(first), first, s.now)
	}
}

// The attack: a verification link opened as a password reset (CWE-841).
func otherPurposeLeavesTokenUsable(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	for _, p := range []token.Purpose{otherPurpose, suitePurpose + "b", suitePurpose[:len(suitePurpose)-1]} {
		s.consumeNotFound(t, "a token of "+string(r.Purpose)+" as "+string(p), p, only(r), s.now)
	}
	s.consume(t, "the right purpose after the wrong ones", only(r), r, s.now)
}

func expiredIsNotFound(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	s.consumeNotFound(t, "an hour after its expiry", r.Purpose, only(r), r.ExpiresAt.Add(time.Hour))
}

// A token lives until its expiry, not at it (CWE-613).
func expiryBoundary(t *testing.T, s *probe) {
	// Every store keeps this instant exactly. Its zone is far from UTC: a store
	// that drops the offset is wrong by hours.
	expires := s.now.Truncate(time.Microsecond).Add(time.Hour).In(ahead)
	for _, tc := range []struct {
		why  string
		at   time.Time
		live bool
	}{
		{"one microsecond before expiry", expires.Add(-time.Microsecond), true},
		{"at expiry", expires, false},
		{"one microsecond after expiry", expires.Add(time.Microsecond), false},
	} {
		r := s.record(t, s.subject(t))
		r.ExpiresAt = expires
		s.insert(t, r, s.now)
		if tc.live {
			s.consume(t, tc.why, only(r), r, tc.at)
		} else {
			s.consumeNotFound(t, tc.why, r.Purpose, only(r), tc.at)
		}
	}
}

// A store that reads its own clock sees every token of 2001 as expired and every
// one of 2100 as live, so it fails here whatever its clock says. Each now also
// arrives in a zone far from UTC, as a server's local clock does: a store that
// compares the clock reading and drops the offset keeps an expired token alive
// for hours (CWE-613).
func instantsDecide(t *testing.T, s *probe) {
	for _, now := range []time.Time{past, future, past.In(behind), future.In(behind), past.In(ahead), future.In(ahead)} {
		s.now = now
		before, after := now.Add(59*time.Minute), now.Add(61*time.Minute)
		r, subject := s.inserted(t, s.subject(t)), s.subject(t)
		if s.finder != nil {
			s.findNotFound(t, "one minute after expiry", r.Purpose, only(r), after)
			s.find(t, "one minute before expiry", only(r), r, before)
		}
		s.consumeNotFound(t, "one minute after expiry", r.Purpose, only(r), after)
		s.consume(t, "one minute before expiry", only(r), r, before)
		early := s.issuedAhead(t, s.subject(t))
		if s.finder != nil {
			s.find(t, "by a clock behind the one that issued it", only(early), early, now)
		}
		s.consume(t, "by a clock behind the one that issued it", only(early), early, now)
		s.inserted(t, subject)
		s.invalidate(t, "one minute after expiry", suitePurpose, subject, after, 0)
		s.inserted(t, subject)
		s.invalidate(t, "one minute before expiry", suitePurpose, subject, before, 1)
	}
}

// The callers' clocks differ: a refusal by the one that runs ahead must not
// spend the token for the one that does not.
func refusedConsumeWritesNothing(t *testing.T, s *probe) {
	for why, refuse := range map[string]func(r token.Record){
		"after its expiry": func(r token.Record) {
			s.consumeNotFound(t, "after expiry", r.Purpose, only(r), r.ExpiresAt.Add(time.Minute))
		},
		"of another purpose": func(r token.Record) { s.consumeNotFound(t, "another purpose", otherPurpose, only(r), s.now) },
	} {
		r := s.inserted(t, s.subject(t))
		refuse(r)
		s.consume(t, "after a Consume "+why, only(r), r, s.now)
		s.consumeNotFound(t, "a second Consume after one "+why, r.Purpose, only(r), s.now)
	}
}

// twoKeys stores two records of one secret, one under each key of the ring, and
// returns them with both digests.
func (s *probe) twoKeys(t *testing.T) (first, second token.Record, digests []keyring.Digest) {
	t.Helper()
	digests = secret(t, s.ring)
	subject := s.subject(t)
	first, second = s.record(t, subject), s.record(t, subject)
	first.Digest, second.Digest = digests[0], digests[1]
	s.insert(t, first, s.now)
	s.insert(t, second, s.now)
	return first, second, digests
}

// twoOwners is twoKeys with the second record of another subject, as two moves of
// one secret leave them that run at once.
func (s *probe) twoOwners(t *testing.T) (first, second token.Record, digests []keyring.Digest) {
	t.Helper()
	digests = secret(t, s.ring)
	first, second = s.record(t, s.subject(t)), s.record(t, s.subject(t))
	first.Digest, second.Digest = digests[0], digests[1]
	s.insert(t, first, s.now)
	s.insert(t, second, s.now)
	return first, second, digests
}

// ambiguous runs check with two live records of one secret, once for each owner
// the second one can have and each order of the digests.
func (s *probe) ambiguous(t *testing.T, check func(why string, first, second token.Record, digests []keyring.Digest)) {
	t.Helper()
	for _, tc := range []struct {
		why   string
		store func(*testing.T) (first, second token.Record, digests []keyring.Digest)
	}{
		{"one secret held for one subject twice", s.twoKeys},
		{"one secret held for two subjects", s.twoOwners},
	} {
		first, second, digests := tc.store(t)
		check(tc.why, first, second, digests)
		first, second, digests = tc.store(t)
		check(tc.why+", asked for in the other order", first, second, []keyring.Digest{digests[1], digests[0]})
	}
}

// The attack: a secret that was moved in for two subjects opens the account of
// whichever the store finds first (confused deputy, CWE-441). Nobody gets it, and
// it is dead for good: were a record left live, it would be granted as soon as
// the other one expires or is invalidated.
func consumeTwoLiveMatches(t *testing.T, s *probe) {
	s.ambiguous(t, func(why string, first, second token.Record, digests []keyring.Digest) {
		s.consumeNotFound(t, why, first.Purpose, digests, s.now)
		s.spent(t, why+", refused: the first digest alone", first)
		s.spent(t, why+", refused: the second digest alone", second)
	})
}

// The caller hands over a digest for each of its keys. After a change of keys the
// first one is not held: a Consume that gives up there refuses every link in
// flight.
func consumeMatchesAnyDigest(t *testing.T, s *probe) {
	for at, where := range []string{"first", "in the middle", "last"} {
		r := s.record(t, s.subject(t))
		digests := append(secret(t, s.ring), secret(t, s.ring)[1])
		r.Digest = digests[at]
		s.insert(t, r, s.now)
		s.consume(t, "the match "+where, digests, r, s.now)
		s.consumeNotFound(t, "the match "+where+", again", r.Purpose, digests, s.now)
	}
	s.behindDead(t, func(why string, digests []keyring.Digest, live token.Record) {
		s.consume(t, why, digests, live, s.now)
		s.consumeNotFound(t, why+", again", live.Purpose, digests, s.now)
	})
}

// Lists that name a digest more than once, as places in the digests of one secret.
var (
	// Only the first digest is held.
	oneRepeated = map[string][]int{
		"a digest listed twice":                           {0, 0},
		"a digest listed twice behind one not held":       {1, 0, 0},
		"a digest listed twice around one not held":       {0, 1, 0},
		"a digest listed three times":                     {0, 0, 0},
		"a digest listed twice, and one not held as well": {1, 0, 1, 0},
	}
	// Both are.
	twoRepeated = map[string][]int{
		"two live records, the first listed twice":  {0, 0, 1},
		"two live records, the second listed twice": {0, 1, 1},
		"two live records, one around the other":    {1, 0, 1},
		"two live records, both listed twice":       {0, 1, 0, 1},
	}
)

func listed(digests []keyring.Digest, places []int) []keyring.Digest {
	out := make([]keyring.Digest, len(places))
	for i, at := range places {
		out[i] = digests[at]
	}
	return out
}

// The attack: a digest named twice makes a store compare the wrong things
// (CWE-697). One record named twice is one record: a store that counts what was asked
// for takes it for one secret held twice, and refuses and spends it. Two records stay
// two, whatever is named twice.
func consumeRepeatedDigest(t *testing.T, s *probe) {
	for why, places := range oneRepeated {
		digests := secret(t, s.ring)
		r := s.record(t, s.subject(t))
		r.Digest = digests[0]
		s.insert(t, r, s.now)
		s.consume(t, why, listed(digests, places), r, s.now)
		s.spent(t, why+", again", r)
	}
	for why, places := range twoRepeated {
		first, second, digests := s.twoOwners(t)
		s.consumeNotFound(t, why, first.Purpose, listed(digests, places), s.now)
		s.spent(t, why+", refused: the first digest alone", first)
		s.spent(t, why+", refused: the second digest alone", second)
	}
}

// behindDead stores a live record whose digest comes after that of a dead one,
// once for each way to be dead, and passes both digests and the live record to
// check.
func (s *probe) behindDead(t *testing.T, check func(why string, digests []keyring.Digest, live token.Record)) {
	t.Helper()
	for _, state := range []string{"used", "expired"} {
		digests := secret(t, s.ring)
		dead, live := s.record(t, s.subject(t)), s.record(t, s.subject(t))
		dead.Digest, live.Digest = digests[0], digests[1]
		if state == "expired" {
			dead.IssuedAt, dead.ExpiresAt = s.now.Add(-2*time.Hour), s.now.Add(-time.Hour)
		}
		s.insert(t, dead, dead.IssuedAt)
		s.insert(t, live, s.now)
		if state == "used" {
			s.consume(t, "the record to use", only(dead), dead, s.now)
		}
		check("a live record behind one that is "+state, digests, live)
	}
}

func insertKeepsOlder(t *testing.T, s *probe) {
	subject := s.subject(t)
	first, second := s.inserted(t, subject), s.inserted(t, subject)
	s.consume(t, "the older of two tokens", only(first), first, s.now)
	s.consume(t, "the newer of two tokens", only(second), second, s.now)
}

// eachHeld runs check with a held record in each state a record can have: live,
// used and expired at the now that check gets.
func (s *probe) eachHeld(t *testing.T, check func(state string, r token.Record, now time.Time)) {
	t.Helper()
	check("live", s.inserted(t, s.subject(t)), s.now)
	used := s.inserted(t, s.subject(t))
	s.consume(t, "a token to hold as used", only(used), used, s.now)
	check("used", used, s.now)
	expired := s.inserted(t, s.subject(t))
	check("expired", expired, expired.ExpiresAt.Add(time.Hour))
}

// unchanged requires that r, which is in state, is what it was.
func (s *probe) unchanged(t *testing.T, why, state string, r token.Record) {
	t.Helper()
	if state == "used" {
		s.spent(t, why+": a used record", r)
		return
	}
	s.consume(t, why+": a record that was "+state, only(r), r, s.now)
}

// The attack: a digest that is held is written again, and a spent token lives
// (replay, CWE-294).
func insertHeldDigest(t *testing.T, s *probe) {
	s.eachHeld(t, func(state string, r token.Record, now time.Time) {
		for why, edit := range map[string]func(*token.Record){
			"the same owner":  func(*token.Record) {},
			"another subject": func(next *token.Record) { next.Subject = s.subject(t) },
			"another purpose": func(next *token.Record) { next.Purpose = otherPurpose },
		} {
			next := r
			next.Binding, next.IssuedAt, next.ExpiresAt = []byte("second"), now, now.Add(time.Hour)
			edit(&next)
			what := "Insert of a digest held by a record that is " + state + ", for " + why
			requireAlone(t, what, s.store.Insert(s.ctx, next, now), store.ErrDuplicate)
		}
		s.unchanged(t, "after a refused Insert", state, r)
	})
}

func replaceLeavesOnlyTheNew(t *testing.T, s *probe) {
	subject := s.subject(t)
	first, second := s.inserted(t, subject), s.inserted(t, subject)
	expired := s.record(t, subject)
	expired.IssuedAt, expired.ExpiresAt = s.now.Add(-2*time.Hour), s.now.Add(-time.Hour)
	s.insert(t, expired, expired.IssuedAt)
	ahead := s.issuedAhead(t, subject)
	next := s.record(t, subject)
	s.replace(t, next, s.now)
	s.spent(t, "an older token issued by a clock that runs ahead", ahead)
	s.spent(t, "the first older token", first)
	s.spent(t, "the second older token", second)
	s.spent(t, "an older token that had expired", expired)
	s.consume(t, "the token of the Replace", only(next), next, s.now)
}

// issuedAhead stores a token of subject that a clock a minute ahead of s.now
// issued. A clock that runs behind must spend it all the same: nothing but the
// use and the expiry of a record decides whether it is live.
func (s *probe) issuedAhead(t *testing.T, subject string) token.Record {
	t.Helper()
	r := s.record(t, subject)
	r.IssuedAt, r.ExpiresAt = s.now.Add(time.Minute), s.now.Add(time.Hour)
	s.insert(t, r, r.IssuedAt)
	return r
}

// others stores a token of another subject and one of another purpose, and
// returns a check that both still work.
func (s *probe) others(t *testing.T, subject string) (check func(why string)) {
	t.Helper()
	stranger, sibling := s.inserted(t, s.subject(t)), s.record(t, subject)
	sibling.Purpose = otherPurpose
	s.insert(t, sibling, s.now)
	return func(why string) {
		t.Helper()
		s.consume(t, why+": the token of another subject", only(stranger), stranger, s.now)
		s.consume(t, why+": the token of another purpose", only(sibling), sibling, s.now)
	}
}

func replaceKeepsOthers(t *testing.T, s *probe) {
	subject := s.subject(t)
	check := s.others(t, subject)
	s.replace(t, s.record(t, subject), s.now)
	check("after a Replace")
}

func replaceHeldDigest(t *testing.T, s *probe) {
	s.eachHeld(t, func(state string, r token.Record, now time.Time) {
		for why, subject := range map[string]string{"the same subject": r.Subject, "another subject": s.subject(t)} {
			older := s.inserted(t, subject)
			next := r
			next.Subject, next.IssuedAt, next.ExpiresAt = subject, now, now.Add(time.Hour)
			what := "Replace with a digest held by a record that is " + state + ", for " + why
			requireAlone(t, what, s.store.Replace(s.ctx, next, now), store.ErrDuplicate)
			s.consume(t, what+": the older token", only(older), older, s.now)
		}
		s.unchanged(t, "after a refused Replace", state, r)
	})
}

func invalidateSpendsAndCounts(t *testing.T, s *probe) {
	subject := s.subject(t)
	first, second := s.inserted(t, subject), s.inserted(t, subject)
	ahead := s.issuedAhead(t, subject)
	s.invalidate(t, "three live tokens, one issued by a clock that runs ahead", suitePurpose, subject, s.now, 3)
	s.spent(t, "the token issued ahead", ahead)
	s.spent(t, "the first token", first)
	s.spent(t, "the second token", second)
	s.invalidate(t, "the same subject again", suitePurpose, subject, s.now, 0)
}

// Seen by a clock that runs behind, a token that Invalidate found expired is
// live, so it is spent all the same.
func invalidateCountsLiveOnly(t *testing.T, s *probe) {
	subject := s.subject(t)
	issued, now := s.now, s.now.Truncate(time.Microsecond).Add(30*time.Minute)
	live, used := s.inserted(t, subject), s.inserted(t, subject)
	s.consume(t, "the token to use", only(used), used, issued)
	atNow, expired := s.record(t, subject), s.record(t, subject)
	atNow.ExpiresAt, expired.ExpiresAt = now, now.Add(-time.Minute)
	s.insert(t, atNow, issued)
	s.insert(t, expired, issued)
	s.invalidate(t, "one live, one used, one expired and one that expires now", suitePurpose, subject, now, 1)
	s.spent(t, "the live token", live)
	s.spent(t, "the used one", used)
	s.spent(t, "the one that expired at now", atNow)
	s.spent(t, "the expired one", expired)
}

func invalidateKeepsOthers(t *testing.T, s *probe) {
	subject := s.subject(t)
	check := s.others(t, subject)
	s.inserted(t, subject)
	s.invalidate(t, "a subject with one token of the purpose", suitePurpose, subject, s.now, 1)
	check("after an Invalidate")
}

// writers are the methods that write a record, by name.
func (s *probe) writers() map[string]func(r token.Record, now time.Time) error {
	writers := map[string]func(r token.Record, now time.Time) error{
		"Insert":  func(r token.Record, now time.Time) error { return s.store.Insert(s.ctx, r, now) },
		"Replace": func(r token.Record, now time.Time) error { return s.store.Replace(s.ctx, r, now) },
	}
	if s.imports != nil {
		writers["Import"] = func(r token.Record, now time.Time) error { return s.imports.Import(s.ctx, r, only(r), now) }
	}
	return writers
}

// Every token, an expired one included, is live against a zero now (CWE-613),
// and a mark written as zero spends nothing.
func zeroNowRefused(t *testing.T, s *probe) {
	var zero time.Time
	for name, write := range s.writers() {
		older := s.inserted(t, s.subject(t))
		r := s.record(t, older.Subject)
		refused(t, name+" at a zero now", write(r, zero))
		s.consume(t, "an older token after a "+name+" at a zero now", only(older), older, s.now)
		must(t, "the same "+name+" at a real instant", write(r, s.now))
		s.consume(t, "after "+name, only(r), r, s.now)
	}
	reads := map[string]func(context.Context, token.Purpose, []keyring.Digest, time.Time) (token.Record, error){"Consume": s.store.Consume}
	if s.finder != nil {
		reads["Find"] = s.finder.Find
	}
	for name, read := range reads {
		live, expired := s.inserted(t, s.subject(t)), s.record(t, s.subject(t))
		expired.ExpiresAt = s.now.Add(-time.Minute)
		s.insert(t, expired, s.now.Add(-time.Hour))
		for why, digests := range map[string][]keyring.Digest{"a live token": only(live), "an expired token": only(expired)} {
			got, err := read(s.ctx, suitePurpose, digests, zero)
			refused(t, name+" of "+why+" at a zero now", err)
			if field := roundtrip.Diff(got, token.Record{}); field != "" {
				t.Fatalf("%s of %s at a zero now returned a record with its %s set", name, why, field)
			}
		}
		s.consume(t, "a live token after a "+name+" at a zero now", only(live), live, s.now)
	}
	r := s.inserted(t, s.subject(t))
	n, err := s.store.Invalidate(s.ctx, r.Purpose, r.Subject, zero)
	refused(t, "Invalidate at a zero now", err)
	if n != 0 {
		t.Fatalf("Invalidate at a zero now counted %d", n)
	}
	s.invalidate(t, "after an Invalidate at a zero now", r.Purpose, r.Subject, s.now, 1)
}

// PostgreSQL text refuses some of these and SQLite accepts them all; one rule for
// both keeps a database movable. An Invalidate of nobody that answers nil looks
// like success.
func subjectOutsideTheRule(t *testing.T, s *probe) {
	for why, subject := range map[string]string{
		"empty":                       "",
		"256 bytes":                   strings.Repeat("s", maxSubject+1),
		"128 characters in 256 bytes": strings.Repeat("é", 128),
		"not valid UTF-8":             "a\xffb",
		"holding a NUL byte":          "a\x00b",
	} {
		for name, write := range s.writers() {
			r := s.record(t, subject)
			refused(t, name+" for a subject that is "+why, write(r, s.now))
			s.consumeNotFound(t, "after the refused "+name, r.Purpose, only(r), s.now)
		}
		n, err := s.store.Invalidate(s.ctx, suitePurpose, subject, s.now)
		refused(t, "Invalidate of a subject that is "+why, err)
		if n != 0 {
			t.Fatalf("Invalidate of a subject that is %s counted %d", why, n)
		}
	}
}

// A column sized for a short value truncates a long one, and two values
// truncated to one merge.
func sizeFloors(t *testing.T, s *probe) {
	ring := newRing(t, strings.Repeat("k", 32), "other") // the longest key id there is
	subject := s.subject(t)
	first, second := s.record(t, subject), s.record(t, subject)
	first.Binding = roundtrip.Bytes(t, 1<<10)
	second.Binding = bytes.Clone(first.Binding)
	second.Binding[len(second.Binding)-1] ^= 1
	first.Digest = secret(t, ring)[0]
	second.Digest = bytes.Clone(first.Digest)
	second.Digest[len(second.Digest)-1] ^= 1
	purpose := token.Purpose(strings.Repeat("p", 47))
	first.Purpose, second.Purpose = purpose+"1", purpose+"2"
	s.insert(t, first, s.now)
	must(t, "Insert of a 66-byte digest that differs in its last byte", s.store.Insert(s.ctx, second, s.now))
	s.consumeNotFound(t, "a 48-character purpose that differs in its last character", second.Purpose, only(first), s.now)
	s.consume(t, "the longest fields", only(first), first, s.now)
	s.consume(t, "the longest fields, each different in its last byte", only(second), second, s.now)
}

func findNeverSpends(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	s.find(t, "the first Find", only(r), r, s.now)
	s.find(t, "the second Find", only(r), r, s.now)
	s.consume(t, "after two Finds", only(r), r, s.now)
}

// One record, asked for as a caller with several keys does: with a digest for
// each key, of which the store holds one.
func findMatchesAnyDigest(t *testing.T, s *probe) {
	r := s.record(t, s.subject(t))
	digests := secret(t, s.ring)
	r.Digest = digests[0]
	s.insert(t, r, s.now)
	unheld, another := digests[1], secret(t, s.ring)[1]
	s.find(t, "the match first", []keyring.Digest{r.Digest, unheld}, r, s.now)
	s.find(t, "the match last", []keyring.Digest{unheld, r.Digest}, r, s.now)
	s.find(t, "the match in the middle", []keyring.Digest{unheld, r.Digest, another}, r, s.now)
	s.behindDead(t, func(why string, digests []keyring.Digest, live token.Record) { s.find(t, why, digests, live, s.now) })
}

// The attack of consumeTwoLiveMatches, against an action that a Check guards. A
// refused Find writes nothing: each record is still there on its own.
func findTwoLiveMatches(t *testing.T, s *probe) {
	s.ambiguous(t, func(why string, first, second token.Record, digests []keyring.Digest) {
		s.findNotFound(t, why, first.Purpose, digests, s.now)
		s.consume(t, why+", after a refused Find: the first digest alone", only(first), first, s.now)
		s.find(t, why+", with the first record spent", digests, second, s.now)
	})
}

// The rule of consumeRepeatedDigest, for a look-up that spends nothing.
func findRepeatedDigest(t *testing.T, s *probe) {
	digests := secret(t, s.ring)
	r := s.record(t, s.subject(t))
	r.Digest = digests[0]
	s.insert(t, r, s.now)
	for why, places := range oneRepeated {
		s.find(t, why, listed(digests, places), r, s.now)
	}
	first, _, both := s.twoOwners(t)
	for why, places := range twoRepeated {
		s.findNotFound(t, why, first.Purpose, listed(both, places), s.now)
	}
	s.consume(t, "after the look-ups", only(first), first, s.now)
}

func findRefusals(t *testing.T, s *probe) {
	r := s.record(t, s.subject(t))
	r.ExpiresAt = s.now.Truncate(time.Microsecond).Add(time.Hour)
	s.insert(t, r, s.now)
	s.findNotFound(t, "an unknown digest", r.Purpose, secret(t, s.ring), s.now)
	s.findNotFound(t, "another purpose", otherPurpose, only(r), s.now)
	s.findNotFound(t, "at expiry", r.Purpose, only(r), r.ExpiresAt)
	s.find(t, "one microsecond before expiry", only(r), r, r.ExpiresAt.Add(-time.Microsecond))
	s.consume(t, "after the refusals", only(r), r, s.now)
	s.findNotFound(t, "a used token", r.Purpose, only(r), s.now)
}

func importThenConsume(t *testing.T, s *probe) {
	r := s.record(t, s.subject(t))
	digests := secret(t, s.ring)
	r.Digest = digests[0]
	must(t, "Import", s.imports.Import(s.ctx, r, digests, s.now))
	s.consume(t, "after an Import", only(r), r, s.now)
	s.consumeNotFound(t, "the second Consume", r.Purpose, digests, s.now)
}

// The attack: a move that runs again after a change of keys gives a spent secret
// a fresh live record (replay, CWE-294).
func importHeldDigest(t *testing.T, s *probe) {
	// A ring holds any number of keys: the digest of the third counts too.
	three := append(secret(t, s.ring), secret(t, s.ring)[1])
	last := s.record(t, s.subject(t))
	last.Digest = three[2]
	s.insert(t, last, s.now)
	moved := s.record(t, last.Subject)
	moved.Digest = three[0]
	requireAlone(t, "Import of a secret held under its third key", s.imports.Import(s.ctx, moved, three, s.now), store.ErrDuplicate)
	for _, heldKey := range []int{0, 1} {
		for _, state := range []string{"live", "used", "expired"} {
			digests := secret(t, s.ring)
			r := s.record(t, s.subject(t))
			r.Digest = digests[heldKey]
			s.insert(t, r, s.now)
			now := s.now
			switch state {
			case "used":
				s.consume(t, "the token to use", only(r), r, s.now)
			case "expired":
				now = r.ExpiresAt.Add(time.Hour)
			}
			next := s.record(t, r.Subject)
			next.Digest, next.IssuedAt, next.ExpiresAt = digests[0], now, now.Add(time.Hour)
			what := "Import of a secret held under key " + []string{"active", "other"}[heldKey] + " by a record that is " + state
			requireAlone(t, what, s.imports.Import(s.ctx, next, digests, now), store.ErrDuplicate)
			// The secret is one grant, whoever and whatever it is moved in for.
			other, another := next, next
			other.Subject, another.Purpose = s.subject(t), otherPurpose
			requireAlone(t, what+", for another subject", s.imports.Import(s.ctx, other, digests, now), store.ErrDuplicate)
			requireAlone(t, what+", for another purpose", s.imports.Import(s.ctx, another, digests, now), store.ErrDuplicate)
			s.unchanged(t, what, state, r)
			s.consumeNotFound(t, what+": a new record", next.Purpose, only(next), now)
		}
	}
}
