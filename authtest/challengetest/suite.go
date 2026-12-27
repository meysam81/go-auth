package challengetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// The instants the subtests count from, far from the wall clock on both sides, so
// a store that reads its own clock fails. Both sit at an odd microsecond with a
// remainder below it, which a store may drop, and in a zone away from UTC.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.FixedZone("-12", -12*3600))
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.FixedZone("+14", 14*3600))
)

// exact is future at the microsecond, for the subtests that stand on a boundary:
// every store keeps it as it is.
var exact = future.Truncate(tick)

const (
	tick   = time.Microsecond
	life   = 10 * time.Minute // of a new challenge
	hard   = 40 * time.Minute // of a challenge in all
	window = 15 * time.Minute // of a counter
	plenty = 100              // a limit nothing reaches
)

// sentinels are the errors that answer a question about the data. A refusal of
// the arguments matches none.
var sentinels = []error{
	store.ErrNotFound, store.ErrDuplicate,
	challenge.ErrInvalidChallenge, challenge.ErrLocked, challenge.ErrProofRequired,
}

// subtest is one rule of the storage contract; a failure names the rule.
type subtest struct {
	name string
	run  func(t *testing.T, p *probe)
}

// subtests are the rules one caller proves alone, before the ones that race.
var subtests = []subtest{
	{"CreateThenFind", createThenFind},
	{"RoundTripsEveryField", roundTripsEveryField},
	{"EmptyFieldsRoundTrip", emptyFieldsRoundTrip},
	{"CreateReplacesTheSlot", createReplacesTheSlot},
	{"CreateReplacesEveryColumn", createReplacesEveryColumn},
	{"CreateKeepsOtherSlots", createKeepsOtherSlots},
	{"FindMatchesAnyDigest", findMatchesAnyDigest},
	{"FindRefusals", findRefusals},
	{"FindWritesNothing", findWritesNothing},
	{"DigestsCompareAsBytes", digestsCompareAsBytes},
	{"SessionsCompareAsBytes", sessionsCompareAsBytes},
	{"SubjectsCompareAsBytes", subjectsCompareAsBytes},
	{"ExpiryBoundary", expiryBoundary},
	{"InstantsDecideNotTheWallClock", instantsDecide},
	{"SpendTakesFromEverything", spendTakesFromEverything},
	{"SpendRefusedChangesNothing", spendRefusedChangesNothing},
	{"SpendExhausted", spendExhausted},
	{"SpendLocked_ChangesNothing", spendLockedChangesNothing},
	{"SpendDeadIsNeverLocked", spendDeadIsNeverLocked},
	{"SecondChallengeKeepsTheCount", secondChallengeKeepsTheCount},
	{"ChargeAllOrNothing", chargeAllOrNothing},
	{"ChargeAnswersItsReceipts", chargeAnswersItsReceipts},
	{"ChargeLocked_NamesTheLatestFullWindow", chargeLockedNamesTheLatest},
	{"ChargeLimitBoundary", chargeLimitBoundary},
	{"WindowBoundary", windowBoundary},
	{"EarlierNowCountsInTheOpenWindow", earlierNowCounts},
	{"CountersAreSeparate", countersAreSeparate},
	{"RefundGivesBack", refundGivesBack},
	{"RefundOnlyItsWindow", refundOnlyItsWindow},
	{"RefundNeverBelowZero", refundNeverBelowZero},
	{"CarriedRefundOnlyItsWindow", carriedRefundOnlyItsWindow},
	{"CarriedRefundNeverBelowZero", carriedRefundNeverBelowZero},
	{"AdvanceWritesTheWholeStep", advanceWritesTheWholeStep},
	{"AdvanceWritesEmptyValues", advanceWritesEmptyValues},
	{"AdvanceRefusals", advanceRefusals},
	{"AdvanceOfAnotherSubjectRefused", advanceOfAnotherSubjectRefused},
	{"AdvanceOfAnotherSessionRefused", advanceOfAnotherSessionRefused},
	{"AdvanceHardLimitBoundary", advanceHardLimitBoundary},
	{"AdvanceKeepsOrResetsAttempts", advanceKeepsOrResetsAttempts},
	{"AdvanceMovesTheSlot", advanceMovesTheSlot},
	{"AdvanceReplacesTheNewSlot", advanceReplacesTheNewSlot},
	{"AdvancedDigestIsDead", advancedDigestIsDead},
	{"ConsumeOnce", consumeOnce},
	{"ConsumeRefusals", consumeRefusals},
	{"DiscardEndsEveryClass", discardEndsEveryClass},
	{"DiscardKeepsOthers", discardKeepsOthers},
	{"ZeroNowRefused", zeroNowRefused},
	{"SubjectOutsideTheRuleRefused", subjectOutsideTheRule},
	{"SizeFloors", sizeFloors},
}

// Suite returns a test that proves the [challenge.Store] of h. Run it from your
// own test against your database-backed store:
//
//	func TestChallengeStore(t *testing.T) {
//		challengetest.Suite(challengetest.Harness{
//			New:        func(t *testing.T) challenge.Store { return newSQLChallengeStore(t) },
//			NewSubject: func(t *testing.T) string { return newUserID(t) },
//			Seam:       func(t *testing.T, between func()) challenge.Store { return newSeamStore(t, between) },
//		})(t)
//	}
//
// Each subtest is a rule from the storage contract; a failure names the rule.
// Every instant is passed, and lies decades from the wall clock: a store that
// reads a clock of its own fails. Nothing is skipped: a harness that is not
// complete fails in the subtest Harness and ends the suite.
func Suite(h Harness) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		races := h.races()
		mutant.Require(t, h.problems(t, races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range slices.Concat(subtests, concurrent) {
			t.Run(tc.name, func(t *testing.T) { tc.run(t, newProbe(t, h.New(t), &h)) })
		}
		for _, m := range raced {
			scenarios := make([]mutant.Scenario, len(m.scenarios))
			for i, sc := range m.scenarios {
				scenarios[i] = mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						sc.run(t, newProbe(t, h.Seam(t, between), &h), race)
					},
				}
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx     context.Context //nolint:containedctx // the subtest's
	h       *Harness
	store   challenge.Store
	subject string // of every record a subtest does not name another for
	ring    *keyring.Ring
}

func newProbe(t *testing.T, s challenge.Store, h *Harness) *probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	return &probe{ctx: t.Context(), h: h, store: s, subject: h.NewSubject(t), ring: ringNamed(t, "suite")}
}

func ringNamed(t *testing.T, id string) *keyring.Ring {
	t.Helper()
	ring, err := keyring.New(keyring.Key{ID: id, Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 64))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// digest returns the digest of a new token.
func (p *probe) digest(t *testing.T) keyring.Digest {
	t.Helper()
	return digestOf(t, p.ring)
}

func digestOf(t *testing.T, ring *keyring.Ring) keyring.Digest {
	t.Helper()
	d, err := ring.Digest("challenge.token", roundtrip.Bytes(t, 43))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// build returns a record of p.subject that is live at at. Only a step-up has a
// session.
func (p *probe) build(t *testing.T, class challenge.Class, session string, at time.Time) challenge.Record {
	t.Helper()
	r := challenge.Record{
		ID: roundtrip.ID(t, "c")[:22], Token: p.digest(t), Subject: p.subject, Class: class, Session: session,
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: roundtrip.Bytes(t, 8)}},
		Since: "since", Facts: roundtrip.Bytes(t, 16),
		CreatedAt: at, ExpiresAt: at.Add(life), HardExpiresAt: at.Add(hard),
	}
	if class == challenge.StepUp {
		r.Action = "email.change"
	}
	return r
}

// made returns such a record after the store has created it.
func (p *probe) made(t *testing.T, class challenge.Class, session string, at time.Time) challenge.Record {
	t.Helper()
	r := p.build(t, class, session, at)
	p.create(t, &r, at)
	return r
}

func (p *probe) create(t *testing.T, r *challenge.Record, now time.Time) {
	t.Helper()
	if err := p.store.Create(p.ctx, cloneRecord(r), now); err != nil {
		t.Fatalf("Create at %v: %v", now, err)
	}
}

// holds requires Find to answer want, every field of it.
func (p *probe) holds(t *testing.T, why string, want *challenge.Record, now time.Time) {
	t.Helper()
	got, err := p.store.Find(p.ctx, []keyring.Digest{want.Token}, now)
	if err != nil {
		t.Fatalf("%s: Find at %v: %v", why, now, err)
	}
	if at := roundtrip.Diff(got, *want); at != "" {
		t.Fatalf("%s: %s differs: the store holds %+v, want %+v", why, at, got, *want)
	}
}

// gone requires Find to know none of tokens.
func (p *probe) gone(t *testing.T, why string, now time.Time, handles ...keyring.Digest) {
	t.Helper()
	got, err := p.store.Find(p.ctx, handles, now)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%s: Find at %v = %+v, %v, want store.ErrNotFound", why, now, got, err)
	}
	if roundtrip.Diff(got, challenge.Record{}) != "" {
		t.Errorf("%s: a record beside store.ErrNotFound: %+v", why, got)
	}
}

// found reports whether the store holds a record under token.
func (p *probe) found(t *testing.T, handle keyring.Digest, now time.Time) bool {
	t.Helper()
	_, err := p.store.Find(p.ctx, []keyring.Digest{handle}, now)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Find: %v", err)
	}
	return err == nil
}

// dead requires every call that names r by its digest to refuse it.
func (p *probe) dead(t *testing.T, why string, r *challenge.Record, now time.Time) {
	t.Helper()
	p.gone(t, why, now, r.Token)
	p.spend(t, why, r, plenty, now, challenge.OutcomeRefused)
	p.advance(t, why, p.step(t, r, now), now, false)
	p.consume(t, why, r, nil, now, false)
}

func (p *probe) whole() challenge.Counter {
	return challenge.Counter{Subject: p.subject, Class: challenge.StepUp}
}

func (p *probe) session(id string) challenge.Counter {
	return challenge.Counter{Subject: p.subject, Class: challenge.StepUp, Session: id}
}

func charge(c challenge.Counter, limit int) challenge.Charge {
	return challenge.Charge{Counter: c, Limit: limit, Window: window}
}

// spend requires Spend of one attempt of r to answer want, and nothing beside a
// refusal that belongs to a spend.
func (p *probe) spend(t *testing.T, why string, r *challenge.Record, perChallenge int, now time.Time, want challenge.Outcome, charges ...challenge.Charge) challenge.SpendResult {
	t.Helper()
	res, err := p.store.Spend(p.ctx, challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: perChallenge, Charges: charges}, now)
	if err != nil {
		t.Fatalf("%s: Spend at %v: %v", why, now, err)
	}
	p.outcome(t, why, &res, want, charges)
	if want != challenge.OutcomeSpent && roundtrip.Diff(res.Record, challenge.Record{}) != "" {
		t.Errorf("%s: a record beside outcome %d: %+v", why, res.Outcome, res.Record)
	}
	return res
}

// charge requires Charge to answer want, and no record.
func (p *probe) charge(t *testing.T, why string, now time.Time, want challenge.Outcome, charges ...challenge.Charge) challenge.SpendResult {
	t.Helper()
	res, err := p.store.Charge(p.ctx, charges, now)
	if err != nil {
		t.Fatalf("%s: Charge at %v: %v", why, now, err)
	}
	p.outcome(t, why, &res, want, charges)
	if roundtrip.Diff(res.Record, challenge.Record{}) != "" {
		t.Errorf("%s: Charge answers a record: %+v", why, res.Record)
	}
	return res
}

func (p *probe) outcome(t *testing.T, why string, res *challenge.SpendResult, want challenge.Outcome, charges []challenge.Charge) {
	t.Helper()
	if res.Outcome != want {
		t.Fatalf("%s: outcome %d, want %d (%+v)", why, res.Outcome, want, *res)
	}
	receipts := 0
	if want == challenge.OutcomeSpent {
		receipts = len(charges)
	}
	if len(res.Receipts) != receipts {
		t.Fatalf("%s: %d receipts beside outcome %d, want %d", why, len(res.Receipts), want, receipts)
	}
	for i, r := range res.Receipts {
		if r.Counter != charges[i].Counter {
			t.Fatalf("%s: receipt %d is of %+v, want one receipt per charge, in their order: %+v", why, i, r.Counter, charges[i].Counter)
		}
	}
	if res.RetryAt.IsZero() != (want != challenge.OutcomeLocked) {
		t.Fatalf("%s: RetryAt %v beside outcome %d", why, res.RetryAt, want)
	}
}

// same reports whether two instants agree to the microsecond a store keeps.
func same(a, b time.Time) bool { return roundtrip.Diff(a, b) == "" }

// take takes n attempts from c, in a window that begins at now when none is
// open, and returns their receipts.
func (p *probe) take(t *testing.T, c challenge.Counter, n int, now time.Time) []challenge.Receipt {
	t.Helper()
	receipts := make([]challenge.Receipt, 0, n)
	for range n {
		receipts = append(receipts, p.charge(t, "a fixture", now, challenge.OutcomeSpent, charge(c, plenty)).Receipts...)
	}
	return receipts
}

// count requires c to hold want attempts at now. A counter is read through the
// contract alone: it is full for a limit of want, and has a place for one more.
// The place goes back.
func (p *probe) count(t *testing.T, why string, c challenge.Counter, want int, now time.Time) {
	t.Helper()
	if want > 0 {
		p.charge(t, why+": fewer attempts count than were taken", now, challenge.OutcomeLocked, charge(c, want))
	}
	res := p.charge(t, why+": more attempts count than were taken", now, challenge.OutcomeSpent, charge(c, want+1))
	p.refund(t, res.Receipts, now)
}

// allows requires c to give exactly n more attempts under limit.
func (p *probe) allows(t *testing.T, why string, c challenge.Counter, limit, n int, now time.Time) {
	t.Helper()
	for range n {
		p.charge(t, why, now, challenge.OutcomeSpent, charge(c, limit))
	}
	p.charge(t, why+": one attempt more than the limit", now, challenge.OutcomeLocked, charge(c, limit))
}

func (p *probe) refund(t *testing.T, receipts []challenge.Receipt, now time.Time) {
	t.Helper()
	if err := p.store.Refund(p.ctx, receipts, now); err != nil {
		t.Fatalf("Refund at %v: %v", now, err)
	}
}

// step returns the Advance that rotates the token of r and changes nothing else.
func (p *probe) step(t *testing.T, r *challenge.Record, now time.Time) *challenge.Advance {
	t.Helper()
	return &challenge.Advance{
		ID: r.ID, Subject: r.Subject, Session: r.Session, Class: r.Class, Token: r.Token, Next: p.digest(t),
		Stage: r.Stage, Methods: r.Methods, Proofs: r.Proofs, Facts: r.Facts, ExpiresAt: now.Add(life),
	}
}

// into is step with another class.
func (p *probe) into(t *testing.T, r *challenge.Record, class challenge.Class, now time.Time) *challenge.Advance {
	t.Helper()
	a := p.step(t, r, now)
	a.Class = class
	return a
}

// after returns r as a leaves it.
func after(r *challenge.Record, a *challenge.Advance) *challenge.Record {
	out := stepped(*r, a)
	return &out
}

func (p *probe) advance(t *testing.T, why string, a *challenge.Advance, now time.Time, want bool) {
	t.Helper()
	if got, err := p.store.Advance(p.ctx, *a, now); err != nil || got != want {
		t.Fatalf("%s: Advance at %v = %v, %v, want %v", why, now, got, err, want)
	}
}

func (p *probe) consume(t *testing.T, why string, r *challenge.Record, refund []challenge.Receipt, now time.Time, want bool) {
	t.Helper()
	if got, err := p.store.Consume(p.ctx, r.ID, r.Token, refund, now); err != nil || got != want {
		t.Fatalf("%s: Consume at %v = %v, %v, want %v", why, now, got, err, want)
	}
}

func (p *probe) discard(t *testing.T, subject string, now time.Time) {
	t.Helper()
	if err := p.store.Discard(p.ctx, subject, now); err != nil {
		t.Fatalf("Discard: %v", err)
	}
}

var allClasses = []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp, challenge.Recovery}

// sessionOf is a session for the one class that has it.
func sessionOf(class challenge.Class) string {
	if class == challenge.StepUp {
		return "family-1"
	}
	return ""
}

func createThenFind(t *testing.T, p *probe) {
	for _, class := range allClasses {
		r := p.made(t, class, sessionOf(class), future)
		p.holds(t, "a new challenge", &r, future.Add(time.Minute))
	}
}

func roundTripsEveryField(t *testing.T, p *probe) {
	var r challenge.Record
	roundtrip.Fill(t, &r)
	r.Token, r.Subject, r.Class, r.Attempts = p.digest(t), p.subject, challenge.StepUp, 7
	r.CreatedAt = r.CreatedAt.In(future.Location()) // the instant counts, not how its zone writes it
	r.ExpiresAt = r.ExpiresAt.In(past.Location())
	r.HardExpiresAt = r.HardExpiresAt.In(future.Location())
	now := r.CreatedAt
	p.create(t, &r, now)
	p.holds(t, "Create", &r, now)
	res := p.spend(t, "a live challenge", &r, plenty, now, challenge.OutcomeSpent)
	r.Attempts++
	if at := roundtrip.Diff(res.Record, r); at != "" {
		t.Fatalf("%s differs: Spend answers %+v, want %+v", at, res.Record, r)
	}
	p.holds(t, "Spend", &r, now)

	var a challenge.Advance
	roundtrip.Fill(t, &a)
	a.ID, a.Subject, a.Session, a.Class, a.Token, a.Next = r.ID, r.Subject, r.Session, r.Class, r.Token, p.digest(t)
	a.ExpiresAt, a.ResetAttempts, a.Refund = r.HardExpiresAt.Add(-time.Second).In(past.Location()), false, nil
	p.advance(t, "a live challenge", &a, now, true)
	p.holds(t, "Advance", after(&r, &a), now)
}

func emptyFieldsRoundTrip(t *testing.T, p *probe) {
	r := p.build(t, challenge.SignIn, "", future)
	r.Methods, r.Proofs, r.Facts, r.Since = nil, nil, nil, ""
	p.create(t, &r, future)
	p.holds(t, "Create", &r, future)
	a := p.step(t, &r, future)
	p.advance(t, "a step that adds nothing", a, future, true)
	r = *after(&r, a)
	p.holds(t, "Advance", &r, future)
	res := p.spend(t, "a live challenge", &r, plenty, future, challenge.OutcomeSpent)
	r.Attempts++
	if at := roundtrip.Diff(res.Record, r); at != "" {
		t.Errorf("%s differs: Spend answers %+v, want %+v", at, res.Record, r)
	}
}

func createReplacesTheSlot(t *testing.T, p *probe) {
	for _, class := range allClasses {
		session := sessionOf(class)
		first := p.build(t, class, session, exact)
		first.Attempts = 3
		p.create(t, &first, exact)
		second := p.build(t, class, session, exact)
		second.Attempts = 2
		p.create(t, &second, exact)
		p.dead(t, "the challenge that was replaced", &first, exact)
		byID := second
		byID.ID = first.ID
		p.spend(t, "the id that was replaced, with the new digest", &byID, plenty, exact, challenge.OutcomeRefused)
		p.holds(t, "the challenge that replaced it", &second, exact)

		// An expired one holds the slot no longer than a live one does.
		later := exact.Add(life)
		third := p.made(t, class, session, later)
		p.dead(t, "the expired challenge that was replaced", &second, later)
		p.holds(t, "the challenge that replaced an expired one", &third, later)
	}
}

// createReplacesEveryColumn replaces a challenge with one that differs in every
// field its slot does not fix, and that one with one whose optional fields are
// empty. An upsert that forgets a column, or keeps the old value where the new
// one is empty, would let a token stand for the action, the stage or the proofs
// of the challenge before it (CWE-863).
func createReplacesEveryColumn(t *testing.T, p *probe) {
	for _, class := range allClasses {
		session := sessionOf(class)
		first := p.build(t, class, session, exact)
		first.Stage, first.Since, first.Attempts = "first", "since-first", 3
		first.Methods = []amr.Method{amr.PWD, amr.OTP}
		if class == challenge.StepUp {
			first.Action = "password.change"
		}
		p.create(t, &first, exact)

		later := exact.Add(time.Minute)
		second := p.build(t, class, session, later)
		second.Stage, second.Attempts = "second", 2
		p.create(t, &second, later)
		p.holds(t, "a challenge that replaced one with other values", &second, later)

		// A slice is empty in two forms and a store must take either over a value.
		for _, form := range emptyForms {
			p.create(t, &second, later)
			empty := p.build(t, class, session, later)
			empty.Stage, empty.Since = "", ""
			empty.Methods, empty.Proofs, empty.Facts = form.methods, form.proofs, form.facts
			p.create(t, &empty, later)
			p.holds(t, "a challenge with empty values that replaced one with values", &empty, later)
		}
	}
}

func createKeepsOtherSlots(t *testing.T, p *probe) {
	all := make([]challenge.Record, 0, len(allClasses)+3)
	for _, class := range allClasses {
		all = append(all, p.made(t, class, sessionOf(class), future))
	}
	all = append(all, p.made(t, challenge.StepUp, "family-2", future))
	p.subject = p.h.NewSubject(t)
	all = append(all, p.made(t, challenge.StepUp, "family-1", future), p.made(t, challenge.SignIn, "", future))
	for i := range all {
		p.holds(t, "another subject, class or session", &all[i], future)
	}
}

func findMatchesAnyDigest(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	unknown := []keyring.Digest{p.digest(t), p.digest(t), p.digest(t)}
	for at := range len(unknown) + 1 {
		handles := slices.Insert(slices.Clone(unknown), at, r.Token)
		got, err := p.store.Find(p.ctx, handles, future)
		if err != nil || roundtrip.Diff(got, r) != "" {
			t.Fatalf("a match at place %d of %d: Find = %+v, %v", at, len(handles), got, err)
		}
	}
	expired := p.build(t, challenge.StepUp, "family-1", future)
	expired.ExpiresAt = future.Add(-time.Second)
	p.create(t, &expired, future.Add(-time.Hour))
	for _, handles := range [][]keyring.Digest{{expired.Token, r.Token}, {r.Token, expired.Token}} {
		if got, err := p.store.Find(p.ctx, handles, future); err != nil || roundtrip.Diff(got, r) != "" {
			t.Fatalf("a live match beside an expired one: Find = %+v, %v", got, err)
		}
	}
}

func findRefusals(t *testing.T, p *probe) {
	old := p.made(t, challenge.SignIn, "", exact)
	r := p.made(t, challenge.SignIn, "", exact)
	for why, handles := range map[string][]keyring.Digest{
		"an unknown digest":        {p.digest(t)},
		"a digest cut by a byte":   {r.Token[:len(r.Token)-1]},
		"a digest a byte longer":   {append(bytes.Clone(r.Token), 0)},
		"a superseded digest":      {old.Token},
		"an empty digest":          {{}},
		"a nil digest":             {nil},
		"a nil list":               nil,
		"an empty list":            {},
		"two that match no record": {old.Token, p.digest(t)},
	} {
		p.gone(t, why, exact, handles...)
	}
	p.gone(t, "an expired challenge", exact.Add(life), r.Token)
	_, err := p.store.Find(p.ctx, []keyring.Digest{p.digest(t)}, exact)
	for _, sentinel := range sentinels[1:] {
		if errors.Is(err, sentinel) {
			t.Errorf("Find of an unknown digest: %v matches %v beside store.ErrNotFound", err, sentinel)
		}
	}
}

func findWritesNothing(t *testing.T, p *probe) {
	r := p.made(t, challenge.StepUp, "family-1", future)
	p.take(t, p.whole(), 1, future)
	for range 20 {
		p.holds(t, "a read", &r, future)
	}
	p.count(t, "a read", p.whole(), 1, future)
}

func digestsCompareAsBytes(t *testing.T, p *probe) {
	base := p.digest(t)
	base[len(base)-5] = 'a'
	upper := bytes.Clone(base)
	upper[len(base)-5] = 'A'
	records := make([]challenge.Record, 0, 4)
	for i, handle := range []keyring.Digest{base, upper, append(bytes.Clone(base), ' '), append(bytes.Clone(base), 0)} {
		r := p.build(t, challenge.StepUp, "family-"+string(rune('a'+i)), future)
		r.Token = handle
		p.create(t, &r, future)
		records = append(records, r)
	}
	for i := range records {
		p.holds(t, "digests that differ in case or by a trailing byte", &records[i], future)
		crossed := records[i]
		crossed.Token = records[(i+1)%len(records)].Token
		p.spend(t, "the digest of another challenge", &crossed, plenty, future, challenge.OutcomeRefused)
		p.advance(t, "the digest of another challenge", p.step(t, &crossed, future), future, false)
		p.consume(t, "the digest of another challenge", &crossed, nil, future, false)
	}
}

// spellings are strings that a collation takes for one another.
func spellings(prefix string) []string {
	return []string{prefix + "a", prefix + "A", prefix + "a ", prefix + " a", prefix + "\u00e9", prefix + "e\u0301", prefix}
}

func sessionsCompareAsBytes(t *testing.T, p *probe) {
	all := spellings("family-")
	records := make([]challenge.Record, 0, len(all))
	for i, session := range all {
		records = append(records, p.made(t, challenge.StepUp, session, future))
		p.take(t, p.session(session), i+1, future)
	}
	for i, session := range all {
		p.holds(t, "a session in another spelling", &records[i], future)
		p.count(t, "a session in another spelling", p.session(session), i+1, future)
	}
}

func subjectsCompareAsBytes(t *testing.T, p *probe) {
	all := spellings(p.subject)
	records := make([]challenge.Record, 0, len(all))
	for i, subject := range all {
		p.subject = subject
		records = append(records, p.made(t, challenge.SignIn, "", future))
		p.take(t, p.whole(), i+1, future)
	}
	for i := range records {
		p.holds(t, "a subject in another spelling", &records[i], future)
		p.subject = records[i].Subject
		p.count(t, "a subject in another spelling", p.whole(), i+1, future)
	}
	for i := range records {
		p.discard(t, records[i].Subject, future)
		p.gone(t, "the subject that was discarded", future, records[i].Token)
		for j := i + 1; j < len(records); j++ {
			p.holds(t, "a subject in another spelling than the discarded one", &records[j], future)
		}
	}
}

func expiryBoundary(t *testing.T, p *probe) {
	for _, tc := range []struct {
		after time.Duration
		live  bool
	}{{-tick, true}, {0, false}, {tick, false}} {
		now := exact.Add(life + tc.after)
		why := "at the instant " + tc.after.String() + " from its expiry"
		r := p.made(t, challenge.SignIn, "", exact)
		if tc.live {
			p.holds(t, why, &r, now)
			p.spend(t, why, &r, plenty, now, challenge.OutcomeSpent)
			a := p.step(t, &r, exact)
			p.advance(t, why, a, now, true)
			next := after(&r, a)
			p.consume(t, why, next, nil, now, true)
			continue
		}
		p.gone(t, why, now, r.Token)
		p.spend(t, why, &r, plenty, now, challenge.OutcomeRefused)
		p.advance(t, why, p.step(t, &r, now), now, false)
		p.consume(t, why, &r, nil, now, false)
		p.holds(t, "a refused call must change nothing", &r, exact)
	}
}

func instantsDecide(t *testing.T, p *probe) {
	for _, base := range []time.Time{past, future} {
		p.subject = p.h.NewSubject(t)
		r := p.made(t, challenge.SignIn, "", base)
		now := base.Add(time.Minute)
		p.holds(t, "a live challenge", &r, now)
		p.spend(t, "a live challenge", &r, plenty, now, challenge.OutcomeSpent)
		r.Attempts++
		a := p.step(t, &r, now)
		p.advance(t, "a live challenge", a, now, true)
		r = *after(&r, a)
		p.holds(t, "a live challenge after a step", &r, now)
		p.gone(t, "an expired challenge", now.Add(life+tick), r.Token)
		p.consume(t, "a live challenge", &r, nil, now, true)

		res := p.charge(t, "a fresh counter", base, challenge.OutcomeSpent, charge(p.whole(), 1))
		if !same(res.Receipts[0].WindowEnds, base.Add(window)) {
			t.Fatalf("a window that begins at %v ends at %v", base, res.Receipts[0].WindowEnds)
		}
		full := p.charge(t, "a full counter", base.Add(window-time.Second), challenge.OutcomeLocked, charge(p.whole(), 1))
		if !same(full.RetryAt, base.Add(window)) {
			t.Fatalf("RetryAt %v, want %v", full.RetryAt, base.Add(window))
		}
		p.refund(t, res.Receipts, now)
		p.charge(t, "a counter that got its place back", now, challenge.OutcomeSpent, charge(p.whole(), 1))
		p.charge(t, "a window that has ended", base.Add(window+time.Second), challenge.OutcomeSpent, charge(p.whole(), 1))
	}
}

func spendTakesFromEverything(t *testing.T, p *probe) {
	r := p.build(t, challenge.StepUp, "family-1", future)
	r.Attempts = 1
	p.create(t, &r, future)
	charges := []challenge.Charge{
		{Counter: p.session("family-1"), Limit: 3, Window: window},
		{Counter: p.whole(), Limit: 5, Window: 2 * window},
	}
	for i := range 2 {
		now := future.Add(time.Duration(i) * time.Minute)
		res := p.spend(t, "a live challenge", &r, 4, now, challenge.OutcomeSpent, charges...)
		r.Attempts++
		if at := roundtrip.Diff(res.Record, r); at != "" {
			t.Fatalf("%s differs: Spend answers %+v, want the record as it stands after: %+v", at, res.Record, r)
		}
		p.holds(t, "a spend", &r, now)
		for j, receipt := range res.Receipts {
			if want := future.Add(charges[j].Window); !same(receipt.WindowEnds, want) {
				t.Errorf("receipt %d names the window that ends at %v, want %v", j, receipt.WindowEnds, want)
			}
		}
	}
	for _, c := range charges {
		p.count(t, "a spend", c.Counter, 2, future.Add(time.Minute))
	}
}

func spendRefusedChangesNothing(t *testing.T, p *probe) {
	r := p.made(t, challenge.StepUp, "family-1", exact)
	otherID, otherDigest := r, r
	otherID.ID = p.build(t, challenge.StepUp, "", exact).ID
	otherDigest.Token = p.digest(t)
	charges := []challenge.Charge{charge(p.session("family-1"), 3), charge(p.whole(), 5)}
	p.spend(t, "another id with the right digest", &otherID, plenty, exact, challenge.OutcomeRefused, charges...)
	p.spend(t, "another digest with the right id", &otherDigest, plenty, exact, challenge.OutcomeRefused, charges...)
	p.spend(t, "an expired challenge", &r, plenty, exact.Add(life), challenge.OutcomeRefused, charges...)
	p.holds(t, "refused spends", &r, exact)
	for _, c := range charges {
		p.count(t, "refused spends", c.Counter, 0, exact)
	}
}

func spendExhausted(t *testing.T, p *probe) {
	for i, limit := range []int{1, 10} {
		session := []string{"family-1", "family-2"}[i]
		r := p.made(t, challenge.StepUp, session, future)
		c := charge(p.session(session), plenty)
		for range limit {
			p.spend(t, "a place is left", &r, limit, future, challenge.OutcomeSpent, c)
			r.Attempts++
		}
		p.spend(t, "no place is left", &r, limit, future, challenge.OutcomeExhausted, c)
		p.holds(t, "an exhausted spend", &r, future)
		p.count(t, "an exhausted spend", c.Counter, limit, future)
		p.spend(t, "a higher limit", &r, limit+1, future, challenge.OutcomeSpent, c)
	}
}

// lockRow fills some of two counters and leaves the other free, each in a window
// of its own.
type lockRow struct {
	name          string
	first, second lockedCounter
	want          time.Duration // from the start to RetryAt
}

type lockedCounter struct {
	full bool
	ends time.Duration
}

var lockRows = []lockRow{
	{"the first is full", lockedCounter{true, 5 * time.Minute}, lockedCounter{false, 9 * time.Minute}, 5 * time.Minute},
	{"the second is full", lockedCounter{false, 9 * time.Minute}, lockedCounter{true, 5 * time.Minute}, 5 * time.Minute},
	{"both are full, the first for longer", lockedCounter{true, 9 * time.Minute}, lockedCounter{true, 5 * time.Minute}, 9 * time.Minute},
	{"both are full, the second for longer", lockedCounter{true, 5 * time.Minute}, lockedCounter{true, 9 * time.Minute}, 9 * time.Minute},
}

// lockedPair prepares a row over new counters: 3 of 3 places taken, or 1.
func (p *probe) lockedPair(t *testing.T, row *lockRow) []challenge.Charge {
	t.Helper()
	p.subject = p.h.NewSubject(t)
	charges := []challenge.Charge{
		{Counter: p.session("family-1"), Limit: 3, Window: row.first.ends},
		{Counter: p.whole(), Limit: 3, Window: row.second.ends},
	}
	for i, c := range []lockedCounter{row.first, row.second} {
		n := 1
		if c.full {
			n = 3
		}
		for range n {
			p.charge(t, "a fixture", future, challenge.OutcomeSpent, charges[i])
		}
	}
	return charges
}

func (p *probe) lockedAsBefore(t *testing.T, row *lockRow, charges []challenge.Charge) {
	t.Helper()
	for i, c := range []lockedCounter{row.first, row.second} {
		want := 1
		if c.full {
			want = 3
		}
		p.count(t, row.name+": a locked call took something", charges[i].Counter, want, future.Add(time.Minute))
	}
}

func spendLockedChangesNothing(t *testing.T, p *probe) {
	for i := range lockRows {
		row := &lockRows[i]
		charges := p.lockedPair(t, row)
		r := p.made(t, challenge.StepUp, "family-1", future)
		res := p.spend(t, row.name, &r, plenty, future.Add(time.Minute), challenge.OutcomeLocked, charges...)
		if want := future.Add(row.want); !same(res.RetryAt, want) {
			t.Errorf("%s: RetryAt %v, want the latest end of the full windows, %v", row.name, res.RetryAt, want)
		}
		p.holds(t, row.name, &r, future.Add(time.Minute))
		p.lockedAsBefore(t, row, charges)
	}
}

func spendDeadIsNeverLocked(t *testing.T, p *probe) {
	c := charge(p.whole(), 2)
	p.take(t, c.Counter, 2, exact)
	r := p.build(t, challenge.StepUp, "family-1", exact)
	r.Attempts = 4
	p.create(t, &r, exact)
	otherID, otherDigest := r, r
	otherID.ID = p.build(t, challenge.StepUp, "", exact).ID
	otherDigest.Token = p.digest(t)
	p.spend(t, "an unknown id beside a full counter", &otherID, plenty, exact, challenge.OutcomeRefused, c)
	p.spend(t, "a dead digest beside a full counter", &otherDigest, plenty, exact, challenge.OutcomeRefused, c)
	p.spend(t, "an expired challenge beside a full counter", &r, plenty, exact.Add(life), challenge.OutcomeRefused, c)
	p.spend(t, "an exhausted challenge beside a full counter", &r, 4, exact, challenge.OutcomeExhausted, c)
	p.spend(t, "a good challenge beside a full counter", &r, 5, exact, challenge.OutcomeLocked, c)
}

// secondChallengeKeepsTheCount is the budget of a subject over all its
// challenges, those that are gone included.
func secondChallengeKeepsTheCount(t *testing.T, p *probe) {
	c := charge(p.whole(), 5)
	taken := 0
	spend := func(why string, r *challenge.Record) {
		t.Helper()
		p.spend(t, why, r, plenty, future, challenge.OutcomeSpent, c)
		taken++
		p.count(t, why, c.Counter, taken, future)
	}
	r := p.made(t, challenge.StepUp, "family-1", future)
	spend("the first challenge", &r)
	r = p.made(t, challenge.StepUp, "family-1", future)
	p.count(t, "after it was replaced", c.Counter, taken, future)
	spend("the one that replaced it", &r)
	a := p.step(t, &r, future)
	a.ResetAttempts = true
	p.advance(t, "a step", a, future, true)
	p.count(t, "after a step", c.Counter, taken, future)
	r = *after(&r, a)
	spend("after a step", &r)
	p.consume(t, "a live challenge", &r, nil, future, true)
	p.count(t, "after it was consumed", c.Counter, taken, future)
	r = p.made(t, challenge.StepUp, "family-1", future)
	spend("a new one", &r)
	p.discard(t, p.subject, future)
	p.count(t, "after it was discarded", c.Counter, taken, future)
	r = p.made(t, challenge.StepUp, "family-2", future)
	spend("one of another session", &r)
	r = p.made(t, challenge.StepUp, "family-3", future)
	p.spend(t, "a sixth attempt", &r, plenty, future, challenge.OutcomeLocked, c)
}

func chargeAllOrNothing(t *testing.T, p *probe) {
	for i := range lockRows {
		row := &lockRows[i]
		charges := p.lockedPair(t, row)
		p.charge(t, row.name, future.Add(time.Minute), challenge.OutcomeLocked, charges...)
		p.lockedAsBefore(t, row, charges)
	}
}

func chargeAnswersItsReceipts(t *testing.T, p *probe) {
	open, fresh := p.whole(), p.session("family-1")
	p.take(t, open, 2, future)
	now := future.Add(time.Minute)
	for _, charges := range [][]challenge.Charge{
		{charge(fresh, 9), charge(open, 9)},
		{charge(open, 9), charge(fresh, 9)},
	} {
		res := p.charge(t, "two counters with places", now, challenge.OutcomeSpent, charges...)
		for i, receipt := range res.Receipts {
			want := now.Add(window)
			if charges[i].Counter == open {
				want = future.Add(window)
			}
			if !same(receipt.WindowEnds, want) {
				t.Errorf("the receipt of %+v names the window that ends at %v, want %v", receipt.Counter, receipt.WindowEnds, want)
			}
		}
		p.count(t, "a charge", open, 3, now)
		p.count(t, "a charge", fresh, 1, now)
		p.refund(t, res.Receipts, now)
		p.count(t, "its receipts given back", open, 2, now)
		p.count(t, "its receipts given back", fresh, 0, now)
	}
}

func chargeLockedNamesTheLatest(t *testing.T, p *probe) {
	for i := range lockRows {
		row := &lockRows[i]
		charges := p.lockedPair(t, row)
		res := p.charge(t, row.name, future.Add(time.Minute), challenge.OutcomeLocked, charges...)
		if want := future.Add(row.want); !same(res.RetryAt, want) {
			t.Errorf("%s: RetryAt %v, want the latest end of the full windows, %v", row.name, res.RetryAt, want)
		}
	}
}

func chargeLimitBoundary(t *testing.T, p *probe) {
	for i, limit := range []int{1, 2, 100} {
		c := p.session([]string{"family-1", "family-2", "family-3"}[i])
		p.allows(t, "a fresh counter", c, limit, limit, future)
	}
}

func windowBoundary(t *testing.T, p *probe) {
	ends := exact.Add(window)
	for i, late := range []time.Duration{0, tick, time.Hour} { // from the end of the window
		c := p.session([]string{"family-1", "family-2", "family-3"}[i])
		p.take(t, c, 1, exact)
		res := p.charge(t, "a later attempt", exact.Add(window/2), challenge.OutcomeSpent, charge(c, 2))
		if !same(res.Receipts[0].WindowEnds, ends) {
			t.Fatalf("a later attempt moved the end of the window to %v, want %v", res.Receipts[0].WindowEnds, ends)
		}
		full := p.charge(t, "1 µs before the end", ends.Add(-tick), challenge.OutcomeLocked, charge(c, 2))
		if !same(full.RetryAt, ends) {
			t.Fatalf("RetryAt %v, want %v", full.RetryAt, ends)
		}
		now := ends.Add(late)
		res = p.charge(t, "the window has ended", now, challenge.OutcomeSpent, charge(c, 2))
		if !same(res.Receipts[0].WindowEnds, now.Add(window)) {
			t.Fatalf("the next window ends at %v, want %v", res.Receipts[0].WindowEnds, now.Add(window))
		}
		p.count(t, "the first attempt of the next window", c, 1, now)
	}
}

func earlierNowCounts(t *testing.T, p *probe) {
	c := p.whole()
	p.take(t, c, 1, future)
	for _, back := range []time.Duration{tick, time.Hour} {
		res := p.charge(t, "an instant before the window began", future.Add(-back), challenge.OutcomeSpent, charge(c, plenty))
		if !same(res.Receipts[0].WindowEnds, future.Add(window)) {
			t.Fatalf("an earlier instant moved the end of the window to %v, want %v", res.Receipts[0].WindowEnds, future.Add(window))
		}
	}
	p.count(t, "two attempts of an earlier instant", c, 3, future)
}

func countersAreSeparate(t *testing.T, p *probe) {
	otherSubject := p.whole()
	otherSubject.Subject = p.h.NewSubject(t)
	counters := []challenge.Counter{
		p.whole(), p.session("family-1"), p.session("family-2"), otherSubject,
		{Subject: p.subject, Class: challenge.SignIn}, {Subject: p.subject, Class: challenge.FederatedSignIn}, {Subject: p.subject, Class: challenge.Recovery},
	}
	for i, c := range counters {
		p.take(t, c, i+1, future)
	}
	for i, c := range counters {
		p.count(t, "another subject, class or session", c, i+1, future)
	}
}

func refundGivesBack(t *testing.T, p *probe) {
	c, other := p.whole(), p.session("family-1")
	receipts := p.take(t, c, 3, future)
	others := p.take(t, other, 2, future)
	p.refund(t, []challenge.Receipt{receipts[0], others[0], receipts[1]}, future.Add(time.Minute))
	p.count(t, "two receipts", c, 1, future)
	p.count(t, "one receipt", other, 1, future)
	p.refund(t, nil, future)
	p.count(t, "no receipt", c, 1, future)
}

func refundOnlyItsWindow(t *testing.T, p *probe) {
	c := p.whole()
	old := p.take(t, c, 2, exact)
	now := exact.Add(window)
	p.take(t, c, 2, now)
	p.refund(t, old, now)
	p.count(t, "receipts of the window before", c, 2, now)
	unknown := p.session("family-9")
	p.refund(t, []challenge.Receipt{{Counter: unknown, WindowEnds: now.Add(window)}}, now)
	p.allows(t, "a receipt of a counter nobody charged", unknown, 2, 2, now)
}

func refundNeverBelowZero(t *testing.T, p *probe) {
	c := p.whole()
	receipts := p.take(t, c, 1, future)
	p.refund(t, slices.Concat(receipts, receipts), future)
	p.refund(t, receipts, future)
	p.allows(t, "one receipt given back three times", c, 2, 2, future)
}

// carriers are the two calls that carry a refund, each over a new challenge.
func (p *probe) carriers(t *testing.T, now time.Time) map[string]func(refund []challenge.Receipt) {
	t.Helper()
	return map[string]func([]challenge.Receipt){
		"Advance": func(refund []challenge.Receipt) {
			t.Helper()
			r := p.made(t, challenge.SignIn, "", now)
			a := p.step(t, &r, now)
			a.Refund = refund
			p.advance(t, "a receipt never refuses a step", a, now, true)
			p.holds(t, "the step", after(&r, a), now)
		},
		"Consume": func(refund []challenge.Receipt) {
			t.Helper()
			r := p.made(t, challenge.SignIn, "", now)
			p.consume(t, "a receipt never refuses a completion", &r, refund, now, true)
			p.gone(t, "the completion", now, r.Token)
		},
	}
}

func carriedRefundOnlyItsWindow(t *testing.T, p *probe) {
	now := exact.Add(window)
	for name, carry := range p.carriers(t, now) {
		c, good, unknown := p.session(name), p.session(name+" good"), p.session(name+" unknown")
		old := p.take(t, c, 1, exact)
		p.take(t, c, 2, now)
		receipts := p.take(t, good, 3, now)
		carry([]challenge.Receipt{old[0], {Counter: unknown, WindowEnds: now.Add(window)}, receipts[0]})
		p.count(t, name+" with a receipt of the window before", c, 2, now)
		p.count(t, name+" with a good receipt beside it", good, 2, now)
		p.allows(t, name+" with a receipt of a counter nobody charged", unknown, 2, 2, now)
	}
}

func carriedRefundNeverBelowZero(t *testing.T, p *probe) {
	for name, carry := range p.carriers(t, future) {
		c := p.session(name)
		receipts := p.take(t, c, 1, future)
		carry(slices.Concat(receipts, receipts))
		carry(receipts)
		p.allows(t, name+" with one receipt given back three times", c, 2, 2, future)
	}
}

func advanceWritesTheWholeStep(t *testing.T, p *probe) {
	r := p.build(t, challenge.StepUp, "family-1", future)
	r.Attempts = 3
	p.create(t, &r, future)
	receipts := p.take(t, p.whole(), 2, future)
	now := future.Add(time.Minute)
	a := &challenge.Advance{
		ID: r.ID, Subject: r.Subject, Session: r.Session, Class: r.Class, Token: r.Token, Next: p.digest(t),
		Stage: "enrolled", Methods: []amr.Method{amr.PWD, amr.HWK, amr.MFA},
		Proofs:    []amr.Proof{r.Proofs[0], {Kind: amr.PasskeyInput, ID: roundtrip.Bytes(t, 16)}},
		Facts:     []byte("other facts"),
		ExpiresAt: now.Add(life + time.Second), ResetAttempts: true, Refund: receipts[:1],
	}
	p.advance(t, "a live challenge", a, now, true)
	p.holds(t, "a step", after(&r, a), now)
	p.count(t, "a step that carries one receipt", p.whole(), 1, now)

	signIn := p.made(t, challenge.SignIn, "", future)
	moved := p.into(t, &signIn, challenge.Recovery, now)
	p.advance(t, "a move to another class", moved, now, true)
	p.holds(t, "a move to another class", after(&signIn, moved), now)
}

// advanceWritesEmptyValues requires a step to write empty values over values: a
// digest of a secret the application cleared must not stay.
func advanceWritesEmptyValues(t *testing.T, p *probe) {
	for _, form := range emptyForms {
		r := p.build(t, challenge.SignIn, "", future)
		r.Stage = "mailed"
		p.create(t, &r, future)
		a := p.step(t, &r, future)
		a.Stage, a.Methods, a.Proofs, a.Facts = "", form.methods, form.proofs, form.facts
		p.advance(t, "a live challenge", a, future, true)
		p.holds(t, "a step that clears what it may", after(&r, a), future)
	}
}

// emptyForms are the slices of a record with nothing in them, absent and present.
var emptyForms = []struct {
	methods []amr.Method
	proofs  []amr.Proof
	facts   []byte
}{{}, {[]amr.Method{}, []amr.Proof{}, []byte{}}}

func advanceRefusals(t *testing.T, p *probe) {
	other := p.made(t, challenge.Recovery, "", exact)
	r := p.build(t, challenge.SignIn, "", exact)
	r.Attempts = 2
	p.create(t, &r, exact)
	receipts := p.take(t, p.whole(), 2, exact)
	good := p.into(t, &r, challenge.Recovery, exact)
	good.Refund, good.ResetAttempts = receipts, true
	for why, edit := range map[string]func(a *challenge.Advance) time.Time{
		"another id":          func(a *challenge.Advance) time.Time { a.ID = p.build(t, challenge.SignIn, "", exact).ID; return exact },
		"another digest":      func(a *challenge.Advance) time.Time { a.Token = p.digest(t); return exact },
		"an expired one":      func(*challenge.Advance) time.Time { return exact.Add(life) },
		"past the hard limit": func(a *challenge.Advance) time.Time { a.ExpiresAt = exact.Add(hard + time.Second); return exact },
	} {
		a := *good
		now := edit(&a)
		p.advance(t, why, &a, now, false)
		p.gone(t, why, exact, a.Next)
		p.holds(t, why+": the challenge", &r, exact)
		p.holds(t, why+": the one in the slot it was to move to", &other, exact)
		p.count(t, why, p.whole(), 2, exact)
	}
	p.advance(t, "none of these", good, exact, true)
}

func advanceOfAnotherSubjectRefused(t *testing.T, p *probe) {
	names := append(spellings(p.subject), p.h.NewSubject(t))
	others := make([]owner, len(names))
	for i, subject := range names {
		others[i] = owner{subject, "family-1"}
	}
	p.refusesOthers(t, others[0], others[1:], owner{p.h.NewSubject(t), "family-1"})
}

func advanceOfAnotherSessionRefused(t *testing.T, p *probe) {
	names := append(spellings("family-"), "")
	others := make([]owner, len(names))
	for i, session := range names {
		others[i] = owner{p.subject, session}
	}
	p.refusesOthers(t, others[0], others[1:], owner{p.subject, "a family without a challenge"})
}

// owner is what an Advance names beside the challenge it moves.
type owner struct{ subject, session string }

// refusesOthers requires an Advance that has the id and the digest of a challenge
// of mine, and names one of others or stranger as its owner, to be answered as one
// with an id nobody has: false, and nothing is written, deleted or given back.
// Each of others has a challenge in both slots such an Advance points at, stranger
// has none.
func (p *probe) refusesOthers(t *testing.T, mine owner, others []owner, stranger owner) {
	t.Helper()
	classes := []challenge.Class{challenge.StepUp, challenge.Recovery} // stay in the class, move to another
	of := func(o owner, class challenge.Class, attempts int) challenge.Record {
		r := p.build(t, class, o.session, exact)
		r.Subject, r.Attempts = o.subject, attempts
		p.create(t, &r, exact)
		return r
	}
	r, inMyWay := of(mine, challenge.StepUp, 2), of(mine, challenge.Recovery, 1)
	kept := make(map[owner][]challenge.Record, len(others))
	for _, o := range others {
		for _, class := range classes {
			kept[o] = append(kept[o], of(o, class, 1))
		}
	}
	receipts := p.take(t, p.whole(), 2, exact)
	try := func(why string, a *challenge.Advance, named []challenge.Record) {
		t.Helper()
		a.Next = p.digest(t)
		p.advance(t, why, a, exact, false)
		p.gone(t, why+": the digest it was to have", exact, a.Next)
		p.holds(t, why+": the challenge", &r, exact)
		p.holds(t, why+": the other one of its owner", &inMyWay, exact)
		for i := range named {
			p.holds(t, why+": one of the owner it names", &named[i], exact)
		}
		p.count(t, why, p.whole(), 2, exact)
	}
	var good *challenge.Advance
	for _, class := range classes {
		good = p.into(t, &r, class, exact)
		good.Refund, good.ResetAttempts = receipts, true
		unknown := *good
		unknown.ID = p.build(t, challenge.StepUp, "", exact).ID
		try("an id nobody has, into "+class.String(), &unknown, nil)
		for _, o := range append(slices.Clone(others), stranger) {
			a := *good
			a.Subject, a.Session = o.subject, o.session
			try(fmt.Sprintf("a challenge of %q, named as one of %q, into %v", mine, o, class), &a, kept[o])
		}
	}
	p.advance(t, "the owner of the challenge", good, exact, true)
	p.holds(t, "the owner of the challenge", after(&r, good), exact)
	p.gone(t, "the one it replaced", exact, inMyWay.Token)
	for _, records := range kept {
		for i := range records {
			p.holds(t, "another owner", &records[i], exact)
		}
	}
}

func advanceHardLimitBoundary(t *testing.T, p *probe) {
	for _, tc := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {tick, false}, {-tick, true}} {
		r := p.made(t, challenge.SignIn, "", exact)
		a := p.step(t, &r, exact)
		a.ExpiresAt = r.HardExpiresAt.Add(tc.after)
		p.advance(t, "a life that ends "+tc.after.String()+" from the hard limit", a, exact, tc.want)
	}
}

func advanceKeepsOrResetsAttempts(t *testing.T, p *probe) {
	for _, reset := range []bool{false, true} {
		r := p.build(t, challenge.SignIn, "", future)
		r.Attempts = 3
		p.create(t, &r, future)
		a := p.step(t, &r, future)
		a.ResetAttempts = reset
		p.advance(t, "a live challenge", a, future, true)
		p.holds(t, "a step", after(&r, a), future)
	}
}

func advanceMovesTheSlot(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	a := p.into(t, &r, challenge.Recovery, future)
	p.advance(t, "a live challenge", a, future, true)
	moved := after(&r, a)
	fresh := p.made(t, challenge.SignIn, "", future)
	p.holds(t, "the slot it left is free, so it stays", moved, future)
	p.holds(t, "the slot it left", &fresh, future)
	newer := p.made(t, challenge.Recovery, "", future)
	p.dead(t, "the slot it moved to holds it, so it is replaced", moved, future)
	p.holds(t, "the slot it moved to", &newer, future)
	p.holds(t, "the slot it left", &fresh, future)
}

func advanceReplacesTheNewSlot(t *testing.T, p *probe) {
	otherSubject := p.h.NewSubject(t)
	mine := p.subject
	older := p.made(t, challenge.Recovery, "", future)
	p.subject = otherSubject
	kept := append(make([]challenge.Record, 0, 4), p.made(t, challenge.Recovery, "", future), p.made(t, challenge.SignIn, "", future))
	p.subject = mine
	kept = append(kept, p.made(t, challenge.StepUp, "family-1", future), p.made(t, challenge.StepUp, "family-2", future))
	r := p.made(t, challenge.SignIn, "", future)
	a := p.into(t, &r, challenge.Recovery, future)
	p.advance(t, "a live challenge", a, future, true)
	p.holds(t, "the challenge that moved", after(&r, a), future)
	p.dead(t, "the one it replaced", &older, future)
	for i := range kept {
		p.holds(t, "another subject, class or session", &kept[i], future)
	}
	// A step that stays in its slot replaces nothing either.
	b := p.step(t, &kept[2], future)
	p.advance(t, "a step in its own slot", b, future, true)
	p.holds(t, "a step in its own slot", after(&kept[2], b), future)
	p.holds(t, "another session", &kept[3], future)
}

func advancedDigestIsDead(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	a := p.step(t, &r, future)
	p.advance(t, "a live challenge", a, future, true)
	p.dead(t, "the digest before the step", &r, future)
	p.holds(t, "the digest after the step", after(&r, a), future)
}

func consumeOnce(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	receipts := p.take(t, p.whole(), 3, future)
	p.consume(t, "a live challenge", &r, receipts[:1], future, true)
	p.count(t, "a completion that carries one receipt", p.whole(), 2, future)
	p.dead(t, "a consumed challenge", &r, future)
	p.consume(t, "a consumed challenge", &r, receipts[1:2], future, false)
	p.count(t, "a refused completion", p.whole(), 2, future)
}

func consumeRefusals(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", exact)
	receipts := p.take(t, p.whole(), 2, exact)
	otherID, otherDigest := r, r
	otherID.ID = p.build(t, challenge.SignIn, "", exact).ID
	otherDigest.Token = p.digest(t)
	p.consume(t, "another id", &otherID, receipts, exact, false)
	p.consume(t, "another digest", &otherDigest, receipts, exact, false)
	p.consume(t, "an expired challenge", &r, receipts, exact.Add(life), false)
	p.holds(t, "refused completions", &r, exact)
	p.count(t, "refused completions", p.whole(), 2, exact)
}

func discardEndsEveryClass(t *testing.T, p *probe) {
	all := append(make([]challenge.Record, 0, len(allClasses)+1), p.made(t, challenge.StepUp, "family-2", future))
	for _, class := range allClasses {
		all = append(all, p.made(t, class, sessionOf(class), future))
	}
	p.discard(t, p.subject, future)
	for i := range all {
		p.dead(t, "a discarded challenge of class "+all[i].Class.String(), &all[i], future)
	}
	p.discard(t, p.subject, future) // nothing is left, and that is no error
}

func discardKeepsOthers(t *testing.T, p *probe) {
	p.made(t, challenge.SignIn, "", future)
	p.take(t, p.whole(), 2, future)
	p.take(t, p.session("family-1"), 1, future)
	mine, whole, session := p.subject, p.whole(), p.session("family-1")
	p.subject = p.h.NewSubject(t)
	kept := p.made(t, challenge.SignIn, "", future)
	p.discard(t, mine, future)
	p.holds(t, "another subject", &kept, future)
	p.count(t, "a counter of the subject", whole, 2, future)
	p.count(t, "a counter of a session", session, 1, future)
}

// plain requires err to be an error that answers no question about the data.
func plain(t *testing.T, why string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: no error", why)
	}
	for _, sentinel := range sentinels {
		if errors.Is(err, sentinel) {
			t.Errorf("%s: %v matches %v, want a plain error", why, err, sentinel)
		}
	}
}

func zeroNowRefused(t *testing.T, p *probe) {
	var zero time.Time
	fresh := p.build(t, challenge.FederatedSignIn, "", future)
	r := p.made(t, challenge.SignIn, "", future)
	expired := p.build(t, challenge.Recovery, "", future)
	expired.ExpiresAt = future.Add(-time.Second)
	p.create(t, &expired, future.Add(-time.Hour))
	full := charge(p.whole(), 2)
	receipts := p.take(t, full.Counter, 2, future)

	plain(t, "Create at the zero instant", p.store.Create(p.ctx, cloneRecord(&fresh), zero))
	for _, handle := range []keyring.Digest{r.Token, expired.Token} {
		_, err := p.store.Find(p.ctx, []keyring.Digest{handle}, zero)
		plain(t, "Find at the zero instant", err)
	}
	for _, of := range []*challenge.Record{&r, &expired} {
		_, err := p.store.Spend(p.ctx, challenge.SpendRequest{ID: of.ID, Token: of.Token, PerChallenge: plenty}, zero)
		plain(t, "Spend at the zero instant", err)
		_, err = p.store.Advance(p.ctx, *p.step(t, of, future), zero)
		plain(t, "Advance at the zero instant", err)
		_, err = p.store.Consume(p.ctx, of.ID, of.Token, nil, zero)
		plain(t, "Consume at the zero instant", err)
	}
	_, err := p.store.Charge(p.ctx, []challenge.Charge{full}, zero)
	plain(t, "Charge at the zero instant", err)
	plain(t, "Refund at the zero instant", p.store.Refund(p.ctx, receipts, zero))
	plain(t, "Discard at the zero instant", p.store.Discard(p.ctx, p.subject, zero))

	p.gone(t, "the refused Create", future, fresh.Token)
	p.holds(t, "the refused calls", &r, future)
	p.holds(t, "the refused calls", &expired, future.Add(-time.Minute))
	p.count(t, "the refused calls", full.Counter, 2, future)

	p.create(t, &fresh, future)
	p.spend(t, "a real instant", &r, plenty, future, challenge.OutcomeSpent)
	a := p.step(t, &r, future)
	p.advance(t, "a real instant", a, future, true)
	p.consume(t, "a real instant", after(&r, a), nil, future, true)
	p.refund(t, receipts, future)
	p.charge(t, "a real instant", future, challenge.OutcomeSpent, full)
	p.discard(t, p.subject, future)
	p.gone(t, "a real instant", future, fresh.Token)
}

func subjectOutsideTheRule(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	for why, subject := range map[string]string{
		"an empty subject": "", "a subject of 256 bytes": strings.Repeat("s", 256),
		"a subject that is not UTF-8": "a\xff", "a subject with a NUL byte": "a\x00b",
	} {
		c := challenge.Counter{Subject: subject, Class: challenge.StepUp}
		receipts := []challenge.Receipt{{Counter: c, WindowEnds: future.Add(window)}}
		bad := p.build(t, challenge.SignIn, "", future)
		bad.Subject = subject
		plain(t, "Create of "+why, p.store.Create(p.ctx, bad, future))
		plain(t, "Discard of "+why, p.store.Discard(p.ctx, subject, future))
		_, err := p.store.Charge(p.ctx, []challenge.Charge{charge(c, 1)}, future)
		plain(t, "Charge of "+why, err)
		plain(t, "Refund of "+why, p.store.Refund(p.ctx, receipts, future))
		_, err = p.store.Spend(p.ctx, challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: plenty, Charges: []challenge.Charge{charge(c, 1)}}, future)
		plain(t, "Spend that charges "+why, err)
		_, err = p.store.Consume(p.ctx, r.ID, r.Token, receipts, future)
		plain(t, "Consume with a receipt of "+why, err)
		a := p.step(t, &r, future)
		a.Refund = receipts
		_, err = p.store.Advance(p.ctx, *a, future)
		plain(t, "Advance with a receipt of "+why, err)
		a = p.step(t, &r, future)
		a.Subject = subject
		_, err = p.store.Advance(p.ctx, *a, future)
		plain(t, "Advance of "+why, err)
		p.holds(t, "the refused calls", &r, future)
	}
}

// sizeFloors stores the longest values the contract names, each beside one that
// differs in its last byte: a column that cuts either gives the same twice.
func sizeFloors(t *testing.T, p *probe) {
	long := ringNamed(t, strings.Repeat("k", 32)) // the longest key id
	first, second := p.build(t, challenge.StepUp, "", future), p.build(t, challenge.StepUp, "", future)
	first.Token = digestOf(t, long)
	second.Token = bytes.Clone(first.Token)
	second.Token[len(second.Token)-1] ^= 1
	for i, r := range []*challenge.Record{&first, &second} {
		last := string(rune('a' + i))
		r.Facts = append(bytes.Repeat([]byte{0xfe}, 2<<10-1), last...)
		r.Action = strings.Repeat("a", 127) + last
		r.Stage = strings.Repeat("s", 63) + last
		r.Session = strings.Repeat("f", 254) + last
		r.Subject = p.subject + strings.Repeat("s", max(0, 254-len(p.subject))) + last
		p.create(t, r, future)
	}
	for i, r := range []*challenge.Record{&first, &second} {
		p.holds(t, "the longest values", r, future)
		p.subject = r.Subject
		c := p.session(r.Session)
		p.take(t, c, i+1, future)
		a := p.step(t, r, future)
		a.Next = digestOf(t, long)
		p.advance(t, "the longest values", a, future, true)
		p.holds(t, "the longest values after a step", after(r, a), future)
	}
	p.count(t, "the longest names", p.session(second.Session), 2, future)
}
