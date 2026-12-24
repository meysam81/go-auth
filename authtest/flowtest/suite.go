package flowtest

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
)

// maxID is the longest id a flow store holds, in bytes.
const maxID = 255

// suiteKind is the kind of every flow a subtest does not name another for.
const suiteKind = "suite.kind"

// The instants every flow subtest passes, far from the wall clock on both
// sides, so a store that reads its own clock fails. Both sit at an odd
// microsecond count with a remainder below the microsecond, which a store may
// drop.
var (
	past   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	future = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

// subtests are the rules of the storage contract that one store proves alone; a
// failure names the rule.
var subtests = []struct {
	name string
	run  func(t *testing.T, s probe)
}{
	{"PutThenTake", putThenTake},
	{"RoundTripsEveryField", roundTripsEveryField},
	{"SecondTakeIsNotFound", secondTakeIsNotFound},
	{"UnknownIsNotFound", unknownIsNotFound},
	{"PutExistingID_ErrDuplicate", putExistingID},
	{"ExpiredIsNotFound", expiredIsNotFound},
	{"ExpiryBoundary", expiryBoundary},
	{"InstantsDecideNotTheWallClock", instantsDecide},
	{"PutAfterTake_ErrDuplicate", putAfterTake},
	{"PutOverExpiredID", putOverExpiredID},
	{"OtherKindLeavesFlowUsable", otherKind},
	{"RefusedTakeWritesNothing", refusedTakeWritesNothing},
	{"ZeroNowRefused", zeroNowRefused},
	{"PutRefusesEmptyAndOverlongIDAndEmptyKind", putRefusesSizes},
	{"PutRefusesInvalidUTF8AndNULID", putRefusesBytes},
	{"IDsCompareAsBytes", iDsCompareAsBytes},
	{"SizeFloors", sizeFloors},
	{"ConcurrentTake_OneWinner", concurrentTake},
	{"ConcurrentPut_OneWinner", concurrentPut},
	{"ConcurrentPutOverExpired_AtMostOne", concurrentPutOverExpired},
	{"ConcurrentPutAndTake_IDStaysHeld", concurrentPutAndTake},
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
	{"Put", []interleaving{{"OneWinner", putInsidePut}, {"OverExpiredID", putInsidePutOverExpired}}},
	{"Take", []interleaving{{"OneWinner", takeInsideTake}, {"HeldIDStaysHeld", putInsideTake}}},
}

// Suite returns a test that proves the [store.FlowStore] of h. Run it from your
// own test against your database-backed store:
//
//	func TestFlowStore(t *testing.T) {
//		flowtest.Suite(flowtest.Harness{
//			New:    func(t *testing.T) store.FlowStore { return newSQLFlowStore(t) },
//			Atomic: []string{"Put", "Take"},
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
		mutant.Require(t, h.problems(races))
		// The subtests run in sequence: an application's New may reset a shared
		// database, so independence is not assumed.
		for _, tc := range subtests {
			t.Run(tc.name, func(t *testing.T) { tc.run(t, newProbe(t, h.New(t))) })
		}
		for _, m := range raced {
			scenarios := make([]mutant.Scenario, 0, len(m.scenarios))
			for _, sc := range m.scenarios {
				scenarios = append(scenarios, mutant.Scenario{
					Name: sc.name,
					Run: func(t *testing.T, between func(), race func(first, second func())) {
						sc.run(t, newProbe(t, h.Seam(t, between)), race)
					},
				})
			}
			races.Interleave(t, m.method, scenarios...)
		}
	}
}

// probe calls the store under test and states what each call must answer.
type probe struct {
	ctx   context.Context // the subtest's
	store store.FlowStore
}

func newProbe(t *testing.T, s store.FlowStore) probe {
	t.Helper()
	if s == nil {
		t.Fatal("the harness returned a nil store")
	}
	return probe{ctx: t.Context(), store: s}
}

func flowOf(payload string, expires time.Time) store.Flow {
	return store.Flow{Kind: suiteKind, Payload: []byte(payload), ExpiresAt: expires}
}

func (p probe) put(t *testing.T, id string, f store.Flow, now time.Time) {
	t.Helper()
	if err := p.store.Put(p.ctx, id, f, now); err != nil {
		t.Fatalf("Put(%q) at %v: %v", id, now, err)
	}
}

func (p probe) putDuplicate(t *testing.T, why, id string, now time.Time) {
	t.Helper()
	if err := p.store.Put(p.ctx, id, flowOf("second", now.Add(time.Hour)), now); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: Put error = %v, want store.ErrDuplicate", why, err)
	}
}

func (p probe) putRefused(t *testing.T, why, id string, f store.Flow, now time.Time) {
	t.Helper()
	requireRefusal(t, "Put of "+why, p.store.Put(p.ctx, id, f, now))
}

// take consumes id and requires want back, field for field.
func (p probe) take(t *testing.T, why, id string, want store.Flow, now time.Time) {
	t.Helper()
	got, err := p.store.Take(p.ctx, id, want.Kind, now)
	if err != nil {
		t.Fatalf("%s: Take at %v: %v", why, now, err)
	}
	if field := roundtrip.Diff(got, want); field != "" {
		t.Fatalf("%s: field %s did not round-trip: got %.200q, want %.200q", why, field, []any{got}, []any{want})
	}
}

func (p probe) takeNotFound(t *testing.T, why, id, kind string, now time.Time) {
	t.Helper()
	if _, err := p.store.Take(p.ctx, id, kind, now); !errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: Take at %v error = %v, want store.ErrNotFound alone", why, now, err)
	}
}

// requireRefusal fails unless err is a refusal of the arguments: an error
// a caller cannot mistake for a held or an unknown id.
func requireRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: error = %v, want a refusal that matches neither store.ErrNotFound nor store.ErrDuplicate", what, err)
	}
}

func putThenTake(t *testing.T, s probe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("payload", future.Add(time.Hour))
	s.put(t, id, f, future)
	s.take(t, "a stored flow", id, f, future)
}

func roundTripsEveryField(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	var f store.Flow
	roundtrip.Fill(t, &f)
	f.Payload = []byte{0x00, 0x01, 0xff, 0x7f, 0x00, 0xfe, 0xff}
	// In a zone behind UTC, so a store that drops the offset changes the instant.
	f.ExpiresAt = future.Add(time.Hour).In(time.FixedZone("-12", -12*3600))
	s.put(t, id, f, future)
	s.take(t, "every field set", id, f, future)
}

// The attack: a finished response is sent again (replay, CWE-294).
func secondTakeIsNotFound(t *testing.T, s probe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	s.take(t, "first take", id, f, future)
	s.takeNotFound(t, "second take (a flow is single-use)", id, suiteKind, future)
}

func unknownIsNotFound(t *testing.T, s probe) {
	s.takeNotFound(t, "an unknown id", roundtrip.ID(t, "flow-"), suiteKind, future)

	// An id matches whole: a store that matches a prefix or a pattern hands a
	// stranger another caller's flow (CWE-155).
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	for _, other := range []string{"", "%", "flow-%", "_" + id[1:], id[:len(id)-1], id + "x", id + "\x00"} {
		if got, err := s.store.Take(s.ctx, other, suiteKind, future); err == nil {
			t.Fatalf("Take(%q) returned the flow stored under another id: %.200q", other, []any{got})
		}
	}
	s.take(t, "the whole id after the others", id, f, future)
}

func putExistingID(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	first := store.Flow{Kind: "first", Payload: []byte("one"), ExpiresAt: future.Add(time.Hour)}
	s.put(t, id, first, future)
	s.putDuplicate(t, "an id that holds a live flow", id, future)
	s.take(t, "the first flow after a refused overwrite", id, first, future)

	// A refused Put changes nothing, the expiry included: one that rewrites it
	// keeps a stored flow usable for as long as a later caller asks (CWE-613).
	kept := roundtrip.ID(t, "flow-")
	s.put(t, kept, first, future)
	later := first
	later.ExpiresAt = first.ExpiresAt.Add(time.Hour)
	if err := s.store.Put(s.ctx, kept, later, future); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("Put of a held id with a later expiry: error = %v, want store.ErrDuplicate", err)
	}
	s.takeNotFound(t, "after the first flow's expiry", kept, first.Kind, first.ExpiresAt.Add(time.Minute))
}

func expiredIsNotFound(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	// Written in a zone far ahead of UTC: a store that keeps the wall clock and
	// drops the offset reads an hour ago as the future.
	expires := future.Add(-time.Hour).In(time.FixedZone("+14", 14*3600))
	s.put(t, id, flowOf("p", expires), future.Add(-2*time.Hour))
	s.takeNotFound(t, "an hour after expiry", id, suiteKind, future)
}

// A flow is usable until its expiry, not at it (CWE-613).
func expiryBoundary(t *testing.T, s probe) {
	expires := future.Truncate(time.Microsecond).Add(time.Hour) // every store keeps it exactly
	before, at, after := roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-")
	f := flowOf("p", expires)
	for _, id := range []string{before, at, after} {
		s.put(t, id, f, future)
	}
	s.take(t, "one microsecond before expiry", before, f, expires.Add(-time.Microsecond))
	s.takeNotFound(t, "at expiry", at, suiteKind, expires)
	s.takeNotFound(t, "one microsecond after expiry", after, suiteKind, expires.Add(time.Microsecond))
}

// A store that reads its own clock sees every flow of 2001 as expired and
// every flow of 2100 as live, so it fails here whatever its clock says.
func instantsDecide(t *testing.T, s probe) {
	// Each now also arrives in a zone far from UTC, as a server's local clock
	// does: a store that compares the clock reading and drops the offset keeps
	// an expired flow usable for hours, or re-arms a held id (CWE-613).
	behind, ahead := time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)
	for _, now := range []time.Time{past, future, past.In(behind), future.In(behind), past.In(ahead), future.In(ahead)} {
		live, expired := roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-")
		f := flowOf("p", now.Add(time.Hour))
		s.put(t, live, f, now)
		s.put(t, expired, f, now)
		s.putDuplicate(t, "a held id, one minute before expiry", live, now.Add(59*time.Minute))
		s.take(t, "one minute before expiry", live, f, now.Add(59*time.Minute))
		s.takeNotFound(t, "one minute after expiry", expired, suiteKind, now.Add(61*time.Minute))
	}
}

// An id stays held until its flow expires, consumed or not: an id the
// application derives, one offer per session say, is single-use only if a
// second Put after the Take does not re-arm it (replay, CWE-294).
func putAfterTake(t *testing.T, s probe) {
	expires := future.Truncate(time.Microsecond).Add(time.Hour)
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", expires)
	s.put(t, id, f, future)
	s.take(t, "first take", id, f, future)
	s.putDuplicate(t, "an id whose flow was taken", id, future)
	s.takeNotFound(t, "after the refused Put", id, suiteKind, future)
	last := expires.Add(-time.Microsecond)
	s.putDuplicate(t, "a taken id, one microsecond before expiry", id, last)
	s.takeNotFound(t, "after the second refused Put", id, suiteKind, last)
}

// Whether an expired id may be stored again is the store's choice. One that
// accepts it must store a flow that can be taken once: writing over a consumed
// flow without clearing its mark stores one already used.
func putOverExpiredID(t *testing.T, s probe) {
	for _, taken := range []bool{false, true} {
		why := "over an expired flow never taken"
		id, first := roundtrip.ID(t, "flow-"), flowOf("first", future.Add(time.Hour))
		s.put(t, id, first, future)
		if taken {
			why = "over an expired flow that was taken"
			s.take(t, "first flow", id, first, future)
		}
		now := first.ExpiresAt.Add(time.Hour)
		second := flowOf("second", now.Add(time.Hour))
		switch err := s.store.Put(s.ctx, id, second, now); {
		case err == nil:
			s.take(t, why, id, second, now)
		case !errors.Is(err, store.ErrDuplicate):
			t.Fatalf("%s: Put error = %v, want nil or store.ErrDuplicate", why, err)
		}
		s.takeNotFound(t, why+", at the end", id, suiteKind, now)
	}
}

// An id seen in one ceremony and posted to another burns nothing (CWE-841).
func otherKind(t *testing.T, s probe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	for _, kind := range []string{"suite.other", strings.ToUpper(suiteKind), suiteKind + " ", suiteKind[:len(suiteKind)-1], suiteKind + "s", ""} {
		s.takeNotFound(t, "a take of kind "+kind, id, kind, future)
	}
	s.take(t, "the right kind after the wrong ones", id, f, future)
}

func refusedTakeWritesNothing(t *testing.T, s probe) {
	expires := future.Add(time.Hour)
	f := flowOf("p", expires)

	// The callers' clocks differ: a refusal by the one that runs ahead must not
	// consume the flow for the one that does not.
	expired := roundtrip.ID(t, "flow-")
	s.put(t, expired, f, future)
	s.takeNotFound(t, "after expiry", expired, suiteKind, expires.Add(time.Minute))
	s.take(t, "a clock that steps back before expiry", expired, f, future)

	// A refused second take must not free the id of a consumed flow.
	for _, tc := range []struct {
		why, kind string
		now       time.Time
	}{
		{"the same kind", suiteKind, future},
		{"another kind", "suite.other", future},
		{"after expiry", suiteKind, expires.Add(time.Minute)},
	} {
		id := roundtrip.ID(t, "flow-")
		s.put(t, id, f, future)
		s.take(t, "first take", id, f, future)
		s.takeNotFound(t, "second take, "+tc.why, id, tc.kind, tc.now)
		s.putDuplicate(t, "after a refused second take, "+tc.why, id, future)
		s.takeNotFound(t, "after the refused Put, "+tc.why, id, suiteKind, future)
	}

	missing := roundtrip.ID(t, "flow-")
	s.takeNotFound(t, "an unknown id", missing, suiteKind, future)
	s.put(t, missing, f, future)
	s.take(t, "an id first taken while unknown", missing, f, future)
}

// Every flow, an expired one included, is unexpired against a zero now
// (CWE-613).
func zeroNowRefused(t *testing.T, s probe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.putRefused(t, "a flow at a zero now", id, f, time.Time{})
	s.takeNotFound(t, "after a refused Put", id, suiteKind, future)
	s.put(t, id, f, future)

	expired := roundtrip.ID(t, "flow-")
	s.put(t, expired, flowOf("p", future.Add(-time.Hour)), future.Add(-2*time.Hour))
	for _, tc := range []struct{ why, id string }{{"a live flow", id}, {"an expired flow", expired}} {
		got, err := s.store.Take(s.ctx, tc.id, suiteKind, time.Time{})
		requireRefusal(t, "Take of "+tc.why+" at a zero now", err)
		if field := roundtrip.Diff(got, store.Flow{}); field != "" {
			t.Fatalf("Take of %s at a zero now returned a flow with its %s set, want the zero Flow", tc.why, field)
		}
	}
	s.take(t, "a live flow after a take at a zero now", id, f, future)
}

func putRefusesSizes(t *testing.T, s probe) {
	f := flowOf("p", future.Add(time.Hour))
	s.putRefused(t, "an empty id", "", f, future)
	s.putRefused(t, "a 256-byte id", strings.Repeat("a", maxID+1), f, future)
	s.putRefused(t, "a 128-character id of 256 bytes", strings.Repeat("é", 128), f, future)

	id, noKind := roundtrip.ID(t, "flow-"), f
	noKind.Kind = ""
	s.putRefused(t, "an empty kind", id, noKind, future)
	s.put(t, id, f, future)
	s.take(t, "an id first refused with an empty kind", id, f, future)
}

// PostgreSQL text refuses both; a store that accepts them behaves otherwise
// than the next one.
func putRefusesBytes(t *testing.T, s probe) {
	f := flowOf("p", future.Add(time.Hour))
	s.putRefused(t, "an id that is not valid UTF-8", "a\xffb", f, future)
	s.putRefused(t, "an id that holds a NUL byte", "a\x00b", f, future)
}

// A case-insensitive, padding or normalizing collation merges distinct ids
// (CWE-178).
func iDsCompareAsBytes(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	ids := []string{id, strings.ToUpper(id), id + " ", id + "\u00e9", id + "e\u0301"}
	expires := future.Add(time.Hour)
	for _, v := range ids {
		s.put(t, v, flowOf("flow of "+v, expires), future)
	}
	for _, v := range ids {
		s.take(t, "ids that differ in their bytes", v, flowOf("flow of "+v, expires), future)
	}
}

// A column sized for a short id, kind or payload truncates it, and two ids
// truncated to one merge.
func sizeFloors(t *testing.T, s probe) {
	const maxKind = 64
	prefix := roundtrip.ID(t, "flow-")
	prefix += strings.Repeat("a", maxID-1-len(prefix))
	flow := func() store.Flow {
		return store.Flow{Kind: strings.Repeat("k", maxKind), Payload: roundtrip.Bytes(t, 64<<10), ExpiresAt: future.Add(time.Hour)}
	}
	first, second := flow(), flow()
	s.put(t, prefix+"1", first, future)
	s.put(t, prefix+"2", second, future)
	s.take(t, "a 255-byte id, a 64-byte kind and a 64 KiB payload", prefix+"1", first, future)
	s.take(t, "a 255-byte id that differs in its last byte", prefix+"2", second, future)
}

// raceCallers is how many callers the concurrency subtests start at once.
const raceCallers = 32

// The attack: one response sent in many requests at once (CWE-367).
func concurrentTake(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	s.put(t, id, flowOf("p", future.Add(time.Hour)), future)
	mutant.Concurrent(t, "Take", raceCallers, store.ErrNotFound, func(int) error {
		_, err := s.store.Take(s.ctx, id, suiteKind, future)
		return err
	})
}

func concurrentPut(t *testing.T, s probe) {
	id := roundtrip.ID(t, "flow-")
	flows := make([]store.Flow, raceCallers)
	for i := range flows {
		flows[i] = store.Flow{Kind: suiteKind, Payload: roundtrip.Bytes(t, 32), ExpiresAt: future.Add(time.Hour)}
	}
	won := mutant.Concurrent(t, "Put", raceCallers, store.ErrDuplicate, func(i int) error {
		return s.store.Put(s.ctx, id, flows[i], future)
	})
	s.take(t, "the flow of the Put that answered nil", id, flows[won], future)
}

// Whether an expired id may be stored again is the store's choice, but two
// callers must never both be told that they stored it (CWE-367). A store that
// declares Put atomic proves it here.
func concurrentPutOverExpired(t *testing.T, s probe) {
	id, old := roundtrip.ID(t, "flow-"), flowOf("expired", future.Add(time.Hour))
	s.put(t, id, old, future)
	now := old.ExpiresAt.Add(time.Hour)
	errs := make([]error, raceCallers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		f := flowOf("again", now.Add(time.Hour))
		wg.Go(func() {
			<-start
			errs[i] = s.store.Put(s.ctx, id, f, now)
		})
	}
	close(start)
	wg.Wait()
	stored := 0
	for _, err := range errs {
		switch {
		case err == nil:
			stored++
		case !errors.Is(err, store.ErrDuplicate):
			t.Fatalf("concurrent Put over an expired flow: error = %v, want nil or store.ErrDuplicate", err)
		}
	}
	if stored > 1 {
		t.Fatalf("%d concurrent Puts over an expired flow answered nil, want at most 1", stored)
	}
}

// The attack: a Put of the same id lands while a Take runs and arms the
// consumed id again (replay, CWE-294). A Take that deletes the row and writes
// its mark afterwards leaves that window.
func concurrentPutAndTake(t *testing.T, s probe) {
	const putters, attempts = 4, 200
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	taken := make(chan struct{})
	var errs [putters]error
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range errs {
		again := flowOf("again", f.ExpiresAt)
		wg.Go(func() {
			<-start
			for range attempts {
				if errs[i] = s.store.Put(s.ctx, id, again, future); !errors.Is(errs[i], store.ErrDuplicate) {
					return
				}
				select {
				case <-taken:
					return
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
	close(start)
	_, takeErr := s.store.Take(s.ctx, id, suiteKind, future)
	close(taken)
	wg.Wait()
	if takeErr != nil {
		t.Fatalf("Take with concurrent Puts of its id: %v", takeErr)
	}
	for _, err := range errs {
		if !errors.Is(err, store.ErrDuplicate) {
			t.Fatalf("Put of a held id while its Take runs: error = %v, want store.ErrDuplicate", err)
		}
	}
	s.takeNotFound(t, "after the Take and the refused Puts", id, suiteKind, future)
}

// The interleaved subtests write their fixtures through the store with the
// seam, so each begins with a call that must not spend it. They accept the
// outcome of either order.

// takeInsideTake is the attack of concurrentTake with the timing forced
// (CWE-367): the second Take runs between the two accesses of the first.
func takeInsideTake(t *testing.T, s probe, race func(first, second func())) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	var got [2]store.Flow
	var errs [2]error
	race(
		func() { got[0], errs[0] = s.store.Take(s.ctx, id, suiteKind, future) },
		func() { got[1], errs[1] = s.store.Take(s.ctx, id, suiteKind, future) },
	)
	won := mutant.OneWinner(t, "Take inside a Take", errs[:], store.ErrNotFound)
	if field := roundtrip.Diff(got[won], f); field != "" {
		t.Fatalf("the Take that won returned a flow whose %s differs", field)
	}
}

// A Take that deletes the row and writes the mark later frees the id for a
// moment, and a Put in that moment re-arms it (replay, CWE-294).
func putInsideTake(t *testing.T, s probe, race func(first, second func())) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", future.Add(time.Hour))
	s.put(t, id, f, future)
	var got store.Flow
	var takeErr, putErr error
	race(
		func() { got, takeErr = s.store.Take(s.ctx, id, suiteKind, future) },
		func() { putErr = s.store.Put(s.ctx, id, flowOf("second", f.ExpiresAt), future) },
	)
	if takeErr != nil {
		t.Fatalf("Take with a Put inside it: %v", takeErr)
	}
	if field := roundtrip.Diff(got, f); field != "" {
		t.Fatalf("Take with a Put inside it returned a flow whose %s differs", field)
	}
	if !errors.Is(putErr, store.ErrDuplicate) {
		t.Fatalf("Put of the id while its Take runs: error = %v, want store.ErrDuplicate", putErr)
	}
	s.takeNotFound(t, "after the Take and the refused Put", id, suiteKind, future)
}

func putInsidePut(t *testing.T, s probe, race func(first, second func())) {
	other, f := roundtrip.ID(t, "flow-"), flowOf("other", future.Add(time.Hour))
	s.put(t, other, f, future)
	id := roundtrip.ID(t, "flow-")
	flows, errs := s.racePuts(id, future, race)
	won := mutant.OneWinner(t, "Put inside a Put of a fresh id", errs[:], store.ErrDuplicate)
	s.take(t, "the Put that answered nil", id, flows[won], future)
	s.takeNotFound(t, "a second take of it", id, suiteKind, future)
	s.take(t, "a flow under another id", other, f, future)
}

// Whether an expired id may be stored again is the store's choice, but two
// callers must never both be told that they stored it.
func putInsidePutOverExpired(t *testing.T, s probe, race func(first, second func())) {
	id, expired := roundtrip.ID(t, "flow-"), flowOf("expired", future.Add(time.Hour))
	s.put(t, id, expired, future)
	now := expired.ExpiresAt.Add(time.Hour)
	flows, errs := s.racePuts(id, now, race)
	if errors.Is(errs[0], store.ErrDuplicate) && errors.Is(errs[1], store.ErrDuplicate) {
		s.takeNotFound(t, "after two refused Puts over an expired flow", id, suiteKind, now)
		return
	}
	won := mutant.OneWinner(t, "Put inside a Put over an expired flow", errs[:], store.ErrDuplicate)
	s.take(t, "the Put that answered nil", id, flows[won], now)
	s.takeNotFound(t, "a second take of it", id, suiteKind, now)
}

// racePuts races two Puts of different flows under id.
func (p probe) racePuts(id string, now time.Time, race func(first, second func())) (flows [2]store.Flow, errs [2]error) {
	flows = [2]store.Flow{flowOf("first", now.Add(time.Hour)), flowOf("second", now.Add(time.Hour))}
	race(
		func() { errs[0] = p.store.Put(p.ctx, id, flows[0], now) },
		func() { errs[1] = p.store.Put(p.ctx, id, flows[1], now) },
	)
	return flows, errs
}
