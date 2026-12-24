package authtest

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/store"
)

// maxFlowID is the longest id a flow store holds, in bytes.
const maxFlowID = 255

// flowKind is the kind of every flow a subtest does not name another for.
const flowKind = "suite.kind"

// The instants every flow subtest passes, far from the wall clock on both
// sides, so a store that reads its own clock fails. Both sit at an odd
// microsecond count with a remainder below the microsecond, which a store may
// drop.
var (
	flowPast   = time.Date(2001, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
	flowFuture = time.Date(2100, 2, 3, 4, 5, 6, 345_679_901, time.UTC)
)

// FlowStoreSuite returns a test that proves a [store.FlowStore]. Run it from
// your own test against your database-backed store:
//
//	func TestFlowStore(t *testing.T) {
//		authtest.FlowStoreSuite(func(t *testing.T) store.FlowStore { return newSQLFlowStore(t) })(t)
//	}
//
// newStore is called once per subtest and must return a store no other
// subtest has written to (a fresh table or schema is the usual way). Each
// subtest is a rule from the storage contract; a failure names the rule. Every
// instant is passed, and lies decades from the wall clock: a store that reads a
// clock of its own fails.
//
// ConcurrentTake_OneWinner and ConcurrentPut_OneWinner prove their method
// atomic only when its 32 callers reach the database on separate connections
// at the same moment. A database/sql pool keeps two idle connections by
// default, so each caller may open a fresh one, which takes longer than a
// Take: the callers then run one after another, and a Take that reads, then
// writes, can pass. Give each store newStore returns a pool that already holds
// 32 open connections, as newDB in examples/sqlitestore does.
func FlowStoreSuite(newStore func(t *testing.T) store.FlowStore) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		// The subtests run in sequence: an application's newStore may reset a
		// shared database, so independence is not assumed.
		for _, tc := range []struct {
			name string
			run  func(t *testing.T, s flowProbe)
		}{
			{"PutThenTake", flowPutThenTake},
			{"RoundTripsEveryField", flowRoundTripsEveryField},
			{"SecondTakeIsNotFound", flowSecondTakeIsNotFound},
			{"UnknownIsNotFound", flowUnknownIsNotFound},
			{"PutExistingID_ErrDuplicate", flowPutExistingID},
			{"ExpiredIsNotFound", flowExpiredIsNotFound},
			{"ExpiryBoundary", flowExpiryBoundary},
			{"InstantsDecideNotTheWallClock", flowInstantsDecide},
			{"PutAfterTake_ErrDuplicate", flowPutAfterTake},
			{"PutOverExpiredID", flowPutOverExpiredID},
			{"OtherKindLeavesFlowUsable", flowOtherKind},
			{"RefusedTakeWritesNothing", flowRefusedTakeWritesNothing},
			{"ZeroNowRefused", flowZeroNowRefused},
			{"PutRefusesEmptyAndOverlongIDAndEmptyKind", flowPutRefusesSizes},
			{"PutRefusesInvalidUTF8AndNULID", flowPutRefusesBytes},
			{"IDsCompareAsBytes", flowIDsCompareAsBytes},
			{"SizeFloors", flowSizeFloors},
			{"ConcurrentTake_OneWinner", flowConcurrentTake},
			{"ConcurrentPut_OneWinner", flowConcurrentPut},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tc.run(t, flowProbe{ctx: t.Context(), store: newStore(t)})
			})
		}
	}
}

// flowProbe calls the store under test and states what each call must answer.
type flowProbe struct {
	ctx   context.Context // the subtest's
	store store.FlowStore
}

func flowOf(payload string, expires time.Time) store.Flow {
	return store.Flow{Kind: flowKind, Payload: []byte(payload), ExpiresAt: expires}
}

func (p flowProbe) put(t *testing.T, id string, f store.Flow, now time.Time) {
	t.Helper()
	if err := p.store.Put(p.ctx, id, f, now); err != nil {
		t.Fatalf("Put(%q) at %v: %v", id, now, err)
	}
}

func (p flowProbe) putDuplicate(t *testing.T, why, id string, now time.Time) {
	t.Helper()
	if err := p.store.Put(p.ctx, id, flowOf("second", now.Add(time.Hour)), now); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: Put error = %v, want store.ErrDuplicate", why, err)
	}
}

func (p flowProbe) putRefused(t *testing.T, why, id string, f store.Flow, now time.Time) {
	t.Helper()
	requireFlowRefusal(t, "Put of "+why, p.store.Put(p.ctx, id, f, now))
}

// take consumes id and requires want back, field for field.
func (p flowProbe) take(t *testing.T, why, id string, want store.Flow, now time.Time) {
	t.Helper()
	got, err := p.store.Take(p.ctx, id, want.Kind, now)
	if err != nil {
		t.Fatalf("%s: Take at %v: %v", why, now, err)
	}
	if field := roundtrip.Diff(got, want); field != "" {
		t.Fatalf("%s: field %s did not round-trip: got %.200q, want %.200q", why, field, []any{got}, []any{want})
	}
}

func (p flowProbe) takeNotFound(t *testing.T, why, id, kind string, now time.Time) {
	t.Helper()
	if _, err := p.store.Take(p.ctx, id, kind, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%s: Take at %v error = %v, want store.ErrNotFound", why, now, err)
	}
}

// requireFlowRefusal fails unless err is a refusal of the arguments: an error
// a caller cannot mistake for a held or an unknown id.
func requireFlowRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("%s: error = %v, want a refusal that matches neither store.ErrNotFound nor store.ErrDuplicate", what, err)
	}
}

func flowPutThenTake(t *testing.T, s flowProbe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("payload", flowFuture.Add(time.Hour))
	s.put(t, id, f, flowFuture)
	s.take(t, "a stored flow", id, f, flowFuture)
}

func flowRoundTripsEveryField(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	var f store.Flow
	roundtrip.Fill(t, &f)
	f.Payload = []byte{0x00, 0x01, 0xff, 0x7f, 0x00, 0xfe, 0xff}
	// In a zone behind UTC, so a store that drops the offset changes the instant.
	f.ExpiresAt = flowFuture.Add(time.Hour).In(time.FixedZone("-12", -12*3600))
	s.put(t, id, f, flowFuture)
	s.take(t, "every field set", id, f, flowFuture)
}

// The attack: a finished response is sent again (replay, CWE-294).
func flowSecondTakeIsNotFound(t *testing.T, s flowProbe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", flowFuture.Add(time.Hour))
	s.put(t, id, f, flowFuture)
	s.take(t, "first take", id, f, flowFuture)
	s.takeNotFound(t, "second take (a flow is single-use)", id, flowKind, flowFuture)
}

func flowUnknownIsNotFound(t *testing.T, s flowProbe) {
	s.takeNotFound(t, "an unknown id", roundtrip.ID(t, "flow-"), flowKind, flowFuture)
}

func flowPutExistingID(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	first := store.Flow{Kind: "first", Payload: []byte("one"), ExpiresAt: flowFuture.Add(time.Hour)}
	s.put(t, id, first, flowFuture)
	s.putDuplicate(t, "an id that holds a live flow", id, flowFuture)
	s.take(t, "the first flow after a refused overwrite", id, first, flowFuture)

	// A refused Put changes nothing, the expiry included: one that rewrites it
	// keeps a stored flow usable for as long as a later caller asks (CWE-613).
	kept := roundtrip.ID(t, "flow-")
	s.put(t, kept, first, flowFuture)
	later := first
	later.ExpiresAt = first.ExpiresAt.Add(time.Hour)
	if err := s.store.Put(s.ctx, kept, later, flowFuture); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("Put of a held id with a later expiry: error = %v, want store.ErrDuplicate", err)
	}
	s.takeNotFound(t, "after the first flow's expiry", kept, first.Kind, first.ExpiresAt.Add(time.Minute))
}

func flowExpiredIsNotFound(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	// Written in a zone far ahead of UTC: a store that keeps the wall clock and
	// drops the offset reads an hour ago as the future.
	expires := flowFuture.Add(-time.Hour).In(time.FixedZone("+14", 14*3600))
	s.put(t, id, flowOf("p", expires), flowFuture.Add(-2*time.Hour))
	s.takeNotFound(t, "an hour after expiry", id, flowKind, flowFuture)
}

// A flow is usable until its expiry, not at it (CWE-613).
func flowExpiryBoundary(t *testing.T, s flowProbe) {
	expires := flowFuture.Truncate(time.Microsecond).Add(time.Hour) // every store keeps it exactly
	before, at, after := roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-")
	f := flowOf("p", expires)
	for _, id := range []string{before, at, after} {
		s.put(t, id, f, flowFuture)
	}
	s.take(t, "one microsecond before expiry", before, f, expires.Add(-time.Microsecond))
	s.takeNotFound(t, "at expiry", at, flowKind, expires)
	s.takeNotFound(t, "one microsecond after expiry", after, flowKind, expires.Add(time.Microsecond))
}

// A store that reads its own clock sees every flow of 2001 as expired and
// every flow of 2100 as live, so it fails here whatever its clock says.
func flowInstantsDecide(t *testing.T, s flowProbe) {
	// Each now also arrives in a zone far from UTC, as a server's local clock
	// does: a store that compares the clock reading and drops the offset keeps
	// an expired flow usable for hours, or re-arms a held id (CWE-613).
	behind, ahead := time.FixedZone("-12", -12*3600), time.FixedZone("+14", 14*3600)
	for _, now := range []time.Time{flowPast, flowFuture, flowPast.In(behind), flowFuture.In(behind), flowPast.In(ahead), flowFuture.In(ahead)} {
		live, expired := roundtrip.ID(t, "flow-"), roundtrip.ID(t, "flow-")
		f := flowOf("p", now.Add(time.Hour))
		s.put(t, live, f, now)
		s.put(t, expired, f, now)
		s.putDuplicate(t, "a held id, one minute before expiry", live, now.Add(59*time.Minute))
		s.take(t, "one minute before expiry", live, f, now.Add(59*time.Minute))
		s.takeNotFound(t, "one minute after expiry", expired, flowKind, now.Add(61*time.Minute))
	}
}

// An id stays held until its flow expires, consumed or not: an id the
// application derives, one offer per session say, is single-use only if a
// second Put after the Take does not re-arm it (replay, CWE-294).
func flowPutAfterTake(t *testing.T, s flowProbe) {
	expires := flowFuture.Truncate(time.Microsecond).Add(time.Hour)
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", expires)
	s.put(t, id, f, flowFuture)
	s.take(t, "first take", id, f, flowFuture)
	s.putDuplicate(t, "an id whose flow was taken", id, flowFuture)
	s.takeNotFound(t, "after the refused Put", id, flowKind, flowFuture)
	last := expires.Add(-time.Microsecond)
	s.putDuplicate(t, "a taken id, one microsecond before expiry", id, last)
	s.takeNotFound(t, "after the second refused Put", id, flowKind, last)
}

// Whether an expired id may be stored again is the store's choice. One that
// accepts it must store a flow that can be taken once: writing over a consumed
// flow without clearing its mark stores one already used.
func flowPutOverExpiredID(t *testing.T, s flowProbe) {
	for _, taken := range []bool{false, true} {
		why := "over an expired flow never taken"
		id, first := roundtrip.ID(t, "flow-"), flowOf("first", flowFuture.Add(time.Hour))
		s.put(t, id, first, flowFuture)
		if taken {
			why = "over an expired flow that was taken"
			s.take(t, "first flow", id, first, flowFuture)
		}
		now := first.ExpiresAt.Add(time.Hour)
		second := flowOf("second", now.Add(time.Hour))
		switch err := s.store.Put(s.ctx, id, second, now); {
		case err == nil:
			s.take(t, why, id, second, now)
		case !errors.Is(err, store.ErrDuplicate):
			t.Fatalf("%s: Put error = %v, want nil or store.ErrDuplicate", why, err)
		}
		s.takeNotFound(t, why+", at the end", id, flowKind, now)
	}
}

// An id seen in one ceremony and posted to another burns nothing (CWE-841).
func flowOtherKind(t *testing.T, s flowProbe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", flowFuture.Add(time.Hour))
	s.put(t, id, f, flowFuture)
	for _, kind := range []string{"suite.other", strings.ToUpper(flowKind), flowKind + " ", ""} {
		s.takeNotFound(t, "a take of kind "+kind, id, kind, flowFuture)
	}
	s.take(t, "the right kind after the wrong ones", id, f, flowFuture)
}

func flowRefusedTakeWritesNothing(t *testing.T, s flowProbe) {
	expires := flowFuture.Add(time.Hour)
	f := flowOf("p", expires)

	// The callers' clocks differ: a refusal by the one that runs ahead must not
	// consume the flow for the one that does not.
	expired := roundtrip.ID(t, "flow-")
	s.put(t, expired, f, flowFuture)
	s.takeNotFound(t, "after expiry", expired, flowKind, expires.Add(time.Minute))
	s.take(t, "a clock that steps back before expiry", expired, f, flowFuture)

	// A refused second take must not free the id of a consumed flow.
	for _, tc := range []struct {
		why, kind string
		now       time.Time
	}{
		{"the same kind", flowKind, flowFuture},
		{"another kind", "suite.other", flowFuture},
		{"after expiry", flowKind, expires.Add(time.Minute)},
	} {
		id := roundtrip.ID(t, "flow-")
		s.put(t, id, f, flowFuture)
		s.take(t, "first take", id, f, flowFuture)
		s.takeNotFound(t, "second take, "+tc.why, id, tc.kind, tc.now)
		s.putDuplicate(t, "after a refused second take, "+tc.why, id, flowFuture)
		s.takeNotFound(t, "after the refused Put, "+tc.why, id, flowKind, flowFuture)
	}

	missing := roundtrip.ID(t, "flow-")
	s.takeNotFound(t, "an unknown id", missing, flowKind, flowFuture)
	s.put(t, missing, f, flowFuture)
	s.take(t, "an id first taken while unknown", missing, f, flowFuture)
}

// Every flow, an expired one included, is unexpired against a zero now
// (CWE-613).
func flowZeroNowRefused(t *testing.T, s flowProbe) {
	id, f := roundtrip.ID(t, "flow-"), flowOf("p", flowFuture.Add(time.Hour))
	s.putRefused(t, "a flow at a zero now", id, f, time.Time{})
	s.takeNotFound(t, "after a refused Put", id, flowKind, flowFuture)
	s.put(t, id, f, flowFuture)

	expired := roundtrip.ID(t, "flow-")
	s.put(t, expired, flowOf("p", flowFuture.Add(-time.Hour)), flowFuture.Add(-2*time.Hour))
	for _, tc := range []struct{ why, id string }{{"a live flow", id}, {"an expired flow", expired}} {
		got, err := s.store.Take(s.ctx, tc.id, flowKind, time.Time{})
		requireFlowRefusal(t, "Take of "+tc.why+" at a zero now", err)
		if got.Kind != "" || len(got.Payload) != 0 || !got.ExpiresAt.IsZero() {
			t.Fatalf("Take of %s at a zero now returned a flow of kind %q, want the zero Flow", tc.why, got.Kind)
		}
	}
	s.take(t, "a live flow after a take at a zero now", id, f, flowFuture)
}

func flowPutRefusesSizes(t *testing.T, s flowProbe) {
	f := flowOf("p", flowFuture.Add(time.Hour))
	s.putRefused(t, "an empty id", "", f, flowFuture)
	s.putRefused(t, "a 256-byte id", strings.Repeat("a", maxFlowID+1), f, flowFuture)
	s.putRefused(t, "a 128-character id of 256 bytes", strings.Repeat("é", 128), f, flowFuture)

	id, noKind := roundtrip.ID(t, "flow-"), f
	noKind.Kind = ""
	s.putRefused(t, "an empty kind", id, noKind, flowFuture)
	s.put(t, id, f, flowFuture)
	s.take(t, "an id first refused with an empty kind", id, f, flowFuture)
}

// PostgreSQL text refuses both; a store that accepts them behaves otherwise
// than the next one.
func flowPutRefusesBytes(t *testing.T, s flowProbe) {
	f := flowOf("p", flowFuture.Add(time.Hour))
	s.putRefused(t, "an id that is not valid UTF-8", "a\xffb", f, flowFuture)
	s.putRefused(t, "an id that holds a NUL byte", "a\x00b", f, flowFuture)
}

// A case-insensitive, padding or normalizing collation merges distinct ids
// (CWE-178).
func flowIDsCompareAsBytes(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	ids := []string{id, strings.ToUpper(id), id + " ", id + "\u00e9", id + "e\u0301"}
	expires := flowFuture.Add(time.Hour)
	for _, v := range ids {
		s.put(t, v, flowOf("flow of "+v, expires), flowFuture)
	}
	for _, v := range ids {
		s.take(t, "ids that differ in their bytes", v, flowOf("flow of "+v, expires), flowFuture)
	}
}

// A column sized for a short id, kind or payload truncates it, and two ids
// truncated to one merge.
func flowSizeFloors(t *testing.T, s flowProbe) {
	const maxKind = 64
	prefix := roundtrip.ID(t, "flow-")
	prefix += strings.Repeat("a", maxFlowID-1-len(prefix))
	flow := func() store.Flow {
		return store.Flow{Kind: strings.Repeat("k", maxKind), Payload: roundtrip.Bytes(t, 64<<10), ExpiresAt: flowFuture.Add(time.Hour)}
	}
	first, second := flow(), flow()
	s.put(t, prefix+"1", first, flowFuture)
	s.put(t, prefix+"2", second, flowFuture)
	s.take(t, "a 255-byte id, a 64-byte kind and a 64 KiB payload", prefix+"1", first, flowFuture)
	s.take(t, "a 255-byte id that differs in its last byte", prefix+"2", second, flowFuture)
}

// raceCallers is how many callers the concurrency subtests start at once.
const raceCallers = 32

// raceFlow runs call from raceCallers goroutines at the same moment and
// requires exactly one nil and lost from every other.
func raceFlow(t *testing.T, method string, lost error, call func(caller int) error) {
	t.Helper()
	var wg sync.WaitGroup
	var won, refused, other atomic.Int32
	start := make(chan struct{})
	for i := range raceCallers {
		wg.Go(func() {
			<-start
			switch err := call(i); {
			case err == nil:
				won.Add(1)
			case errors.Is(err, lost):
				refused.Add(1)
			default:
				other.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if won.Load() != 1 || refused.Load() != raceCallers-1 || other.Load() != 0 {
		t.Fatalf("%d concurrent calls of %s: %d won, %d answered %q, %d other errors; want exactly 1, %d, 0 (it must be one atomic step, never a read then a write)",
			raceCallers, method, won.Load(), refused.Load(), lost, other.Load(), raceCallers-1)
	}
}

// The attack: one response sent in many requests at once (CWE-367).
func flowConcurrentTake(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	s.put(t, id, flowOf("p", flowFuture.Add(time.Hour)), flowFuture)
	raceFlow(t, "Take", store.ErrNotFound, func(int) error {
		_, err := s.store.Take(s.ctx, id, flowKind, flowFuture)
		return err
	})
}

func flowConcurrentPut(t *testing.T, s flowProbe) {
	id := roundtrip.ID(t, "flow-")
	payloads := make([][]byte, raceCallers)
	for i := range payloads {
		payloads[i] = roundtrip.Bytes(t, 32)
	}
	var winner atomic.Int32
	raceFlow(t, "Put", store.ErrDuplicate, func(i int) error {
		f := store.Flow{Kind: flowKind, Payload: payloads[i], ExpiresAt: flowFuture.Add(time.Hour)}
		err := s.store.Put(s.ctx, id, f, flowFuture)
		if err == nil {
			winner.Store(int32(i)) //nolint:gosec // G115: below raceCallers
		}
		return err
	})
	got, err := s.store.Take(s.ctx, id, flowKind, flowFuture)
	if err != nil {
		t.Fatalf("Take after the race: %v", err)
	}
	if !bytes.Equal(got.Payload, payloads[winner.Load()]) {
		t.Fatal("the stored flow is not the one of the Put that answered nil")
	}
}
