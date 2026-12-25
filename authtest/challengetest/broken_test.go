package challengetest

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// brokenStore is the memory store with one method replaced. A broken store is
// wrong in its logic only: every access takes the lock, or the race detector
// would end the child for another reason than the suite.
type brokenStore struct {
	MemoryStore
	faults
	between   func() // the seam of the suite
	meet      *meeting
	inserting map[slot]bool // written and not committed: a unique index sees it, no reader does
}

// faults are the methods that are wrong; a nil one is right.
type faults struct {
	create  func(s *brokenStore, r challenge.Record, now time.Time) error
	find    func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error)
	spend   func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error)
	advance func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error)
	consume func(s *brokenStore, c consumption, now time.Time) (bool, error)
	charge  func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error)
	refund  func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error
	discard func(s *brokenStore, subject string, now time.Time) error
}

// consumption is what Consume is given.
type consumption struct {
	id     string
	handle keyring.Digest
	refund []challenge.Receipt
}

var ctx = context.Background() // the memory store ignores it

func (s *brokenStore) rightCreate(r challenge.Record, now time.Time) error {
	return s.MemoryStore.Create(ctx, r, now)
}

func (s *brokenStore) rightFind(handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	return s.MemoryStore.Find(ctx, handles, now)
}

func (s *brokenStore) rightSpend(r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	return s.MemoryStore.Spend(ctx, r, now)
}

func (s *brokenStore) rightAdvance(a challenge.Advance, now time.Time) (bool, error) {
	return s.MemoryStore.Advance(ctx, a, now)
}

func (s *brokenStore) rightConsume(c consumption, now time.Time) (bool, error) {
	return s.MemoryStore.Consume(ctx, c.id, c.handle, c.refund, now)
}

func (s *brokenStore) rightCharge(charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	return s.MemoryStore.Charge(ctx, charges, now)
}

func (s *brokenStore) rightRefund(receipts []challenge.Receipt, now time.Time) error {
	return s.MemoryStore.Refund(ctx, receipts, now)
}

func (s *brokenStore) rightDiscard(subject string, now time.Time) error {
	return s.MemoryStore.Discard(ctx, subject, now)
}

func (s *brokenStore) Create(_ context.Context, r challenge.Record, now time.Time) error {
	wrong, leave := s.meet.join(s, "Create", r.Subject)
	defer leave()
	if s.create == nil || !wrong {
		return s.rightCreate(r, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.create(s, r, now)
}

func (s *brokenStore) Find(_ context.Context, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	if s.find == nil {
		return s.rightFind(handles, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.find(s, handles, now)
}

func (s *brokenStore) Spend(_ context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	wrong, leave := s.meet.join(s, "Spend", s.ownerOf(r.ID))
	defer leave()
	if s.spend == nil || !wrong {
		return s.rightSpend(r, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.spend(s, r, now)
}

func (s *brokenStore) Advance(_ context.Context, a challenge.Advance, now time.Time) (bool, error) {
	wrong, leave := s.meet.join(s, "Advance", a.Subject)
	defer leave()
	if s.beingInserted(slot{a.Subject, a.Class, a.Session}) {
		return false, errUnique
	}
	if s.advance == nil || !wrong {
		return s.rightAdvance(a, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.advance(s, a, now)
}

func (s *brokenStore) Consume(_ context.Context, id string, handle keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	wrong, leave := s.meet.join(s, "Consume", s.ownerOf(id))
	defer leave()
	c := consumption{id, handle, refund}
	if s.consume == nil || !wrong {
		return s.rightConsume(c, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.consume(s, c, now)
}

func (s *brokenStore) Charge(_ context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	wrong, leave := s.meet.join(s, "Charge", counterKey(charges[0].Counter))
	defer leave()
	if s.charge == nil || !wrong {
		return s.rightCharge(charges, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.charge(s, charges, now)
}

func (s *brokenStore) Refund(_ context.Context, receipts []challenge.Receipt, now time.Time) error {
	key := ""
	if len(receipts) > 0 {
		key = counterKey(receipts[0].Counter)
	}
	// A call that does not count is judged and writes under one lock. Otherwise two
	// of them could both see two places left and take the last one, and the calls
	// that are meant to meet would find none.
	if m := s.meet; m != nil && m.wrong == "Refund" && m.when != nil && atOnce() {
		m.turn.Lock()
		if !m.when(s, key) {
			defer m.turn.Unlock()
			return s.rightRefund(receipts, now) //nolint:contextcheck // a store in memory has no use for one
		}
		m.turn.Unlock()
	}
	wrong, leave := s.meet.join(s, "Refund", key)
	defer leave()
	if s.refund == nil || !wrong {
		return s.rightRefund(receipts, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.refund(s, receipts, now)
}

func (s *brokenStore) Discard(_ context.Context, subject string, now time.Time) error {
	wrong, leave := s.meet.join(s, "Discard", subject)
	defer leave()
	if s.discard == nil || !wrong {
		return s.rightDiscard(subject, now) //nolint:contextcheck // a store in memory has no use for one
	}
	return s.discard(s, subject, now)
}

func counterKey(c challenge.Counter) string { return c.Subject + "/" + c.Session }

var errUnique = errors.New("unique violation: (subject, class, session)")

func (s *brokenStore) beingInserted(at slot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inserting[at]
}

// ownerOf returns the subject of the record with this id, which may be gone.
func (s *brokenStore) ownerOf(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byID(id); r != nil {
		return r.Subject
	}
	return ""
}

// The methods below need s.mu held.

func (s *brokenStore) byID(id string) *challenge.Record {
	for _, r := range s.records {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// drop removes the record with this id, whatever slot it is in.
func (s *brokenStore) drop(id string) {
	maps.DeleteFunc(s.records, func(_ slot, r *challenge.Record) bool { return r.ID == id })
}

// edit changes the record with this id where it lies, when it is there.
func (s *brokenStore) edit(id string, change func(r *challenge.Record)) {
	for at, r := range s.records {
		if r.ID == id {
			changed := cloneRecord(r)
			change(&changed)
			s.records[at] = &changed
			return
		}
	}
}

// beside writes r without a look at who holds its slot.
func (s *brokenStore) beside(r challenge.Record) {
	if s.records == nil {
		s.records = make(map[slot]*challenge.Record)
	}
	at := slotOf(&r)
	if held := s.records[at]; held != nil && held.ID != r.ID {
		at.session += "\x00" + r.ID // a key of its own: two rows of one slot
	}
	r = cloneRecord(&r)
	s.records[at] = &r
}

func (s *brokenStore) set(c challenge.Counter, w counted) {
	if s.counters == nil {
		s.counters = make(map[challenge.Counter]counted)
	}
	s.counters[c] = w
}

// pause is the point between two accesses of a method that is not atomic. Every
// wrong method that has one comes here once, with nothing locked.
func (s *brokenStore) pause(key string) {
	if s.between != nil {
		s.between()
	}
	if s.meet != nil {
		s.meet.pause(key)
	}
}

// meeting makes the calls that a subtest starts at once overlap in a store that
// claims to be atomic. For each key the first call of the wrong method reads, the
// first call of its rival runs from beginning to end, and the wrong call writes;
// where a method races itself, two calls read before either writes. Every other
// call waits until then and is right, so that no second fault hides the first
// and the outcome does not depend on the scheduler.
type meeting struct {
	wrong, rival string                                // one method when it races itself
	when         func(s *brokenStore, key string) bool // which calls of the wrong method count, nil for all
	turn         sync.Mutex                            // held from when to the write of a call that does not count
	mu           sync.Mutex
	keys         map[string]*rendezvous
}

type rendezvous struct {
	calls, rivals, reads, writes int
	read, done, written          chan struct{}
}

// need is how many calls of the wrong method are wrong.
func (m *meeting) need() int {
	if m.wrong == m.rival {
		return 2
	}
	return 1
}

func (m *meeting) at(key string) *rendezvous {
	if m.keys == nil {
		m.keys = map[string]*rendezvous{}
	}
	if m.keys[key] == nil {
		m.keys[key] = &rendezvous{read: make(chan struct{}), done: make(chan struct{}), written: make(chan struct{})}
	}
	return m.keys[key]
}

// tooLate is how long a call waits for the other. It passes only when the two
// never meet, and then the child dies and its parent says so.
const tooLate = time.Minute

func wait(on <-chan struct{}) {
	select {
	case <-on:
	case <-time.After(tooLate):
		panic("the two calls never overlapped")
	}
}

// atOnce reports whether the caller is one of those that together started.
func atOnce() bool {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, "challengetest.together.") {
			return true
		}
		if !more {
			return false
		}
	}
}

// join tells a call whether it is to be wrong, holds it until its turn has come,
// and returns what it calls at its end.
func (m *meeting) join(s *brokenStore, method, key string) (wrong bool, leave func()) {
	none := func() {}
	if m == nil {
		return true, none
	}
	if key == "" || method != m.wrong && method != m.rival || !atOnce() || method == m.wrong && m.when != nil && !m.when(s, key) {
		return false, none
	}
	m.mu.Lock()
	r := m.at(key)
	switch {
	case method == m.wrong && r.calls < m.need():
		r.calls++
		m.mu.Unlock()
		return true, func() { m.leave(&r.writes, m.need(), r.written) }
	case method == m.rival && m.wrong != m.rival && r.rivals == 0:
		r.rivals++
		m.mu.Unlock()
		wait(r.read)
		return false, func() { m.leave(new(int), 1, r.done) }
	}
	m.mu.Unlock()
	wait(r.written)
	return false, none
}

// leave counts a call and closes what the others wait for when it is the last.
func (m *meeting) leave(n *int, last int, opened chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	*n++
	if *n == last {
		close(opened)
	}
}

func (m *meeting) pause(key string) {
	m.mu.Lock()
	r := m.at(key)
	m.mu.Unlock()
	m.leave(&r.reads, m.need(), r.read)
	if m.wrong == m.rival {
		wait(r.read)
		return
	}
	wait(r.done)
}

// broken is one rule taken out of a store, and the subtest that must notice it.
type broken struct {
	name, fails string
	faults
	seam string // the method that is not atomic, which wires the seam; "" for none
}

func open(f faults, between func(), meet *meeting) *brokenStore {
	return &brokenStore{faults: f, between: between, meet: meet, inserting: map[slot]bool{}}
}

func (b *broken) suite() func(*testing.T) {
	h := Harness{NewSubject: newSubject, Atomic: allAtomic, New: func(*testing.T) challenge.Store { return open(b.faults, nil, nil) }}
	if b.seam != "" { // so that only the scenario shows it
		h.New = newMemory
	}
	if b.seam != "" {
		h.Seam = func(_ *testing.T, between func()) challenge.Store { return open(b.faults, between, nil) }
		h.Atomic = slices.DeleteFunc(slices.Clone(allAtomic), func(m string) bool { return m == b.seam })
	}
	return Suite(h)
}

func (b *broken) mutant() mutant.Mutant {
	return mutant.Mutant{Name: b.name, Fails: b.fails, Suite: b.suite()}
}

// notFound is the answer of a Find that has nothing.
func notFound() (challenge.Record, error) { return challenge.Record{}, store.ErrNotFound }

func digestIn(handles []keyring.Digest, d keyring.Digest) bool {
	return slices.ContainsFunc(handles, func(t keyring.Digest) bool { return bytes.Equal(t, d) })
}
