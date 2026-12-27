package challengetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
)

// The library module holds no database driver, so the statements that the
// contract gives run on a model of one: two tables of rows, where a statement
// sees the rows that were committed when it began, waits for the unit that holds
// a row it wants, and then judges its WHERE again on the row as that unit left
// it. TestStatedShapes_ModelAgreesWithPostgreSQL holds the model to what a real
// database did.

var errDeadlock = errors.New("deadlock detected")

type database struct {
	mu         sync.Mutex
	changed    *sync.Cond // a unit has ended, or begun to wait
	challenges []*row[challenge.Record]
	counters   []*row[counterRow]
	subjects   map[string]*unit // the rows of the subject lock
	waiting    map[*unit]bool
}

type counterRow struct {
	challenge.Counter
	counted
}

// row has the version that was committed and the one that the unit by has
// written. A nil version is no row.
type row[T any] struct {
	committed, pending *T
	by                 *unit
}

func newDatabase() *database {
	db := &database{subjects: map[string]*unit{}, waiting: map[*unit]bool{}}
	db.changed = sync.NewCond(&db.mu)
	return db
}

// unit is a transaction.
type unit struct {
	db    *database
	waits *unit // for this one to end
	over  bool
}

func (db *database) begin() *unit { return &unit{db: db} }

// wait waits for another unit to end or for a chance that it has.
func (u *unit) wait(other *unit) error {
	for next := other; next != nil; next = next.waits {
		if next == u {
			return errDeadlock
		}
	}
	u.waits, u.db.waiting[u] = other, true
	u.db.changed.Broadcast()
	u.db.changed.Wait()
	u.waits = nil
	delete(u.db.waiting, u)
	return nil
}

func (u *unit) end(commit bool) {
	u.db.mu.Lock()
	defer u.db.mu.Unlock()
	u.over = true
	u.db.challenges = settle(u.db.challenges, u, commit)
	u.db.counters = settle(u.db.counters, u, commit)
	for s, by := range u.db.subjects {
		if by == u {
			delete(u.db.subjects, s)
		}
	}
	u.db.changed.Broadcast()
}

func settle[T any](rows []*row[T], u *unit, commit bool) []*row[T] {
	for _, r := range rows {
		if r.by == u {
			if commit {
				r.committed = r.pending
			}
			r.by, r.pending = nil, nil
		}
	}
	return slices.DeleteFunc(rows, func(r *row[T]) bool { return r.by == nil && r.committed == nil })
}

// seen is the version of r that a statement of u reads.
func (r *row[T]) seen(u *unit) *T {
	if r.by == u {
		return r.pending
	}
	return r.committed
}

// hold waits until u may write r.
func (r *row[T]) hold(u *unit) error {
	for r.by != nil && r.by != u {
		if err := u.wait(r.by); err != nil {
			return err
		}
	}
	return nil
}

// rewrite is UPDATE and, when set returns nil, DELETE. It returns the rows as it
// wrote them. taken reports a version that a unique index does not take beside
// the new one.
func rewrite[T any](u *unit, rows *[]*row[T], where func(*T) bool, set func(T) *T, taken func(changed, other *T) bool) ([]T, error) {
	u.db.mu.Lock()
	defer u.db.mu.Unlock()
	var found []*row[T] // as of the beginning of the statement
	for _, r := range *rows {
		if v := r.seen(u); v != nil && where(v) {
			found = append(found, r)
		}
	}
	var written []T
	for _, r := range found {
		if err := r.hold(u); err != nil {
			return nil, err
		}
		v := r.seen(u)
		if v == nil || !where(v) { // judged again
			continue
		}
		changed := set(*v)
		if changed != nil && taken != nil {
			if err := unique(u, rowsBeside(*rows, r), func(other *T) bool { return taken(changed, other) }); err != nil {
				return nil, err
			}
			written = append(written, *changed)
		} else {
			written = append(written, *v)
		}
		r.by, r.pending = u, changed
	}
	return written, nil
}

func rowsBeside[T any](rows []*row[T], r *row[T]) []*row[T] {
	return slices.DeleteFunc(slices.Clone(rows), func(other *row[T]) bool { return other == r })
}

// unique waits for every unit that holds a version in the way, and refuses one
// that is committed.
func unique[T any](u *unit, rows []*row[T], inTheWay func(*T) bool) error {
	for _, r := range rows {
		for r.by != nil && r.by != u && (r.pending != nil && inTheWay(r.pending) || r.committed != nil && inTheWay(r.committed)) {
			if err := u.wait(r.by); err != nil {
				return err
			}
		}
		if v := r.seen(u); v != nil && inTheWay(v) {
			return errUnique
		}
	}
	return nil
}

// insert is INSERT ... ON CONFLICT (key) DO UPDATE SET set WHERE where. It
// returns the row as it is afterwards, nil when where refused it.
func insert[T any](u *unit, rows *[]*row[T], value T, sameKey func(a, b *T) bool, where func(held *T) bool, set func(held T) T) (*T, error) {
	u.db.mu.Lock()
	defer u.db.mu.Unlock()
again:
	for _, r := range *rows {
		if r.by != nil && r.by != u {
			if r.pending != nil && sameKey(r.pending, &value) || r.committed != nil && sameKey(r.committed, &value) {
				if err := u.wait(r.by); err != nil {
					return nil, err
				}
				goto again
			}
			continue
		}
		held := r.seen(u)
		if held == nil || !sameKey(held, &value) {
			continue
		}
		if !where(held) {
			r.by, r.pending = u, held // locked, and as it was
			return nil, nil           //nolint:nilnil // no row is the answer of the statement
		}
		changed := set(*held)
		r.by, r.pending = u, &changed
		return &changed, nil
	}
	*rows = append(*rows, &row[T]{by: u, pending: &value})
	return &value, nil
}

// --- the statements of the contract ---

func (u *unit) lock(subject string) (int, error) {
	u.db.mu.Lock()
	defer u.db.mu.Unlock()
	for by := u.db.subjects[subject]; by != nil && by != u; by = u.db.subjects[subject] {
		if err := u.wait(by); err != nil {
			return 0, err
		}
	}
	u.db.subjects[subject] = u
	return 1, nil
}

func sameSlot(a, b *challenge.Record) bool { return slotOf(a) == slotOf(b) }

func (u *unit) create(r challenge.Record) (int, error) {
	r = cloneRecord(&r)
	_, err := insert(u, &u.db.challenges, r, sameSlot, func(*challenge.Record) bool { return true }, func(challenge.Record) challenge.Record { return r })
	return 1, err
}

func (u *unit) attempt(id string, handle keyring.Digest, perChallenge int, now time.Time) ([]challenge.Record, error) {
	return rewrite(u, &u.db.challenges, func(r *challenge.Record) bool {
		return r.ID == id && bytes.Equal(r.Token, handle) && r.ExpiresAt.After(now) && r.Attempts < perChallenge
	}, func(r challenge.Record) *challenge.Record { r.Attempts++; return &r }, distinct)
}

// distinct is a unique index that a change of no key column does not meet.
func distinct(changed, other *challenge.Record) bool { return sameSlot(changed, other) }

func (u *unit) clearSlot(at slot, but string) (int, error) {
	return u.delete(func(r *challenge.Record) bool { return slotOf(r) == at && r.ID != but })
}

func (u *unit) delete(where func(*challenge.Record) bool) (int, error) {
	gone, err := rewrite(u, &u.db.challenges, where, func(challenge.Record) *challenge.Record { return nil }, nil)
	return len(gone), err
}

func (u *unit) step(a *challenge.Advance, now time.Time) (int, error) {
	done, err := rewrite(u, &u.db.challenges, func(r *challenge.Record) bool {
		return r.ID == a.ID && bytes.Equal(r.Token, a.Token) && r.ExpiresAt.After(now) && !r.HardExpiresAt.Before(a.ExpiresAt) &&
			r.Subject == a.Subject && r.Session == a.Session
	}, func(r challenge.Record) *challenge.Record { r = stepped(r, a); r = cloneRecord(&r); return &r }, distinct)
	return len(done), err
}

func (u *unit) consume(id string, handle keyring.Digest, now time.Time) (int, error) {
	return u.delete(func(r *challenge.Record) bool {
		return r.ID == id && bytes.Equal(r.Token, handle) && r.ExpiresAt.After(now)
	})
}

// take is the upsert of a counter; without a row it is full.
func (u *unit) take(c challenge.Charge, now time.Time) (*counterRow, error) {
	fresh := counterRow{c.Counter, counted{1, now.Add(c.Window)}}
	return insert(u, &u.db.counters, fresh,
		func(a, b *counterRow) bool { return a.Counter == b.Counter },
		func(held *counterRow) bool { return !held.ends.After(now) || held.used < c.Limit },
		func(held counterRow) counterRow {
			if !held.ends.After(now) {
				return fresh
			}
			held.used++
			return held
		})
}

func (u *unit) giveBack(r challenge.Receipt) (int, error) {
	done, err := rewrite(u, &u.db.counters, func(c *counterRow) bool {
		return c.Counter == r.Counter && c.ends.Equal(r.WindowEnds) && c.used > 0
	}, func(c counterRow) *counterRow { c.used--; return &c }, nil)
	return len(done), err
}

// committed returns the rows that a statement of its own reads.
func committed[T any](db *database, rows *[]*row[T]) []*T {
	db.mu.Lock()
	defer db.mu.Unlock()
	out := make([]*T, 0, len(*rows))
	for _, r := range *rows {
		if r.committed != nil {
			out = append(out, r.committed) // a version is never written to
		}
	}
	return out
}

// --- the store ---

// statementStore is the contract as it is written: each method is the statements
// of its comment, in order, in one unit.
type statementStore struct {
	db      *database
	between func()        // after the first statement, before the unit ends
	explain func()        // between the rollback of a refused spend and the read that says why
	held    time.Duration // how long a unit stays open before it commits
	parts
}

// parts are what a store could leave out of the stated shapes.
type parts struct {
	createWithoutLock, advanceWithoutLock bool
	discardByClass                        bool // one DELETE per class, without the lock
	counterReadThenWritten                bool // SELECT, then UPDATE
	capAsASum                             bool // over the records of the subject
	chargesOutsideItsUnit                 bool // the charges of a Spend commit one by one
	falseAdvanceKeepsTheDelete            bool // no rollback after the UPDATE that affects no row
	lockedWithoutARead                    bool // a refused statement is OutcomeLocked
	advanceIgnoresSubject                 bool // the UPDATE without that condition
	advanceIgnoresSession                 bool
}

func newStatements(p parts, between func()) *statementStore {
	return &statementStore{db: newDatabase(), between: between, parts: p}
}

func call(f func()) {
	if f != nil {
		f()
	}
}

func (s *statementStore) commit(u *unit) {
	if s.held > 0 {
		time.Sleep(s.held) // so that callers who race overlap; no answer depends on it
	}
	u.end(true)
}

// run runs the statements of f in one unit, which f says to keep or not.
func (s *statementStore) run(f func(u *unit) (keep bool, err error)) error {
	u := s.db.begin()
	keep, err := f(u)
	if err != nil || !keep {
		u.end(false)
		return err
	}
	s.commit(u)
	return nil
}

func (s *statementStore) Create(_ context.Context, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	return s.run(func(u *unit) (bool, error) {
		if !s.createWithoutLock {
			if _, err := u.lock(r.Subject); err != nil {
				return false, err
			}
			call(s.between)
			_, err := u.create(r)
			return true, err
		}
		_, err := u.create(r)
		call(s.between)
		return true, err
	})
}

func (s *statementStore) Find(_ context.Context, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	if err := refuse(now); err != nil {
		return challenge.Record{}, err
	}
	for _, r := range committed(s.db, &s.db.challenges) {
		if digestIn(handles, r.Token) && r.ExpiresAt.After(now) {
			return cloneRecord(r), nil
		}
	}
	return notFound()
}

func (s *statementStore) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	if err := refuse(now, chargedSubjects(r.Charges)...); err != nil {
		return challenge.SpendResult{}, err
	}
	res := challenge.SpendResult{Outcome: challenge.OutcomeSpent}
	spent := false
	charges := r.Charges
	err := s.run(func(u *unit) (bool, error) {
		if s.capAsASum && len(charges) > 0 && s.sum(charges[0].Counter) >= charges[0].Limit {
			return false, nil
		}
		done, err := u.attempt(r.ID, r.Token, r.PerChallenge, now)
		if err != nil || len(done) == 0 {
			return false, err
		}
		call(s.between)
		res.Record = cloneRecord(&done[0])
		if s.capAsASum {
			charges = unlimited(charges)
		}
		if s.chargesOutsideItsUnit {
			spent = true
			return true, nil
		}
		res.Receipts, err = s.takeAll(u, charges, now, nil)
		spent = err == nil && len(res.Receipts) == len(charges)
		return spent, err
	})
	if err != nil {
		return challenge.SpendResult{}, err
	}
	if spent && s.chargesOutsideItsUnit {
		out, refused := s.Charge(ctx, charges, now)
		out.Record = res.Record
		return out, refused
	}
	if spent {
		return res, nil
	}
	call(s.explain)
	if s.lockedWithoutARead {
		return challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: now.Add(window)}, nil
	}
	for _, rec := range committed(s.db, &s.db.challenges) {
		if rec.ID != r.ID || !bytes.Equal(rec.Token, r.Token) || !rec.ExpiresAt.After(now) {
			continue
		}
		if rec.Attempts >= r.PerChallenge {
			return challenge.SpendResult{Outcome: challenge.OutcomeExhausted}, nil
		}
		return s.full(r.Charges, now), nil
	}
	return challenge.SpendResult{Outcome: challenge.OutcomeRefused}, nil
}

func unlimited(charges []challenge.Charge) []challenge.Charge {
	charges = slices.Clone(charges)
	for i := range charges {
		charges[i].Limit = 1 << 30
	}
	return charges
}

// sum is the cap a store must not use: the attempts on the open challenges.
func (s *statementStore) sum(c challenge.Counter) (n int) {
	for _, r := range committed(s.db, &s.db.challenges) {
		if r.Subject == c.Subject && r.Class == c.Class {
			n += r.Attempts
		}
	}
	return n
}

// takeAll runs one upsert per charge and stops at the first that affects no row.
// first runs after the first statement.
func (s *statementStore) takeAll(u *unit, charges []challenge.Charge, now time.Time, first func()) ([]challenge.Receipt, error) {
	var receipts []challenge.Receipt
	for i, c := range charges {
		done, err := u.take(c, now)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			call(first)
		}
		if done == nil {
			return receipts, nil
		}
		receipts = append(receipts, challenge.Receipt{Counter: c.Counter, WindowEnds: done.ends})
	}
	return receipts, nil
}

// full reads which of the charged counters are full now.
func (s *statementStore) full(charges []challenge.Charge, now time.Time) challenge.SpendResult {
	var res challenge.SpendResult
	for _, w := range committed(s.db, &s.db.counters) {
		for _, c := range charges {
			if w.Counter == c.Counter && w.ends.After(now) && w.used >= c.Limit {
				res.Outcome = challenge.OutcomeLocked
				if w.ends.After(res.RetryAt) {
					res.RetryAt = w.ends
				}
			}
		}
	}
	return res
}

func (s *statementStore) Charge(_ context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	if err := refuse(now, chargedSubjects(charges)...); err != nil {
		return challenge.SpendResult{}, err
	}
	res := challenge.SpendResult{Outcome: challenge.OutcomeSpent}
	first := s.between
	if s.counterReadThenWritten {
		// SELECT used, window_ends: judged here, and never again.
		if locked := s.full(charges, now); locked.Outcome == challenge.OutcomeLocked {
			return locked, nil
		}
		call(s.between)
		first, charges = nil, unlimited(charges)
	}
	spent := false
	err := s.run(func(u *unit) (_ bool, err error) {
		res.Receipts, err = s.takeAll(u, charges, now, first)
		spent = err == nil && len(res.Receipts) == len(charges)
		return spent, err
	})
	if err != nil {
		return challenge.SpendResult{}, err
	}
	if spent {
		return res, nil
	}
	call(s.explain)
	if s.lockedWithoutARead {
		return challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: now.Add(window)}, nil
	}
	return s.full(charges, now), nil
}

func (s *statementStore) refunds(u *unit, receipts []challenge.Receipt, first func()) error {
	for i, r := range receipts {
		if _, err := u.giveBack(r); err != nil {
			return err
		}
		if i == 0 {
			call(first)
		}
	}
	return nil
}

func (s *statementStore) Refund(_ context.Context, receipts []challenge.Receipt, now time.Time) error {
	if err := refuse(now, refundedSubjects(receipts)...); err != nil {
		return err
	}
	return s.run(func(u *unit) (bool, error) { return true, s.refunds(u, receipts, s.between) })
}

func (s *statementStore) Advance(_ context.Context, a challenge.Advance, now time.Time) (bool, error) {
	if err := refuse(now, append(refundedSubjects(a.Refund), a.Subject)...); err != nil {
		return false, err
	}
	applied := false
	err := s.run(func(u *unit) (bool, error) {
		if !s.advanceWithoutLock {
			if _, err := u.lock(a.Subject); err != nil {
				return false, err
			}
			call(s.between)
		}
		if _, err := u.clearSlot(slot{a.Subject, a.Class, a.Session}, a.ID); err != nil {
			return false, err
		}
		if s.advanceWithoutLock {
			call(s.between)
		}
		n, err := u.step(s.named(&a), now)
		if err != nil {
			return false, err
		}
		if n == 0 {
			return s.falseAdvanceKeepsTheDelete, nil
		}
		applied = true
		return true, s.refunds(u, a.Refund, nil)
	})
	return applied && err == nil, err
}

// named returns a with the owner that the UPDATE of this store compares: that of
// the record itself where it has no such condition.
func (s *statementStore) named(a *challenge.Advance) *challenge.Advance {
	out := *a
	for _, r := range committed(s.db, &s.db.challenges) {
		if r.ID == a.ID && s.advanceIgnoresSubject {
			out.Subject = r.Subject
		}
		if r.ID == a.ID && s.advanceIgnoresSession {
			out.Session = r.Session
		}
	}
	return &out
}

func (s *statementStore) Consume(_ context.Context, id string, handle keyring.Digest, refund []challenge.Receipt, now time.Time) (bool, error) {
	if err := refuse(now, refundedSubjects(refund)...); err != nil {
		return false, err
	}
	ended := false
	err := s.run(func(u *unit) (bool, error) {
		n, err := u.consume(id, handle, now)
		if err != nil || n == 0 {
			return false, err
		}
		call(s.between)
		ended = true
		return true, s.refunds(u, refund, nil)
	})
	return ended && err == nil, err
}

func (s *statementStore) Discard(_ context.Context, subject string, now time.Time) error {
	if err := refuse(now, subject); err != nil {
		return err
	}
	return s.run(func(u *unit) (bool, error) {
		if s.discardByClass {
			for i, class := range []challenge.Class{challenge.Recovery, challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp} {
				if _, err := u.delete(func(r *challenge.Record) bool { return r.Subject == subject && r.Class == class }); err != nil {
					return false, err
				}
				if i == 0 {
					call(s.between)
				}
			}
			return true, nil
		}
		if _, err := u.lock(subject); err != nil {
			return false, err
		}
		call(s.between)
		_, err := u.delete(func(r *challenge.Record) bool { return r.Subject == subject })
		return true, err
	})
}

// --- the tests ---

func statementHarness(p parts) Harness {
	return Harness{
		NewSubject: newSubject,
		New:        func(*testing.T) challenge.Store { return newStatements(p, nil) },
		Seam:       func(_ *testing.T, between func()) challenge.Store { return newStatements(p, between) },
	}
}

func TestStatedShapes_PassTheSuite(t *testing.T) {
	t.Parallel()
	t.Run("forced", func(t *testing.T) {
		t.Parallel()
		Suite(statementHarness(parts{}))(t)
	})
	t.Run("units held open", func(t *testing.T) {
		t.Parallel()
		for _, tc := range concurrent {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				s := newStatements(parts{}, nil)
				s.held = 5 * time.Millisecond
				tc.run(t, newProbeOf(t, s))
			})
		}
	})
}

func TestStatedShapes_WithoutAPartFail(t *testing.T) {
	t.Parallel()
	bad := func(name, fails string, p parts) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(statementHarness(p))}
	}
	// As its one statement invites: Create is named in Atomic, and only callers
	// who really race show that it is not. A meeting holds its unit open until the
	// move has come to the row.
	atomic := statementHarness(parts{createWithoutLock: true})
	atomic.Atomic = []string{"Create"}
	atomic.New = func(t *testing.T) challenge.Store {
		if strings.HasSuffix(t.Name(), "/ConcurrentCreateAndAdvance_OneSlot") {
			return &createHeldOpen{statementStore: newStatements(parts{createWithoutLock: true}, nil)}
		}
		return newStatements(parts{}, nil)
	}
	atomic.Seam = func(_ *testing.T, between func()) challenge.Store {
		s := newStatements(parts{}, between)
		return createAtomic{s}
	}
	mutant.Run(t,
		bad("CreateWithoutTheLock", "InterleavedCreate/AdvanceIntoTheSlot", parts{createWithoutLock: true}),
		mutant.Mutant{Name: "CreateWithoutTheLockNamedAtomic", Fails: "ConcurrentCreateAndAdvance_OneSlot", Suite: Suite(atomic)},
		bad("AdvanceWithoutTheLock", "InterleavedAdvance/OneSlot", parts{advanceWithoutLock: true}),
		bad("DiscardByClassWithoutTheLock", "InterleavedDiscard/AdvanceInside", parts{discardByClass: true}),
		bad("CounterSelectedThenUpdated", "InterleavedCharge/LastPlace", parts{counterReadThenWritten: true}),
		bad("CapAsASumOverRecords", "InterleavedSpend/LastPlace", parts{capAsASum: true}),
		bad("SpendChargesOutsideItsUnit", "SpendLocked_ChangesNothing", parts{chargesOutsideItsUnit: true}),
		bad("FalseAdvanceKeepsTheDelete", "AdvanceRefusals", parts{falseAdvanceKeepsTheDelete: true}),
		bad("AdvanceIgnoresSubject", "AdvanceOfAnotherSubjectRefused", parts{advanceIgnoresSubject: true}),
		bad("AdvanceIgnoresSession", "AdvanceOfAnotherSessionRefused", parts{advanceIgnoresSession: true}),
	)
}

// createAtomic never runs the seam inside Create.
type createAtomic struct{ *statementStore }

func (s createAtomic) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	quiet := *s.statementStore
	quiet.between = nil
	return quiet.Create(ctx, r, now)
}

// createHeldOpen holds the unit of each racing Create open until another unit
// waits for it, and each racing Advance back until a Create of its subject has
// written.
type createHeldOpen struct {
	*statementStore
	mu      sync.Mutex
	written map[string]chan struct{}
}

func (s *createHeldOpen) wrote(subject string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.written == nil {
		s.written = map[string]chan struct{}{}
	}
	if s.written[subject] == nil {
		s.written[subject] = make(chan struct{})
	}
	return s.written[subject]
}

func (s *createHeldOpen) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	if !atOnce() {
		return s.statementStore.Create(ctx, r, now)
	}
	return s.run(func(u *unit) (bool, error) {
		_, err := u.create(r)
		close(s.wrote(r.Subject))
		s.db.waitedFor(u)
		return true, err
	})
}

func (s *createHeldOpen) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	if atOnce() {
		wait(s.wrote(a.Subject))
	}
	return s.statementStore.Advance(ctx, a, now)
}

// waitedFor returns once another unit waits for u.
func (db *database) waitedFor(u *unit) {
	limit := time.AfterFunc(tooLate, func() { panic("nobody ever waited for the unit") })
	defer limit.Stop()
	db.mu.Lock()
	defer db.mu.Unlock()
	for {
		for w := range db.waiting {
			if w.waits == u {
				return
			}
		}
		db.changed.Wait()
	}
}

func TestStatedShapes_FreedCounterIsRefused(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"Spend", "Charge"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			if problem := freedCounter(t, method, parts{}); problem != "" {
				t.Error(problem)
			}
			if freedCounter(t, method, parts{lockedWithoutARead: true}) == "" {
				t.Error("a store that answers from the refused statement passes: the check proves nothing")
			}
		})
	}
}

// freedCounter gives an attempt back between the rollback of a refused call and
// the read that says why, and returns what is wrong with the answer.
func freedCounter(t *testing.T, method string, broken parts) string {
	t.Helper()
	s := newStatements(broken, nil)
	p := newProbeOf(t, s)
	r := p.made(t, challenge.StepUp, "family-1", exact)
	run := func(r *challenge.Record, charges []challenge.Charge) challenge.SpendResult {
		t.Helper()
		var res challenge.SpendResult
		var err error
		if method == "Spend" {
			res, err = s.Spend(p.ctx, challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: plenty, Charges: charges}, exact)
		} else {
			res, err = s.Charge(p.ctx, charges, exact)
		}
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	once := func(f func()) func() {
		return func() { s.explain = nil; f() }
	}

	// The only full counter gets a place back.
	free, full := p.session("family-1"), p.whole()
	p.take(t, free, 1, exact)
	receipts := p.take(t, full, 2, exact)
	charges := []challenge.Charge{charge(free, 9), charge(full, 2)}
	s.explain = once(func() { p.refund(t, receipts[:1], exact) })
	if res := run(&r, charges); res.Outcome != challenge.OutcomeRefused || !res.RetryAt.IsZero() || len(res.Receipts) != 0 {
		return fmt.Sprintf("the only full counter is free again: %+v, want OutcomeRefused", res)
	}
	p.holds(t, "a refused call", &r, exact)
	p.count(t, "a refused call", free, 1, exact)
	p.count(t, "the counter that got a place back", full, 1, exact)
	if res := run(&r, charges); res.Outcome != challenge.OutcomeSpent {
		return fmt.Sprintf("the same call again: %+v, want OutcomeSpent", res)
	}

	// Of two full counters the one that ends later gets a place back.
	p.subject = p.h.NewSubject(t)
	r = p.made(t, challenge.StepUp, "family-1", exact)
	early, late := p.session("family-1"), p.whole()
	p.take(t, early, 2, exact.Add(-time.Minute))
	receipts = p.take(t, late, 2, exact)
	s.explain = once(func() { p.refund(t, receipts[:1], exact) })
	if res := run(&r, []challenge.Charge{charge(early, 2), charge(late, 2)}); res.Outcome != challenge.OutcomeLocked || !same(res.RetryAt, exact.Add(-time.Minute).Add(window)) {
		return fmt.Sprintf("the later of two full counters is free again: %+v, want OutcomeLocked until the end of the other", res)
	}
	if method == "Charge" {
		return ""
	}

	// The challenge is consumed: that comes before the counters.
	r2 := r
	s.explain = once(func() { p.consume(t, "a live challenge", &r2, nil, exact, true) })
	if res := run(&r2, []challenge.Charge{charge(early, 2)}); res.Outcome != challenge.OutcomeRefused || !res.RetryAt.IsZero() {
		return fmt.Sprintf("the challenge is consumed by now: %+v, want OutcomeRefused", res)
	}
	return ""
}

// --- the measurement ---

// The instants of the measurement are whole seconds from one origin; now is 10,
// a window lasts 50 and every challenge lives until 100 and at most until 200.
func second(n int) time.Time { return exact.Add(time.Duration(n) * time.Second) }

type statement func(u *unit) (int, error)

func measuredRecord(id string, class challenge.Class, session string, attempts int) challenge.Record {
	return challenge.Record{
		ID: id, Token: keyring.Digest("t" + id), Subject: "u", Class: class, Session: session, Attempts: attempts,
		CreatedAt: second(0), ExpiresAt: second(100), HardExpiresAt: second(200),
	}
}

var measuredCounter = challenge.Counter{Subject: "u", Class: challenge.SignIn}

func lockSubject(u *unit) (int, error) { return u.lock("u") }

func creating(id string, class challenge.Class) statement {
	return func(u *unit) (int, error) { return u.create(measuredRecord(id, class, "", 0)) }
}

func spending(id string, perChallenge int) statement {
	return func(u *unit) (int, error) {
		done, err := u.attempt(id, keyring.Digest("t"+id), perChallenge, second(10))
		return len(done), err
	}
}

func taking(limit int) statement {
	return func(u *unit) (int, error) {
		done, err := u.take(challenge.Charge{Counter: measuredCounter, Limit: limit, Window: 50 * time.Second}, second(10))
		return one(done != nil), err
	}
}

func consuming(id string) statement {
	return func(u *unit) (int, error) { return u.consume(id, keyring.Digest("t"+id), second(10)) }
}

func refunding(ends int) statement {
	return func(u *unit) (int, error) {
		return u.giveBack(challenge.Receipt{Counter: measuredCounter, WindowEnds: second(ends)})
	}
}

// moving is the DELETE and the UPDATE of an Advance.
func moving(id, next string, class challenge.Class, reset bool) []statement {
	return []statement{
		func(u *unit) (int, error) { return u.clearSlot(slot{"u", class, ""}, id) },
		func(u *unit) (int, error) {
			return u.step(&challenge.Advance{
				ID: id, Subject: "u", Class: class, Token: keyring.Digest("t" + id), Next: keyring.Digest(next),
				ExpiresAt: second(150), ResetAttempts: reset,
			}, second(10))
		},
	}
}

func discarding(u *unit) (int, error) {
	return u.delete(func(r *challenge.Record) bool { return r.Subject == "u" })
}

func discardingClass(class challenge.Class) statement {
	return func(u *unit) (int, error) {
		return u.delete(func(r *challenge.Record) bool { return r.Class == class })
	}
}

func body(parts ...any) []statement {
	var out []statement
	for _, p := range parts {
		switch p := p.(type) {
		case []statement:
			out = append(out, p...)
		case statement:
			out = append(out, p)
		case func(u *unit) (int, error):
			out = append(out, p)
		}
	}
	return out
}

// spendingUnderASum is the UPDATE with the cap as a sum over sibling records in
// its WHERE. PostgreSQL computes the subquery with the snapshot of the
// statement.
func spendingUnderASum(id string) statement {
	return func(u *unit) (int, error) {
		sum := 0
		for _, r := range committed(u.db, &u.db.challenges) {
			sum += r.Attempts
		}
		if sum >= 5 {
			return 0, nil
		}
		return spending(id, plenty)(u)
	}
}

// measured is a pair of units that overlapped on PostgreSQL 17.12 at READ
// COMMITTED: A ran its statements and stayed open, B began, A committed, B
// finished. a and b are the rows each statement affected, ! an error that ended
// the unit. left is what was committed at the end: id, token, class and attempts
// of each record, and the count and the end of the counter.
type measured struct {
	name       string
	records    []challenge.Record
	used, ends int // of the counter; ends 0 for none
	runA, runB []statement
	a, b, left string
}

func measurements() []measured {
	const signIn, federated, stepUp, recovery = challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp, challenge.Recovery
	only := []challenge.Record{measuredRecord("a", signIn, "", 0)}
	two := []challenge.Record{only[0], measuredRecord("b", federated, "", 0)}
	return []measured{
		{name: "Create x Create, empty slot", runA: body(lockSubject, creating("a", signIn)), runB: body(lockSubject, creating("b", signIn)), a: "1 1", b: "1 1", left: "b tb 1 0"},
		{name: "Spend x Spend, last attempt of the challenge", records: only, runA: body(spending("a", 1)), runB: body(spending("a", 1)), a: "1", b: "0", left: "a ta 1 1"},
		{name: "Charge x Charge, fresh counter, limit 1", runA: body(taking(1)), runB: body(taking(1)), a: "1", b: "0", left: "k 1 60"},
		{name: "Charge x Charge, last place of an open window", used: 4, ends: 40, runA: body(taking(5)), runB: body(taking(5)), a: "1", b: "0", left: "k 5 40"},
		{name: "Charge x Charge, window that ended at now, limit 1", used: 5, ends: 10, runA: body(taking(1)), runB: body(taking(1)), a: "1", b: "0", left: "k 1 60"},
		{name: "Create x Spend of the replaced record", records: only, runA: body(lockSubject, creating("b", signIn)), runB: body(spending("a", 5)), a: "1 1", b: "0", left: "b tb 1 0"},
		{name: "Spend x Create", records: only, runA: body(spending("a", 5)), runB: body(lockSubject, creating("b", signIn)), a: "1", b: "1 1", left: "b tb 1 0"},
		{name: "Consume x Consume", records: only, runA: body(consuming("a")), runB: body(consuming("a")), a: "1", b: "0"},
		{name: "Consume x Spend", records: only, runA: body(consuming("a")), runB: body(spending("a", 5)), a: "1", b: "0"},
		{name: "Consume x Create", records: only, runA: body(consuming("a")), runB: body(lockSubject, creating("b", signIn)), a: "1", b: "1 1", left: "b tb 1 0"},
		{name: "Consume x Advance", records: only, runA: body(consuming("a")), runB: body(lockSubject, moving("a", "tn", recovery, true)), a: "1", b: "1 0 0"},
		{name: "Advance x Consume of the old token", records: only, runA: body(lockSubject, moving("a", "tn", recovery, true)), runB: body(consuming("a")), a: "1 0 1", b: "0", left: "a tn 4 0"},
		{name: "Advance x Advance of one token", records: only, runA: body(lockSubject, moving("a", "t1", recovery, true)), runB: body(lockSubject, moving("a", "t2", recovery, true)), a: "1 0 1", b: "1 0 0", left: "a t1 4 0"},
		{name: "Advance x Advance, two records into one slot", records: two, runA: body(lockSubject, moving("a", "t1", recovery, true)), runB: body(lockSubject, moving("b", "t2", recovery, true)), a: "1 0 1", b: "1 1 1", left: "b t2 4 0"},
		{name: "the same without the subject lock", records: two, runA: moving("a", "t1", recovery, true), runB: moving("b", "t2", recovery, true), a: "0 1", b: "0 !", left: "a t1 4 0, b tb 2 0"},
		{name: "Spend x Advance that keeps the count", records: only, runA: body(spending("a", 5)), runB: body(lockSubject, moving("a", "tn", signIn, false)), a: "1", b: "1 0 1", left: "a tn 1 1"},
		{name: "Advance x Spend of the old token", records: only, runA: body(lockSubject, moving("a", "tn", signIn, false)), runB: body(spending("a", 5)), a: "1 0 1", b: "0", left: "a tn 1 0"},
		{name: "Advance out of the slot x Create", records: only, runA: body(lockSubject, moving("a", "tn", recovery, true)), runB: body(lockSubject, creating("b", signIn)), a: "1 0 1", b: "1 1", left: "a tn 4 0, b tb 1 0"},
		{name: "Create x Discard", runA: body(lockSubject, creating("a", signIn)), runB: body(lockSubject, discarding), a: "1 1", b: "1 1"},
		{name: "the same without the subject lock in Discard", runA: body(lockSubject, creating("a", signIn)), runB: body(discarding), a: "1 1", b: "0", left: "a ta 1 0"},
		{name: "Advance x Discard", records: two, runA: body(lockSubject, moving("a", "tn", recovery, true)), runB: body(lockSubject, discarding), a: "1 0 1", b: "1 2"},
		{name: "Refund x Refund, one left", used: 1, ends: 40, runA: body(refunding(40)), runB: body(refunding(40)), a: "1", b: "0", left: "k 0 40"},
		{name: "Charge into a new window x Refund of the old", used: 3, ends: 10, runA: body(taking(5)), runB: body(refunding(10)), a: "1", b: "0", left: "k 1 60"},
		{name: "Refund x Charge at the limit", used: 5, ends: 40, runA: body(refunding(40)), runB: body(taking(5)), a: "1", b: "1", left: "k 5 40"},
		{
			name: "a cap of 5 as a sum over sibling records, 4 taken", records: []challenge.Record{measuredRecord("a", stepUp, "s1", 2), measuredRecord("b", stepUp, "s2", 2)},
			runA: body(spendingUnderASum("a")), runB: body(spendingUnderASum("b")), a: "1", b: "1", left: "a ta 3 3, b tb 3 3",
		},
		{name: "Discard class by class without the lock x Advance", records: only, runA: body(discardingClass(recovery)), runB: moving("a", "tn", recovery, true), a: "0", b: "0 1", left: "a tn 4 0"},
		{name: "Create x Advance into that slot, empty", records: only, runA: body(lockSubject, creating("b", recovery)), runB: body(lockSubject, moving("a", "tn", recovery, true)), a: "1 1", b: "1 1 1", left: "a tn 4 0"},
		{name: "the same without the subject lock in Create", records: only, runA: body(creating("b", recovery)), runB: body(lockSubject, moving("a", "tn", recovery, true)), a: "1", b: "1 0 !", left: "a ta 1 0, b tb 4 0"},
		{name: "Advance into the slot x Create there", records: only, runA: body(lockSubject, moving("a", "tn", recovery, true)), runB: body(lockSubject, creating("b", recovery)), a: "1 0 1", b: "1 1", left: "b tb 4 0"},
		{name: "the same without the subject lock in the later Create", records: only, runA: body(lockSubject, moving("a", "tn", recovery, true)), runB: body(creating("b", recovery)), a: "1 0 1", b: "1", left: "b tb 4 0"},
		{
			name: "Create over a held slot without the subject lock x Advance into it", records: []challenge.Record{only[0], measuredRecord("c", recovery, "", 0)},
			runA: body(creating("b", recovery)), runB: body(lockSubject, moving("a", "tn", recovery, true)), a: "1", b: "1 1 1", left: "a tn 4 0",
		},
		{name: "Charge into a new window x Consume that carries a receipt of the old", records: only, used: 3, ends: 10, runA: body(taking(5)), runB: body(consuming("a"), refunding(10)), a: "1", b: "1 0", left: "k 1 60"},
		{name: "Charge into a new window x Advance that carries a receipt of the old", records: only, used: 3, ends: 10, runA: body(taking(5)), runB: body(lockSubject, moving("a", "tn", signIn, true), refunding(10)), a: "1", b: "1 0 1 0", left: "a tn 1 0, k 1 60"},
	}
}

func (m *measured) open() *database {
	db := newDatabase()
	for i := range m.records {
		db.challenges = append(db.challenges, &row[challenge.Record]{committed: &m.records[i]})
	}
	if m.ends != 0 {
		db.counters = append(db.counters, &row[counterRow]{committed: &counterRow{measuredCounter, counted{m.used, second(m.ends)}}})
	}
	return db
}

// left writes the committed rows as the measurement does.
func (db *database) left() string {
	records := committed(db, &db.challenges)
	out := make([]string, 0, len(records)+1)
	for _, r := range records {
		out = append(out, fmt.Sprintf("%s %s %d %d", r.ID, string(r.Token), r.Class, r.Attempts))
	}
	sort.Strings(out)
	for _, c := range committed(db, &db.counters) {
		out = append(out, fmt.Sprintf("k %d %d", c.used, int(c.ends.Sub(second(0))/time.Second)))
	}
	return strings.Join(out, ", ")
}

// execute runs statements and returns the rows each affected. An error ends the
// unit.
func execute(u *unit, statements []statement) string {
	var out []string
	for _, s := range statements {
		n, err := s(u)
		if err != nil {
			u.end(false)
			return strings.Join(append(out, "!"), " ")
		}
		out = append(out, fmt.Sprint(n))
	}
	return strings.Join(out, " ")
}

// overlap runs b while the unit of a is open, and ends a when b has finished or
// waits for it.
func overlap(db *database, a, b []statement, endOfA func(u *unit)) (gotA, gotB string) {
	ua, ub := db.begin(), db.begin()
	gotA = execute(ua, a)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if gotB = execute(ub, b); !strings.HasSuffix(gotB, "!") {
			ub.end(true)
		}
		db.mu.Lock()
		defer db.mu.Unlock()
		db.changed.Broadcast()
	}()
	db.mu.Lock()
	for ub.waits == nil && !ub.over {
		db.changed.Wait()
	}
	db.mu.Unlock()
	endOfA(ua)
	<-done
	return gotA, gotB
}

func TestStatedShapes_ModelAgreesWithPostgreSQL(t *testing.T) {
	t.Parallel()
	pairs := measurements()
	for i := range pairs {
		m := &pairs[i]
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			db := m.open()
			a, b := overlap(db, m.runA, m.runB, func(u *unit) { u.end(true) })
			if a != m.a || b != m.b || db.left() != m.left {
				t.Errorf("the model: A %q, B %q, left %q; PostgreSQL: A %q, B %q, left %q", a, b, db.left(), m.a, m.b, m.left)
			}
		})
	}
	// Consume and then Discard in one unit, against a Create of the subject: the
	// database ends one of the two, and nothing of that one is kept.
	t.Run("deadlock", func(t *testing.T) {
		t.Parallel()
		m := measured{records: []challenge.Record{measuredRecord("a", challenge.SignIn, "", 0)}}
		db := m.open()
		var rest string
		first, second := overlap(db, body(consuming("a")), body(lockSubject, creating("b", challenge.SignIn)), func(u *unit) {
			if rest = execute(u, body(lockSubject, discarding)); !strings.HasSuffix(rest, "!") {
				u.end(true)
			}
		})
		ended := one(strings.HasSuffix(rest, "!")) + one(strings.HasSuffix(second, "!"))
		if first != "1" || ended != 1 {
			t.Fatalf("A %q then %q, B %q: exactly one of the two must end", first, rest, second)
		}
		if left := db.left(); left != "" && left != "b tb 1 0" {
			t.Errorf("left %q: a part of the unit that was ended is kept", left)
		}
	})
	if len(pairs)+1 != 34 {
		t.Errorf("%d pairs, want the 34 that were measured", len(pairs)+1)
	}
	// Two refused spends, each rolled back before a refund commits and the read
	// says why.
	for name, tc := range map[string]struct {
		m    measured
		run  []statement
		got  string
		live bool
	}{
		"Charge": {measured{used: 5, ends: 40}, body(taking(5)), "0", false},
		"Spend":  {measured{records: []challenge.Record{measuredRecord("a", challenge.SignIn, "", 0)}, used: 5, ends: 40}, body(spending("a", 5), taking(5)), "1 0", true},
	} {
		db := tc.m.open()
		u := db.begin()
		if got := execute(u, tc.run); got != tc.got {
			t.Errorf("%s: %q, want %q", name, got, tc.got)
		}
		u.end(false)
		u = db.begin()
		if got := execute(u, body(refunding(40))); got != "1" {
			t.Errorf("%s: the refund affected %q", name, got)
		}
		u.end(true)
		want := "k 4 40"
		if tc.live {
			want = "a ta 1 0, " + want
		}
		if got := db.left(); got != want {
			t.Errorf("%s: the read sees %q, want %q", name, got, want)
		}
	}
}
