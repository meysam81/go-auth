package challengetest

import (
	"bytes"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

type (
	createFunc  = func(s *brokenStore, r challenge.Record, now time.Time) error
	findFunc    = func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error)
	spendFunc   = func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error)
	advanceFunc = func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error)
	consumeFunc = func(s *brokenStore, c consumption, now time.Time) (bool, error)
	chargeFunc  = func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error)
	refundFunc  = func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error
	discardFunc = func(s *brokenStore, subject string, now time.Time) error
)

// --- Create ---

// createEdited stores another record than the one given.
func createEdited(edit func(r *challenge.Record)) createFunc {
	return func(s *brokenStore, r challenge.Record, now time.Time) error {
		r = cloneRecord(&r)
		edit(&r)
		return s.rightCreate(r, now)
	}
}

// createClearing also removes the records that also names.
func createClearing(also func(r, held *challenge.Record) bool) createFunc {
	return func(s *brokenStore, r challenge.Record, now time.Time) error {
		if err := refuse(now, r.Subject); err != nil {
			return err
		}
		s.mu.Lock()
		maps.DeleteFunc(s.records, func(_ slot, held *challenge.Record) bool { return also(&r, held) })
		s.mu.Unlock()
		return s.rightCreate(r, now)
	}
}

// createOnlyIf refuses the records allowed does not take.
func createOnlyIf(allowed func(s *brokenStore, r *challenge.Record, now time.Time) bool) createFunc {
	return func(s *brokenStore, r challenge.Record, now time.Time) error {
		s.mu.Lock()
		ok := allowed(s, &r, now)
		s.mu.Unlock()
		if !ok && refuse(now, r.Subject) == nil {
			return errors.New("constraint violated")
		}
		return s.rightCreate(r, now)
	}
}

// createAccepting takes subjects that are for no store to hold.
func createAccepting(r func(subject string) bool) createFunc {
	return func(s *brokenStore, rec challenge.Record, now time.Time) error {
		if !r(rec.Subject) || now.IsZero() {
			return s.rightCreate(rec, now)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.put(rec)
		return nil
	}
}

func createTwice(s *brokenStore, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beside(r)
	return nil
}

// createKeeps is an upsert that leaves one field of the challenge it replaces:
// always, or only where the new value is empty.
func createKeeps(field string, over overwritten) createFunc {
	return func(s *brokenStore, r challenge.Record, now time.Time) error {
		s.mu.Lock()
		if held := s.records[slotOf(&r)]; held != nil {
			old := cloneRecord(held)
			keep(reflect.ValueOf(&r).Elem().FieldByName(field), reflect.ValueOf(old).FieldByName(field), over)
		}
		s.mu.Unlock()
		return s.rightCreate(r, now)
	}
}

// advanceKeeps is a step that leaves one field of the challenge as it was.
func advanceKeeps(field string, over overwritten) advanceFunc {
	of := field
	if field == "Next" {
		of = "Token"
	}
	return advanceEdited(func(s *brokenStore, a *challenge.Advance) {
		if r := s.byID(a.ID); r != nil {
			old := cloneRecord(r)
			keep(reflect.ValueOf(a).Elem().FieldByName(field), reflect.ValueOf(old).FieldByName(of), over)
		}
	})
}

// overwritten tells which new values a broken store drops for the old one.
type overwritten func(value reflect.Value) bool

func anything(reflect.Value) bool     { return true }
func absent(value reflect.Value) bool { return value.IsZero() }
func blank(value reflect.Value) bool {
	return value.Kind() == reflect.Slice && !value.IsNil() && value.Len() == 0
}
func nothing(value reflect.Value) bool { return absent(value) || blank(value) }

func keep(value, old reflect.Value, over overwritten) {
	if over(value) {
		value.Set(old)
	}
}

// forgotten are the stores that forget one column. A field that is added to
// Record gets one without being named here.
func forgotten() []broken {
	var rows []broken
	record := reflect.TypeFor[challenge.Record]()
	for i := range record.NumField() {
		switch field := record.Field(i).Name; field {
		case "Subject", "Class", "Session": // the slot: they are equal
		default:
			rows = append(rows, broken{name: "CreateKeeps" + field, fails: "CreateReplacesEveryColumn", faults: faults{create: createKeeps(field, anything)}})
		}
	}
	for _, field := range []string{"Stage", "Since", "Methods", "Proofs", "Facts"} {
		rows = append(rows, broken{name: "CreateKeepsOverEmpty" + field, fails: "CreateReplacesEveryColumn", faults: faults{create: createKeeps(field, nothing)}})
	}
	for _, field := range []string{"Next", "Stage", "Methods", "Proofs", "ExpiresAt"} {
		rows = append(rows, broken{name: "AdvanceKeeps" + field, fails: "AdvanceWritesTheWholeStep", faults: faults{advance: advanceKeeps(field, anything)}})
	}
	for _, field := range []string{"Stage", "Methods", "Proofs", "Facts"} {
		rows = append(rows, broken{name: "AdvanceKeepsOverEmpty" + field, fails: "AdvanceWritesEmptyValues", faults: faults{advance: advanceKeeps(field, nothing)}})
	}
	// A slice is empty in two forms, and a store can know one of them only.
	for _, field := range []string{"Methods", "Proofs", "Facts"} {
		for form, over := range map[string]overwritten{"Nil": absent, "Blank": blank} {
			rows = append(rows,
				broken{name: "CreateKeepsOver" + form + field, fails: "CreateReplacesEveryColumn", faults: faults{create: createKeeps(field, over)}},
				broken{name: "AdvanceKeepsOver" + form + field, fails: "AdvanceWritesEmptyValues", faults: faults{advance: advanceKeeps(field, over)}})
		}
	}
	return rows
}

// createReadsThenInserts is a look for the holder of the slot, then an insert
// when there was none.
func createReadsThenInserts(s *brokenStore, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	s.mu.Lock()
	held := s.records[slotOf(&r)] != nil
	s.mu.Unlock()
	s.pause(r.Subject)
	if held {
		return s.rightCreate(r, now)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beside(r)
	return nil
}

// createDropsTheHolder reads the id of the holder and removes that record
// wherever it is by then.
func createDropsTheHolder(s *brokenStore, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	s.mu.Lock()
	id := ""
	if held := s.records[slotOf(&r)]; held != nil {
		id = held.ID
	}
	s.mu.Unlock()
	s.pause(r.Subject)
	s.mu.Lock()
	s.drop(id)
	s.mu.Unlock()
	return s.rightCreate(r, now)
}

// createWithoutTheLock is the one statement of the contract without the subject's
// lock: until it commits, a unique index sees the row and no other caller does.
func createWithoutTheLock(s *brokenStore, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	at := slotOf(&r)
	s.mu.Lock()
	s.inserting[at] = s.records[at] == nil // over a held row it waits for the row
	s.mu.Unlock()
	s.pause(r.Subject)
	err := s.rightCreate(r, now)
	s.mu.Lock()
	delete(s.inserting, at)
	s.mu.Unlock()
	return err
}

// createTakesTheStaleCount carries what was spent on the holder since it was
// read over to the new record.
func createTakesTheStaleCount(s *brokenStore, r challenge.Record, now time.Time) error {
	if err := refuse(now, r.Subject); err != nil {
		return err
	}
	count := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		if held := s.records[slotOf(&r)]; held != nil {
			return held.Attempts
		}
		return 0
	}
	before := count()
	s.pause(r.Subject)
	r.Attempts += count() - before
	return s.rightCreate(r, now)
}

func inUTC(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

// sameFolded reports whether two strings that differ are one under a collation.
func sameFolded(a, b string) bool { return a != b && strings.EqualFold(a, b) }

func sameTrimmed(a, b string) bool { return a != b && strings.TrimSpace(a) == strings.TrimSpace(b) }

// createSessionsAs and createSubjectsAs hold one record for the names same takes
// for one another.
func createSessionsAs(same func(a, b string) bool) createFunc {
	return createClearing(func(r, held *challenge.Record) bool {
		return held.Subject == r.Subject && held.Class == r.Class && same(held.Session, r.Session)
	})
}

func createSubjectsAs(same func(a, b string) bool) createFunc {
	return createClearing(func(r, held *challenge.Record) bool {
		return held.Class == r.Class && held.Session == r.Session && same(held.Subject, r.Subject)
	})
}

// createCutting cuts a value as a column that is too narrow does.
func createCutting(what func(r *challenge.Record) *string) createFunc {
	return createEdited(func(r *challenge.Record) {
		if v := what(r); len(*v) >= 64 { // the longest values only
			*v = (*v)[:len(*v)-1]
		}
	})
}

// --- Find ---

func findAmong(pick func(handles []keyring.Digest) []keyring.Digest) findFunc {
	return func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
		return s.rightFind(pick(handles), now)
	}
}

// findWhere answers any live record that matches.
func findWhere(matches func(r *challenge.Record, handles []keyring.Digest) bool) findFunc {
	return func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
		if now.IsZero() {
			return s.rightFind(handles, now)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, r := range s.records {
			if r.ExpiresAt.After(now) && matches(r, handles) {
				return cloneRecord(r), nil
			}
		}
		return notFound()
	}
}

func findExpiredHidesLive(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	s.mu.Lock()
	for _, d := range handles {
		for _, r := range s.records {
			if bytes.Equal(r.Token, d) && !r.ExpiresAt.After(now) {
				s.mu.Unlock()
				return notFound()
			}
		}
	}
	s.mu.Unlock()
	return s.rightFind(handles, now)
}

func findCounts(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
	r, err := s.rightFind(handles, now)
	if err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		stored := cloneRecord(&r)
		stored.Attempts++
		s.put(stored)
	}
	return r, err
}

// --- Spend ---

// spendAsking passes on another request.
func spendAsking(edit func(s *brokenStore, r *challenge.SpendRequest, now time.Time)) spendFunc {
	return func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
		if !now.IsZero() {
			s.mu.Lock()
			edit(s, &r, now)
			s.mu.Unlock()
		}
		return s.rightSpend(r, now)
	}
}

// spendAnswering does something after the right call and edits its answer.
func spendAnswering(edit func(s *brokenStore, r challenge.SpendRequest, now time.Time, res *challenge.SpendResult)) spendFunc {
	return func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
		res, err := s.rightSpend(r, now)
		if err == nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			edit(s, r, now, &res)
		}
		return res, err
	}
}

// spendLockedFirst looks at the counters before it looks at the challenge.
func spendLockedFirst(hide challenge.Outcome) spendFunc {
	return spendAnswering(func(s *brokenStore, r challenge.SpendRequest, now time.Time, res *challenge.SpendResult) {
		if full := s.locked(r.Charges, now); res.Outcome == hide && full.Outcome == challenge.OutcomeLocked {
			*res = full
		}
	})
}

// retryAt returns another end of the charged windows.
func retryAt(pick func(ends []counted, charges []challenge.Charge) time.Time) func(s *brokenStore, charges []challenge.Charge, res *challenge.SpendResult) {
	return func(s *brokenStore, charges []challenge.Charge, res *challenge.SpendResult) {
		if res.Outcome != challenge.OutcomeLocked {
			return
		}
		ends := make([]counted, len(charges))
		for i, c := range charges {
			ends[i] = s.counters[c.Counter]
		}
		res.RetryAt = pick(ends, charges)
	}
}

var earliest = retryAt(func(ends []counted, charges []challenge.Charge) time.Time {
	var first time.Time
	for i, w := range ends {
		if w.used >= charges[i].Limit && (first.IsZero() || w.ends.Before(first)) {
			first = w.ends
		}
	}
	return first
})

var latestOfAny = retryAt(func(ends []counted, _ []challenge.Charge) time.Time {
	var last time.Time
	for _, w := range ends {
		if w.ends.After(last) {
			last = w.ends
		}
	}
	return last
})

// spendBySum holds the cap against the attempts on the open challenges of the
// subject. The counter is written, and nothing reads it.
func spendBySum(pauses bool) spendFunc {
	return func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
		s.mu.Lock()
		rec, live := s.live(r.ID, r.Token, now)
		sum := 0
		for _, other := range s.records {
			if live && other.Subject == rec.Subject && other.Class == rec.Class {
				sum += other.Attempts
			}
		}
		s.mu.Unlock()
		if !live || len(r.Charges) == 0 {
			return s.rightSpend(r, now)
		}
		if sum >= r.Charges[0].Limit {
			return challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: now.Add(r.Charges[0].Window)}, nil
		}
		if pauses {
			s.pause(rec.Subject)
		}
		r.Charges = slices.Clone(r.Charges)
		for i := range r.Charges {
			r.Charges[i].Limit = 1 << 30
		}
		return s.rightSpend(r, now)
	}
}

// spendInSteps reads the challenge and the counters, pauses, and calls write.
func spendInSteps(write func(s *brokenStore, rec challenge.Record, charges []challenge.Charge, read []counted) (attempts int)) spendFunc {
	return func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
		s.mu.Lock()
		rec, live := s.live(r.ID, r.Token, now)
		free := live && rec.Attempts < r.PerChallenge && s.locked(r.Charges, now).Outcome != challenge.OutcomeLocked
		read := s.windows(r.Charges, now)
		s.mu.Unlock()
		if !free || refuse(now, chargedSubjects(r.Charges)...) != nil {
			return s.rightSpend(r, now)
		}
		s.pause(rec.Subject)
		s.mu.Lock()
		defer s.mu.Unlock()
		res := challenge.SpendResult{Outcome: challenge.OutcomeSpent, Record: cloneRecord(&rec)}
		res.Record.Attempts = write(s, rec, r.Charges, read)
		for i, c := range r.Charges {
			res.Receipts = append(res.Receipts, challenge.Receipt{Counter: c.Counter, WindowEnds: read[i].ends})
		}
		return res, nil
	}
}

// windows returns the counters as an attempt at now would find them.
func (s *brokenStore) windows(charges []challenge.Charge, now time.Time) []counted {
	out := make([]counted, len(charges))
	for i, c := range charges {
		if out[i] = s.counters[c.Counter]; !out[i].ends.After(now) {
			out[i] = counted{ends: now.Add(c.Window)}
		}
	}
	return out
}

// add counts one attempt in what the counters hold by now, without a look at the
// limit.
func (s *brokenStore) add(charges []challenge.Charge, read []counted) {
	for i, c := range charges {
		w := s.counters[c.Counter]
		if !w.ends.Equal(read[i].ends) {
			w = counted{ends: read[i].ends}
		}
		w.used++
		s.set(c.Counter, w)
	}
}

// addStale writes what was read plus one.
func (s *brokenStore) addStale(charges []challenge.Charge, read []counted) {
	for i, c := range charges {
		s.set(c.Counter, counted{used: read[i].used + 1, ends: read[i].ends})
	}
}

// spendReadsThenWrites compares the count it read, and adds to the one there is.
var spendReadsThenWrites = spendInSteps(func(s *brokenStore, rec challenge.Record, charges []challenge.Charge, read []counted) int {
	s.add(charges, read)
	s.edit(rec.ID, func(r *challenge.Record) { r.Attempts++ })
	return rec.Attempts + 1
})

// spendWritesBack writes the whole record as it was read, over whatever holds its
// slot by then.
var spendWritesBack = spendInSteps(func(s *brokenStore, rec challenge.Record, charges []challenge.Charge, read []counted) int {
	s.add(charges, read)
	rec.Attempts++
	s.drop(rec.ID)
	s.put(rec)
	return rec.Attempts
})

// spendWritesStaleCounter is right about the challenge and overwrites the counter.
var spendWritesStaleCounter = spendInSteps(func(s *brokenStore, rec challenge.Record, charges []challenge.Charge, read []counted) int {
	s.addStale(charges, read)
	rec.Attempts++
	s.put(rec)
	return rec.Attempts
})

// --- Charge ---

func chargeAnswering(edit func(s *brokenStore, charges []challenge.Charge, now time.Time, res *challenge.SpendResult)) chargeFunc {
	return func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
		res, err := s.rightCharge(charges, now)
		if err == nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			edit(s, charges, now, &res)
		}
		return res, err
	}
}

func chargesOneByOne(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	var all challenge.SpendResult
	for i := range charges {
		res, err := s.rightCharge(charges[i:i+1], now)
		if err != nil || res.Outcome != challenge.OutcomeSpent {
			return res, err
		}
		all.Outcome, all.Receipts = res.Outcome, append(all.Receipts, res.Receipts...)
	}
	return all, nil
}

// chargePreparing changes the counters before the right call.
func chargePreparing(prepare func(s *brokenStore, c challenge.Charge, w counted, now time.Time) counted) chargeFunc {
	return func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
		if !now.IsZero() {
			s.mu.Lock()
			for _, c := range charges {
				if w, ok := s.counters[c.Counter]; ok {
					s.set(c.Counter, prepare(s, c, w, now))
				}
			}
			s.mu.Unlock()
		}
		return s.rightCharge(charges, now)
	}
}

// keyedBy returns Charge and Refund whose counters lose a part of their key.
func keyedBy(edit func(c *challenge.Counter)) faults {
	return faults{
		charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			asked := charges
			charges = slices.Clone(charges)
			for i := range charges {
				edit(&charges[i].Counter)
			}
			res, err := s.rightCharge(charges, now)
			for i := range res.Receipts {
				res.Receipts[i].Counter = asked[i].Counter
			}
			return res, err
		},
		refund: func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
			receipts = slices.Clone(receipts)
			for i := range receipts {
				edit(&receipts[i].Counter)
			}
			return s.rightRefund(receipts, now)
		},
	}
}

// chargeInSteps reads the counters, pauses, and calls write.
func chargeInSteps(only func(read counted, fresh bool) bool, write func(s *brokenStore, charges []challenge.Charge, read []counted)) chargeFunc {
	return func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
		s.mu.Lock()
		_, known := s.counters[charges[0].Counter]
		read := s.windows(charges, now)
		free := !now.IsZero() && refuseSubjects(chargedSubjects(charges)...) == nil &&
			s.locked(charges, now).Outcome != challenge.OutcomeLocked && only(read[0], !known)
		s.mu.Unlock()
		if !free {
			return s.rightCharge(charges, now)
		}
		s.pause(counterKey(charges[0].Counter))
		s.mu.Lock()
		defer s.mu.Unlock()
		write(s, charges, read)
		res := challenge.SpendResult{Outcome: challenge.OutcomeSpent}
		for i, c := range charges {
			res.Receipts = append(res.Receipts, challenge.Receipt{Counter: c.Counter, WindowEnds: read[i].ends})
		}
		return res, nil
	}
}

func always(counted, bool) bool               { return true }
func whenFresh(_ counted, fresh bool) bool    { return fresh }
func whenEnded(read counted, fresh bool) bool { return !fresh && read.used == 0 }

var chargeReadsThenWrites = chargeInSteps(always, (*brokenStore).add)

// --- Refund, alone and carried ---

type giving = func(s *brokenStore, receipts []challenge.Receipt)

func giveIgnoringTheWindow(s *brokenStore, receipts []challenge.Receipt) {
	for _, r := range receipts {
		if w := s.counters[r.Counter]; w.used > 0 {
			s.set(r.Counter, counted{w.used - 1, w.ends})
		}
	}
}

func giveBelowZero(s *brokenStore, receipts []challenge.Receipt) {
	for _, r := range receipts {
		if w := s.counters[r.Counter]; w.ends.Equal(r.WindowEnds) {
			s.set(r.Counter, counted{w.used - 1, w.ends})
		}
	}
}

func refundBy(give giving) refundFunc {
	return func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
		if err := refuse(now, refundedSubjects(receipts)...); err != nil {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		give(s, receipts)
		return nil
	}
}

func advanceGiving(give giving) advanceFunc {
	return func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
		if err := refuse(now, refundedSubjects(a.Refund)...); err != nil {
			return false, err
		}
		receipts := a.Refund
		a.Refund = nil
		ok, err := s.rightAdvance(a, now)
		if ok {
			s.mu.Lock()
			defer s.mu.Unlock()
			give(s, receipts)
		}
		return ok, err
	}
}

func consumeGiving(give giving) consumeFunc {
	return func(s *brokenStore, c consumption, now time.Time) (bool, error) {
		if err := refuse(now, refundedSubjects(c.refund)...); err != nil {
			return false, err
		}
		receipts := c.refund
		c.refund = nil
		ok, err := s.rightConsume(c, now)
		if ok {
			s.mu.Lock()
			defer s.mu.Unlock()
			give(s, receipts)
		}
		return ok, err
	}
}

// stale reports whether a receipt gives nothing back.
func (s *brokenStore) stale(receipts []challenge.Receipt) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(receipts, func(r challenge.Receipt) bool {
		w := s.counters[r.Counter]
		return w.used == 0 || !w.ends.Equal(r.WindowEnds)
	})
}

// refundInSteps reads the counter of the one receipt, pauses, and calls write.
func refundInSteps(write func(s *brokenStore, c challenge.Counter, read counted)) refundFunc {
	return func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
		if err := refuse(now, refundedSubjects(receipts)...); err != nil {
			return err
		}
		for _, r := range receipts {
			s.mu.Lock()
			read := s.counters[r.Counter]
			s.mu.Unlock()
			if read.used == 0 || !read.ends.Equal(r.WindowEnds) {
				continue
			}
			s.pause(counterKey(r.Counter))
			s.mu.Lock()
			write(s, r.Counter, read)
			s.mu.Unlock()
		}
		return nil
	}
}

var refundReadsThenWrites = refundInSteps(func(s *brokenStore, c challenge.Counter, read counted) {
	w := s.counters[c]
	if w.ends.Equal(read.ends) {
		w.used--
		s.set(c, w)
	}
})

var refundWritesStaleCount = refundInSteps(func(s *brokenStore, c challenge.Counter, read counted) {
	if s.counters[c].ends.Equal(read.ends) {
		s.set(c, counted{read.used - 1, read.ends})
	}
})

var refundChecksTheWindowFirst = refundInSteps(func(s *brokenStore, c challenge.Counter, _ counted) {
	if w := s.counters[c]; w.used > 0 {
		s.set(c, counted{w.used - 1, w.ends})
	}
})

// --- Advance ---

func advanceEdited(edit func(s *brokenStore, a *challenge.Advance)) advanceFunc {
	return func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
		if !now.IsZero() {
			s.mu.Lock()
			edit(s, &a)
			s.mu.Unlock()
		}
		return s.rightAdvance(a, now)
	}
}

// advanceThen does something after the right call, told what it answered.
func advanceThen(more func(s *brokenStore, a *challenge.Advance, before *challenge.Record, ok bool)) advanceFunc {
	return func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
		s.mu.Lock()
		before := s.byID(a.ID)
		s.mu.Unlock()
		ok, err := s.rightAdvance(a, now)
		if err == nil && before != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			more(s, &a, before, ok)
		}
		return ok, err
	}
}

// misnames reports whether a names another subject or session than r is of.
func misnames(a *challenge.Advance, r *challenge.Record) bool {
	return a.Subject != r.Subject || a.Session != r.Session
}

func advancePassesTheHardLimit(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
	want := a.ExpiresAt
	s.mu.Lock()
	if r := s.byID(a.ID); r != nil && want.After(r.HardExpiresAt) {
		a.ExpiresAt = r.HardExpiresAt
	}
	s.mu.Unlock()
	ok, err := s.rightAdvance(a, now)
	if ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.edit(a.ID, func(r *challenge.Record) { r.ExpiresAt = want })
	}
	return ok, err
}

func advanceStopsBeforeTheHardLimit(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
	s.mu.Lock()
	r := s.byID(a.ID)
	at := r != nil && a.ExpiresAt.Equal(r.HardExpiresAt)
	s.mu.Unlock()
	if at {
		return false, nil
	}
	return s.rightAdvance(a, now)
}

// advanceInSteps reads the challenge, pauses, and calls write, which answers
// what the step answers.
func advanceInSteps(write func(s *brokenStore, a *challenge.Advance, read challenge.Record, free bool) (bool, error)) advanceFunc {
	return func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
		s.mu.Lock()
		read, live := s.live(a.ID, a.Token, now)
		live = live && !misnames(&a, &read) && !a.ExpiresAt.After(read.HardExpiresAt)
		held := s.records[slot{a.Subject, a.Class, a.Session}]
		free := held == nil || held.ID == a.ID // the slot it moves to
		s.mu.Unlock()
		if !live || refuse(now, append(refundedSubjects(a.Refund), a.Subject)...) != nil {
			return s.rightAdvance(a, now)
		}
		s.pause(a.Subject)
		s.mu.Lock()
		defer s.mu.Unlock()
		ok, err := write(s, &a, read, free)
		if ok {
			s.giveBack(a.Refund)
		}
		return ok, err
	}
}

// current reports whether the challenge still has the digest that was read.
func (s *brokenStore) current(a *challenge.Advance) bool {
	r := s.byID(a.ID)
	return r != nil && bytes.Equal(r.Token, a.Token)
}

func (s *brokenStore) move(a *challenge.Advance, from challenge.Record) {
	s.drop(a.ID)
	s.put(stepped(from, a))
}

// advanceUnlessGone checks that the challenge is there, not that its digest is.
var advanceUnlessGone = advanceInSteps(func(s *brokenStore, a *challenge.Advance, read challenge.Record, _ bool) (bool, error) {
	if s.byID(a.ID) == nil {
		return false, nil
	}
	s.move(a, read)
	return true, nil
})

// advanceRevives writes the challenge whether it is there or not.
var advanceRevives = advanceInSteps(func(s *brokenStore, a *challenge.Advance, read challenge.Record, _ bool) (bool, error) {
	if s.byID(a.ID) != nil && !s.current(a) {
		return false, nil
	}
	s.move(a, read)
	return true, nil
})

// advanceStaleCount writes back the count it read.
var advanceStaleCount = advanceInSteps(func(s *brokenStore, a *challenge.Advance, read challenge.Record, _ bool) (bool, error) {
	if !s.current(a) {
		return false, nil
	}
	s.move(a, read)
	return true, nil
})

// advanceBesideAnother clears the slot it moves to of what it saw there before.
func advanceBesideAnother(taken error) advanceFunc {
	return advanceInSteps(func(s *brokenStore, a *challenge.Advance, _ challenge.Record, free bool) (bool, error) {
		if !s.current(a) {
			return false, nil
		}
		from := *s.byID(a.ID)
		held := s.records[slot{a.Subject, a.Class, a.Session}]
		if !free || held == nil || held.ID == a.ID {
			s.move(a, from)
			return true, nil
		}
		if taken != nil {
			return false, taken
		}
		s.drop(a.ID)
		s.beside(stepped(from, a))
		return true, nil
	})
}

// --- Consume ---

// consumeInSteps reads the challenge, pauses, and removes what remove removes.
func consumeInSteps(remove func(s *brokenStore, read *challenge.Record, refund []challenge.Receipt, counters []counted)) consumeFunc {
	return func(s *brokenStore, c consumption, now time.Time) (bool, error) {
		s.mu.Lock()
		read, live := s.live(c.id, c.handle, now)
		counters := make([]counted, len(c.refund))
		for i, r := range c.refund {
			counters[i] = s.counters[r.Counter]
		}
		s.mu.Unlock()
		if !live || refuse(now, refundedSubjects(c.refund)...) != nil {
			return s.rightConsume(c, now)
		}
		s.pause(read.Subject)
		s.mu.Lock()
		defer s.mu.Unlock()
		remove(s, &read, c.refund, counters)
		return true, nil
	}
}

var consumeByID = consumeInSteps(func(s *brokenStore, read *challenge.Record, refund []challenge.Receipt, _ []counted) {
	s.drop(read.ID)
	s.giveBack(refund)
})

func consumeUnlessRefused(more func(s *brokenStore, c consumption)) consumeFunc {
	return func(s *brokenStore, c consumption, now time.Time) (bool, error) {
		ok, err := s.rightConsume(c, now)
		if !ok && err == nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			more(s, c)
		}
		return ok, err
	}
}

// --- Discard ---

func discardWhere(also func(s *brokenStore, subject string, at slot) bool) discardFunc {
	return func(s *brokenStore, subject string, now time.Time) error {
		if err := refuse(now, subject); err != nil {
			return err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		maps.DeleteFunc(s.records, func(at slot, _ *challenge.Record) bool { return also(s, subject, at) })
		return nil
	}
}

// discardSlotBySlot removes the class a challenge can move to first, and then
// the others.
func discardSlotBySlot(s *brokenStore, subject string, now time.Time) error {
	first := discardWhere(func(_ *brokenStore, subject string, at slot) bool {
		return at.subject == subject && at.class == challenge.Recovery
	})
	if err := first(s, subject, now); err != nil {
		return err
	}
	s.pause(subject)
	return discardWhere(func(_ *brokenStore, subject string, at slot) bool {
		return at.subject == subject && at.class != challenge.Recovery
	})(s, subject, now)
}

// --- every method ---

// withNow passes another instant to every method, a zero one left alone.
func withNow(edit func(now time.Time) time.Time) faults {
	at := func(now time.Time) time.Time {
		if now.IsZero() {
			return now
		}
		return edit(now)
	}
	return faults{
		create: func(s *brokenStore, r challenge.Record, now time.Time) error { return s.rightCreate(r, at(now)) },
		find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			return s.rightFind(handles, at(now))
		},
		spend: func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
			return s.rightSpend(r, at(now))
		},
		advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			return s.rightAdvance(a, at(now))
		},
		consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) { return s.rightConsume(c, at(now)) },
		charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			return s.rightCharge(charges, at(now))
		},
		refund: func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
			return s.rightRefund(receipts, at(now))
		},
		discard: func(s *brokenStore, subject string, now time.Time) error { return s.rightDiscard(subject, at(now)) },
	}
}

// only keeps the faults of one method.
func (f faults) only(method string) faults {
	switch method {
	case "Create":
		return faults{create: f.create}
	case "Find":
		return faults{find: f.find}
	case "Spend":
		return faults{spend: f.spend}
	case "Advance":
		return faults{advance: f.advance}
	case "Consume":
		return faults{consume: f.consume}
	case "Charge":
		return faults{charge: f.charge}
	case "Refund":
		return faults{refund: f.refund}
	case "Discard":
		return faults{discard: f.discard}
	}
	panic("no method " + method)
}

// justAfterZero is what a store that does not refuse the zero instant compares
// with: before every expiry and before the end of every window.
var justAfterZero = time.Time{}.Add(1)

// acceptsZero passes a zero instant on as one that is not.
func acceptsZero(method string) faults {
	f := faults{
		create: func(s *brokenStore, r challenge.Record, now time.Time) error {
			return s.rightCreate(r, orAfterZero(now))
		},
		find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			return s.rightFind(handles, orAfterZero(now))
		},
		spend: func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
			return s.rightSpend(r, orAfterZero(now))
		},
		advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			return s.rightAdvance(a, orAfterZero(now))
		},
		consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			return s.rightConsume(c, orAfterZero(now))
		},
		charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			return s.rightCharge(charges, orAfterZero(now))
		},
		refund: func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
			return s.rightRefund(receipts, orAfterZero(now))
		},
		discard: func(s *brokenStore, subject string, now time.Time) error {
			return s.rightDiscard(subject, orAfterZero(now))
		},
	}
	return f.only(method)
}

func orAfterZero(now time.Time) time.Time {
	if now.IsZero() {
		return justAfterZero
	}
	return now
}

// expiredIsLive asks as if the challenge had not expired yet, or, when only at
// its very end, not at that instant.
func expiredIsLive(atTheEndOnly bool) faults {
	shift := func(s *brokenStore, r *challenge.Record, now time.Time) time.Time {
		if r != nil && !now.IsZero() && (r.ExpiresAt.Equal(now) || !atTheEndOnly && r.ExpiresAt.Before(now)) {
			return r.ExpiresAt.Add(-tick)
		}
		return now
	}
	byID := func(s *brokenStore, id string, now time.Time) time.Time {
		s.mu.Lock()
		defer s.mu.Unlock()
		return shift(s, s.byID(id), now)
	}
	return faults{
		find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			s.mu.Lock()
			for _, r := range s.records {
				if digestIn(handles, r.Token) {
					now = shift(s, r, now)
				}
			}
			s.mu.Unlock()
			return s.rightFind(handles, now)
		},
		spend: func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
			return s.rightSpend(r, byID(s, r.ID, now))
		},
		advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			return s.rightAdvance(a, byID(s, a.ID, now))
		},
		consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			return s.rightConsume(c, byID(s, c.id, now))
		},
	}
}

// acceptsSubject takes the subjects bad names in one method: it goes on as if
// they were others.
func acceptsSubject(method string, bad func(subject string) bool) faults {
	const instead = "somebody"
	of := func(subject string) string {
		if bad(subject) {
			return instead
		}
		return subject
	}
	charged := func(charges []challenge.Charge) []challenge.Charge {
		charges = slices.Clone(charges)
		for i := range charges {
			charges[i].Counter.Subject = of(charges[i].Counter.Subject)
		}
		return charges
	}
	given := func(receipts []challenge.Receipt) []challenge.Receipt {
		receipts = slices.Clone(receipts)
		for i := range receipts {
			receipts[i].Counter.Subject = of(receipts[i].Counter.Subject)
		}
		return receipts
	}
	f := faults{
		create: createAccepting(bad),
		spend: func(s *brokenStore, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
			r.Charges = charged(r.Charges)
			return s.rightSpend(r, now)
		},
		consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			c.refund = given(c.refund)
			return s.rightConsume(c, now)
		},
		charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			return s.rightCharge(charged(charges), now)
		},
		refund: func(s *brokenStore, receipts []challenge.Receipt, now time.Time) error {
			return s.rightRefund(given(receipts), now)
		},
		discard: func(s *brokenStore, subject string, now time.Time) error { return s.rightDiscard(of(subject), now) },
	}
	switch method {
	case "Advance": // its own subject
		return faults{advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			a.Subject = of(a.Subject)
			return s.rightAdvance(a, now)
		}}
	case "AdvanceRefund": // that of a receipt
		return faults{advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			a.Refund = given(a.Refund)
			return s.rightAdvance(a, now)
		}}
	}
	return f.only(method)
}

func isEmpty(subject string) bool   { return subject == "" }
func isLong(subject string) bool    { return len(subject) > maxSubjectBytes }
func isNotUTF8(subject string) bool { return strings.Contains(subject, "\xff") }
func holdsNUL(subject string) bool  { return strings.Contains(subject, "\x00") }

// brokenStores are the stores with one rule taken out that do not race.
func brokenStores() []broken {
	expired, atTheEnd := expiredIsLive(false), expiredIsLive(true)
	rows := []broken{
		{name: "CapIsASumOverChallenges", fails: "SecondChallengeKeepsTheCount", faults: faults{spend: spendBySum(false)}},
		{name: "SpendAnswersLockedForDead", fails: "SpendDeadIsNeverLocked", faults: faults{spend: spendLockedFirst(challenge.OutcomeRefused)}},
		{name: "SpendAnswersLockedForExhausted", fails: "SpendDeadIsNeverLocked", faults: faults{spend: spendLockedFirst(challenge.OutcomeExhausted)}},
		{name: "SpendTakesNoAttempt", fails: "SpendTakesFromEverything", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeSpent {
				s.edit(r.ID, func(r *challenge.Record) { r.Attempts-- })
			}
		})}},
		{name: "SpendAnswersTheRecordBefore", fails: "SpendTakesFromEverything", faults: faults{spend: spendAnswering(func(_ *brokenStore, _ challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			res.Record.Attempts = max(0, res.Record.Attempts-1)
		})}},
		{name: "ReceiptsInAnotherOrder", fails: "SpendTakesFromEverything", faults: faults{spend: spendAnswering(func(_ *brokenStore, _ challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			slices.Reverse(res.Receipts)
		})}},
		{name: "SpendKeepsAttemptWhenLocked", fails: "SpendLocked_ChangesNothing", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeLocked {
				s.edit(r.ID, func(r *challenge.Record) { r.Attempts++ })
			}
		})}},
		{name: "SpendKeepsFirstChargeWhenLocked", fails: "SpendLocked_ChangesNothing", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, now time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeLocked {
				s.take(r.Charges[:1], now)
			}
		})}},
		{name: "RetryAtIsTheEarliest", fails: "SpendLocked_ChangesNothing", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			earliest(s, r.Charges, res)
		})}},
		{name: "RetryAtNamesAFreeCounter", fails: "SpendLocked_ChangesNothing", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, _ time.Time, res *challenge.SpendResult) {
			latestOfAny(s, r.Charges, res)
		})}},
		{name: "SpendIgnoresDigest", fails: "SpendRefusedChangesNothing", faults: faults{spend: spendAsking(func(s *brokenStore, r *challenge.SpendRequest, _ time.Time) {
			if rec := s.byID(r.ID); rec != nil {
				r.Token = rec.Token
			}
		})}},
		{name: "SpendIgnoresID", fails: "SpendRefusedChangesNothing", faults: faults{spend: spendAsking(func(s *brokenStore, r *challenge.SpendRequest, _ time.Time) {
			for _, rec := range s.records {
				if bytes.Equal(rec.Token, r.Token) {
					r.ID = rec.ID
				}
			}
		})}},
		{name: "SpendRefusedStillCharges", fails: "SpendRefusedChangesNothing", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, now time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeRefused {
				s.take(r.Charges, now)
			}
		})}},
		{name: "SpendAllowsOneMore", fails: "SpendExhausted", faults: faults{spend: spendAsking(func(_ *brokenStore, r *challenge.SpendRequest, _ time.Time) { r.PerChallenge++ })}},
		{name: "SpendExhaustedStillCharges", fails: "SpendExhausted", faults: faults{spend: spendAnswering(func(s *brokenStore, r challenge.SpendRequest, now time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeExhausted {
				s.take(r.Charges, now)
			}
		})}},

		{name: "ChargesOneByOne", fails: "ChargeAllOrNothing", faults: faults{charge: chargesOneByOne}},
		{name: "ChargeReceiptsInAnotherOrder", fails: "ChargeAnswersItsReceipts", faults: faults{charge: chargeAnswering(func(_ *brokenStore, _ []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			slices.Reverse(res.Receipts)
		})}},
		{name: "ChargeDropsAReceipt", fails: "ChargeAnswersItsReceipts", faults: faults{charge: chargeAnswering(func(_ *brokenStore, _ []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			if len(res.Receipts) > 1 {
				res.Receipts = res.Receipts[:1]
			}
		})}},
		{name: "ChargeReceiptNamesANewWindow", fails: "ChargeAnswersItsReceipts", faults: faults{charge: chargeAnswering(func(_ *brokenStore, charges []challenge.Charge, now time.Time, res *challenge.SpendResult) {
			for i := range res.Receipts {
				res.Receipts[i].WindowEnds = now.Add(charges[i].Window)
			}
		})}},
		{name: "ChargeAnswersARecord", fails: "ChargeAnswersItsReceipts", faults: faults{charge: chargeAnswering(func(_ *brokenStore, charges []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			res.Record.Subject = charges[0].Counter.Subject
		})}},
		{name: "ChargeRetryAtIsTheEarliest", fails: "ChargeLocked_NamesTheLatestFullWindow", faults: faults{charge: chargeAnswering(func(s *brokenStore, charges []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			earliest(s, charges, res)
		})}},
		{name: "ChargeRetryAtNamesAFreeCounter", fails: "ChargeLocked_NamesTheLatestFullWindow", faults: faults{charge: chargeAnswering(func(s *brokenStore, charges []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			latestOfAny(s, charges, res)
		})}},
		{name: "ChargeRetryAtMissing", fails: "ChargeLocked_NamesTheLatestFullWindow", faults: faults{charge: chargeAnswering(func(_ *brokenStore, _ []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			res.RetryAt = time.Time{}
		})}},
		{name: "ChargeLockedKeepsReceipts", fails: "ChargeLocked_NamesTheLatestFullWindow", faults: faults{charge: chargeAnswering(func(_ *brokenStore, charges []challenge.Charge, _ time.Time, res *challenge.SpendResult) {
			if res.Outcome == challenge.OutcomeLocked {
				res.Receipts = append(res.Receipts, challenge.Receipt{Counter: charges[0].Counter, WindowEnds: res.RetryAt})
			}
		})}},
		{name: "ChargeAllowsOneMore", fails: "ChargeLimitBoundary", faults: faults{charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			charges = slices.Clone(charges)
			for i := range charges {
				charges[i].Limit++
			}
			return s.rightCharge(charges, now)
		}}},
		{name: "WindowInclusive", fails: "WindowBoundary", faults: faults{charge: func(s *brokenStore, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
			s.mu.Lock()
			for _, c := range charges {
				if w, ok := s.counters[c.Counter]; ok && w.ends.Equal(now) {
					now = now.Add(-tick) // still inside
				}
			}
			s.mu.Unlock()
			return s.rightCharge(charges, now)
		}}},
		{name: "WindowExtended", fails: "WindowBoundary", faults: faults{charge: chargePreparing(func(_ *brokenStore, c challenge.Charge, w counted, now time.Time) counted {
			if w.ends.After(now) && w.used < c.Limit {
				w.ends = now.Add(c.Window)
			}
			return w
		})}},
		{name: "WindowKeepsItsCount", fails: "WindowBoundary", faults: faults{charge: chargePreparing(func(_ *brokenStore, c challenge.Charge, w counted, now time.Time) counted {
			if !w.ends.After(now) {
				w = counted{used: min(w.used, c.Limit-1), ends: now.Add(c.Window)}
			}
			return w
		})}},
		{name: "EarlierNowOpensAWindow", fails: "EarlierNowCountsInTheOpenWindow", faults: faults{charge: chargePreparing(func(_ *brokenStore, c challenge.Charge, w counted, now time.Time) counted {
			if now.Before(w.ends.Add(-c.Window)) {
				w = counted{}
			}
			return w
		})}},
		{name: "CounterIgnoresClass", fails: "CountersAreSeparate", faults: keyedBy(func(c *challenge.Counter) { c.Class = challenge.SignIn })},
		{name: "CounterIgnoresSession", fails: "CountersAreSeparate", faults: keyedBy(func(c *challenge.Counter) { c.Session = "" })},
		{name: "CounterIgnoresSubject", fails: "CountersAreSeparate", faults: keyedBy(func(c *challenge.Counter) { c.Subject = "everybody" })},
		{name: "CountersFoldSessions", fails: "SessionsCompareAsBytes", faults: keyedBy(func(c *challenge.Counter) { c.Session = strings.ToLower(c.Session) })},
		{name: "CountersFoldSubjects", fails: "SubjectsCompareAsBytes", faults: keyedBy(func(c *challenge.Counter) { c.Subject = strings.ToLower(c.Subject) })},
		{name: "CountersTrimSubjects", fails: "SubjectsCompareAsBytes", faults: keyedBy(func(c *challenge.Counter) {
			if t := strings.TrimSpace(c.Subject); t != "" {
				c.Subject = t
			}
		})},

		{name: "CreateStoresNothing", fails: "CreateThenFind", faults: faults{create: func(_ *brokenStore, r challenge.Record, now time.Time) error {
			return refuse(now, r.Subject)
		}}},
		{name: "CreateLeavesTwoOpen", fails: "CreateReplacesTheSlot", faults: faults{create: createTwice}},
		{name: "CreateKeepsTheCount", fails: "CreateReplacesTheSlot", faults: faults{create: createKeeps("Attempts", anything)}},
		{name: "CreateRefusesAHeldSlot", fails: "CreateReplacesTheSlot", faults: faults{create: createOnlyIf(func(s *brokenStore, r *challenge.Record, now time.Time) bool {
			held := s.records[slotOf(r)]
			return held == nil || !held.ExpiresAt.After(now)
		})}},
		{name: "CreateRefusesAnExpiredSlot", fails: "CreateReplacesTheSlot", faults: faults{create: createOnlyIf(func(s *brokenStore, r *challenge.Record, now time.Time) bool {
			held := s.records[slotOf(r)]
			return held == nil || held.ExpiresAt.After(now)
		})}},
		{name: "CreateIgnoresClass", fails: "CreateKeepsOtherSlots", faults: faults{create: createClearing(func(r, held *challenge.Record) bool {
			return held.Subject == r.Subject
		})}},
		{name: "CreateIgnoresSession", fails: "CreateKeepsOtherSlots", faults: faults{create: createClearing(func(r, held *challenge.Record) bool {
			return held.Subject == r.Subject && held.Class == r.Class
		})}},
		{name: "CreateIgnoresSubject", fails: "CreateKeepsOtherSlots", faults: faults{create: createClearing(func(r, held *challenge.Record) bool {
			return held.Class == r.Class && held.Session == r.Session
		})}},
		{name: "FactsDropped", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) { r.Facts = nil })}},
		{name: "ProofsDropped", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) { r.Proofs = nil })}},
		{name: "SecondProofDropped", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) { r.Proofs = r.Proofs[:min(1, len(r.Proofs))] })}},
		{name: "MethodsSorted", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) {
			slices.SortFunc(r.Methods, func(a, b amr.Method) int { return strings.Compare(string(b), string(a)) })
		})}},
		{name: "InstantsCutToMillisecond", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) {
			for _, at := range []*time.Time{&r.CreatedAt, &r.ExpiresAt, &r.HardExpiresAt} {
				*at = at.Truncate(time.Millisecond)
			}
		})}},
		{name: "InstantsDropZone", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) {
			for _, at := range []*time.Time{&r.CreatedAt, &r.ExpiresAt, &r.HardExpiresAt} {
				*at = inUTC(*at)
			}
		})}},
		{name: "CountForcedToZero", fails: "RoundTripsEveryField", faults: faults{create: createEdited(func(r *challenge.Record) { r.Attempts = 0 })}},
		{name: "EmptySessionRefused", fails: "EmptyFieldsRoundTrip", faults: faults{create: createOnlyIf(func(_ *brokenStore, r *challenge.Record, _ time.Time) bool { return r.Session != "" })}},
		{name: "NilFactsRefused", fails: "EmptyFieldsRoundTrip", faults: faults{create: createOnlyIf(func(_ *brokenStore, r *challenge.Record, _ time.Time) bool { return r.Facts != nil })}},
		{name: "SessionsFoldCase", fails: "SessionsCompareAsBytes", faults: faults{create: createSessionsAs(sameFolded)}},
		{name: "SessionsTrimmed", fails: "SessionsCompareAsBytes", faults: faults{create: createSessionsAs(sameTrimmed)}},
		{name: "SubjectsFoldCase", fails: "SubjectsCompareAsBytes", faults: faults{create: createSubjectsAs(sameFolded)}},
		{name: "SubjectsTrimmed", fails: "SubjectsCompareAsBytes", faults: faults{create: createSubjectsAs(sameTrimmed)}},
		{name: "DigestsFoldCase", fails: "DigestsCompareAsBytes", faults: faults{create: createClearing(func(r, held *challenge.Record) bool {
			return !bytes.Equal(r.Token, held.Token) && bytes.EqualFold(r.Token, held.Token)
		})}},
		{name: "DigestsPadded", fails: "DigestsCompareAsBytes", faults: faults{create: createClearing(func(r, held *challenge.Record) bool {
			return !bytes.Equal(r.Token, held.Token) && bytes.Equal(bytes.TrimRight(r.Token, " \x00"), bytes.TrimRight(held.Token, " \x00"))
		})}},
		{name: "FactsTruncated", fails: "SizeFloors", faults: faults{create: createEdited(func(r *challenge.Record) { r.Facts = r.Facts[:min(len(r.Facts), 2<<10-1)] })}},
		{name: "ActionTruncated", fails: "SizeFloors", faults: faults{create: createCutting(func(r *challenge.Record) *string { return &r.Action })}},
		{name: "StageTruncated", fails: "SizeFloors", faults: faults{create: createCutting(func(r *challenge.Record) *string { return &r.Stage })}},
		{name: "SessionTruncated", fails: "SizeFloors", faults: faults{create: createCutting(func(r *challenge.Record) *string { return &r.Session })}},
		{name: "SubjectTruncated", fails: "SizeFloors", faults: faults{create: createCutting(func(r *challenge.Record) *string { return &r.Subject })}},
		{name: "DigestTruncated", fails: "SizeFloors", faults: faults{create: createEdited(func(r *challenge.Record) { r.Token = r.Token[:min(len(r.Token), 65)] })}},

		{name: "FindFirstDigestOnly", fails: "FindMatchesAnyDigest", faults: faults{find: findAmong(func(handles []keyring.Digest) []keyring.Digest { return handles[:min(1, len(handles))] })}},
		{name: "FindLastDigestOnly", fails: "FindMatchesAnyDigest", faults: faults{find: findAmong(func(handles []keyring.Digest) []keyring.Digest { return handles[max(0, len(handles)-1):] })}},
		{name: "FindExpiredHidesLive", fails: "FindMatchesAnyDigest", faults: faults{find: findExpiredHidesLive}},
		{name: "FindMatchesByPrefix", fails: "FindRefusals", faults: faults{find: findWhere(func(r *challenge.Record, handles []keyring.Digest) bool {
			return slices.ContainsFunc(handles, func(d keyring.Digest) bool { return len(d) > 0 && bytes.HasPrefix(r.Token, d) })
		})}},
		{name: "FindMatchesALongerDigest", fails: "FindRefusals", faults: faults{find: findWhere(func(r *challenge.Record, handles []keyring.Digest) bool {
			return slices.ContainsFunc(handles, func(d keyring.Digest) bool { return bytes.HasPrefix(d, r.Token) })
		})}},
		{name: "FindEmptyListMatches", fails: "FindRefusals", faults: faults{find: findWhere(func(r *challenge.Record, handles []keyring.Digest) bool {
			return len(handles) == 0 || digestIn(handles, r.Token)
		})}},
		{name: "FindNotFoundIsNil", fails: "FindRefusals", faults: faults{find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			r, err := s.rightFind(handles, now)
			if errors.Is(err, store.ErrNotFound) {
				err = nil
			}
			return r, err
		}}},
		{name: "FindCounts", fails: "FindWritesNothing", faults: faults{find: findCounts}},
		{name: "FindReturnsExpired", fails: "ExpiryBoundary", faults: expired.only("Find")},
		{name: "SpendAcceptsExpired", fails: "ExpiryBoundary", faults: expired.only("Spend")},
		{name: "AdvanceAcceptsExpired", fails: "ExpiryBoundary", faults: expired.only("Advance")},
		{name: "ConsumeAcceptsExpired", fails: "ExpiryBoundary", faults: expired.only("Consume")},
		{name: "ExpiryInclusive", fails: "ExpiryBoundary", faults: atTheEnd.only("Find")},
		{name: "SpendExpiryInclusive", fails: "ExpiryBoundary", faults: atTheEnd.only("Spend")},
		{name: "AdvanceExpiryInclusive", fails: "ExpiryBoundary", faults: atTheEnd.only("Advance")},
		{name: "ConsumeExpiryInclusive", fails: "ExpiryBoundary", faults: atTheEnd.only("Consume")},
		{name: "StoreClock", fails: "InstantsDecideNotTheWallClock", faults: withNow(func(time.Time) time.Time { return time.Now() })},

		{name: "RefundTakesNothingBack", fails: "RefundGivesBack", faults: faults{refund: refundBy(func(*brokenStore, []challenge.Receipt) {})}},
		{name: "RefundReadsTheFirstReceipt", fails: "RefundGivesBack", faults: faults{refund: refundBy(func(s *brokenStore, receipts []challenge.Receipt) { s.giveBack(receipts[:min(1, len(receipts))]) })}},
		{name: "RefundIgnoresWindow", fails: "RefundOnlyItsWindow", faults: faults{refund: refundBy(giveIgnoringTheWindow)}},
		{name: "RefundBelowZero", fails: "RefundNeverBelowZero", faults: faults{refund: refundBy(giveBelowZero)}},
		{name: "AdvanceRefundIgnoresWindow", fails: "CarriedRefundOnlyItsWindow", faults: faults{advance: advanceGiving(giveIgnoringTheWindow)}},
		{name: "ConsumeRefundIgnoresWindow", fails: "CarriedRefundOnlyItsWindow", faults: faults{consume: consumeGiving(giveIgnoringTheWindow)}},
		{name: "AdvanceRefusedByAStaleReceipt", fails: "CarriedRefundOnlyItsWindow", faults: faults{advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			if s.stale(a.Refund) {
				return false, nil
			}
			return s.rightAdvance(a, now)
		}}},
		{name: "ConsumeRefusedByAStaleReceipt", fails: "CarriedRefundOnlyItsWindow", faults: faults{consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			if s.stale(c.refund) {
				return false, nil
			}
			return s.rightConsume(c, now)
		}}},
		{name: "AdvanceRefundBelowZero", fails: "CarriedRefundNeverBelowZero", faults: faults{advance: advanceGiving(giveBelowZero)}},
		{name: "ConsumeRefundBelowZero", fails: "CarriedRefundNeverBelowZero", faults: faults{consume: consumeGiving(giveBelowZero)}},

		{name: "AdvanceKeepsTheClass", fails: "AdvanceWritesTheWholeStep", faults: faults{advance: advanceKeeps("Class", anything)}},
		{name: "AdvanceKeepsTheFacts", fails: "AdvanceWritesTheWholeStep", faults: faults{advance: advanceKeeps("Facts", anything)}},
		{name: "AdvanceDropsTheRefund", fails: "AdvanceWritesTheWholeStep", faults: faults{advance: advanceGiving(func(*brokenStore, []challenge.Receipt) {})}},
		{name: "AdvanceMovesTheHardLimit", fails: "AdvanceWritesTheWholeStep", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, _ *challenge.Record, ok bool) {
			if ok {
				s.edit(a.ID, func(r *challenge.Record) { r.HardExpiresAt = r.ExpiresAt })
			}
		})}},
		{name: "AdvanceIgnoresDigest", fails: "AdvanceRefusals", faults: faults{advance: advanceEdited(func(s *brokenStore, a *challenge.Advance) {
			if r := s.byID(a.ID); r != nil {
				a.Token = r.Token
			}
		})}},
		{name: "AdvanceRefusedDeletesTheOther", fails: "AdvanceRefusals", faults: faults{advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			ok, err := s.rightAdvance(a, now)
			if !ok && err == nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				delete(s.records, slot{a.Subject, a.Class, a.Session})
			}
			return ok, err
		}}},
		{name: "AdvanceRefusedRefunds", fails: "AdvanceRefusals", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, _ *challenge.Record, ok bool) {
			if !ok {
				s.giveBack(a.Refund)
			}
		})}},
		{name: "AdvanceOfAnotherSubjectApplies", fails: "AdvanceOfAnotherSubjectRefused", faults: faults{advance: advanceEdited(func(s *brokenStore, a *challenge.Advance) {
			if r := s.byID(a.ID); r != nil {
				a.Subject = r.Subject
			}
		})}},
		{name: "AdvanceOfAnotherSessionApplies", fails: "AdvanceOfAnotherSessionRefused", faults: faults{advance: advanceEdited(func(s *brokenStore, a *challenge.Advance) {
			if r := s.byID(a.ID); r != nil {
				a.Session = r.Session
			}
		})}},
		{name: "AdvanceMismatchDeletesTheNamedSlot", fails: "AdvanceOfAnotherSubjectRefused", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, before *challenge.Record, _ bool) {
			if misnames(a, before) {
				delete(s.records, slot{a.Subject, a.Class, a.Session})
			}
		})}},
		{name: "AdvanceMismatchRefunds", fails: "AdvanceOfAnotherSessionRefused", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, before *challenge.Record, _ bool) {
			if misnames(a, before) {
				s.giveBack(a.Refund)
			}
		})}},
		{name: "AdvancePassesTheHardLimit", fails: "AdvanceHardLimitBoundary", faults: faults{advance: advancePassesTheHardLimit}},
		{name: "AdvanceStopsBeforeTheHardLimit", fails: "AdvanceHardLimitBoundary", faults: faults{advance: advanceStopsBeforeTheHardLimit}},
		{name: "AdvanceAlwaysResets", fails: "AdvanceKeepsOrResetsAttempts", faults: faults{advance: advanceEdited(func(_ *brokenStore, a *challenge.Advance) { a.ResetAttempts = true })}},
		{name: "AdvanceNeverResets", fails: "AdvanceKeepsOrResetsAttempts", faults: faults{advance: advanceEdited(func(_ *brokenStore, a *challenge.Advance) { a.ResetAttempts = false })}},
		{name: "AdvanceHoldsTheOldSlot", fails: "AdvanceMovesTheSlot", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, before *challenge.Record, ok bool) {
			if moved := s.byID(a.ID); ok && moved != nil {
				s.drop(a.ID)
				s.records[slotOf(before)] = moved
			}
		})}},
		{name: "AdvanceLeavesTwoInTheSlot", fails: "AdvanceReplacesTheNewSlot", faults: faults{advance: advanceBesideAnotherAlways}},
		{name: "AdvanceDeletesEverySession", fails: "AdvanceReplacesTheNewSlot", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, _ *challenge.Record, ok bool) {
			if ok {
				maps.DeleteFunc(s.records, func(at slot, r *challenge.Record) bool {
					return at.subject == a.Subject && at.class == a.Class && r.ID != a.ID
				})
			}
		})}},
		{name: "AdvanceDeletesEverySubject", fails: "AdvanceReplacesTheNewSlot", faults: faults{advance: advanceThen(func(s *brokenStore, a *challenge.Advance, _ *challenge.Record, ok bool) {
			if ok {
				maps.DeleteFunc(s.records, func(at slot, r *challenge.Record) bool {
					return at.class == a.Class && at.session == a.Session && r.ID != a.ID
				})
			}
		})}},
		{name: "AdvanceKeepsTheOldDigest", fails: "AdvancedDigestIsDead", faults: faults{advance: advanceThen(func(s *brokenStore, _ *challenge.Advance, before *challenge.Record, ok bool) {
			if ok {
				old := cloneRecord(before)
				old.ID += "'"
				s.beside(old)
			}
		})}},

		{name: "ConsumeNeverDeletes", fails: "ConsumeOnce", faults: faults{consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			if err := refuse(now, refundedSubjects(c.refund)...); err != nil {
				return false, err
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			_, ok := s.live(c.id, c.handle, now)
			if ok {
				s.giveBack(c.refund)
			}
			return ok, nil
		}}},
		{name: "ConsumeDropsTheRefund", fails: "ConsumeOnce", faults: faults{consume: consumeGiving(func(*brokenStore, []challenge.Receipt) {})}},
		{name: "ConsumeIgnoresDigest", fails: "ConsumeRefusals", faults: faults{consume: func(s *brokenStore, c consumption, now time.Time) (bool, error) {
			s.mu.Lock()
			if r := s.byID(c.id); r != nil {
				c.handle = r.Token
			}
			s.mu.Unlock()
			return s.rightConsume(c, now)
		}}},
		{name: "ConsumeRefusedRefunds", fails: "ConsumeRefusals", faults: faults{consume: consumeUnlessRefused(func(s *brokenStore, c consumption) { s.giveBack(c.refund) })}},
		{name: "ConsumeRefusedDeletes", fails: "ConsumeRefusals", faults: faults{consume: consumeUnlessRefused(func(s *brokenStore, c consumption) { s.drop(c.id) })}},

		{name: "DiscardSparesRecovery", fails: "DiscardEndsEveryClass", faults: faults{discard: discardWhere(func(_ *brokenStore, subject string, at slot) bool {
			return at.subject == subject && at.class != challenge.Recovery
		})}},
		{name: "DiscardSparesStepUp", fails: "DiscardEndsEveryClass", faults: faults{discard: discardWhere(func(_ *brokenStore, subject string, at slot) bool {
			return at.subject == subject && at.session == ""
		})}},
		{name: "DiscardClearsCounters", fails: "DiscardKeepsOthers", faults: faults{discard: func(s *brokenStore, subject string, now time.Time) error {
			err := s.rightDiscard(subject, now)
			if err == nil {
				s.mu.Lock()
				defer s.mu.Unlock()
				maps.DeleteFunc(s.counters, func(c challenge.Counter, _ counted) bool { return c.Subject == subject })
			}
			return err
		}}},
		{name: "DiscardIgnoresSubject", fails: "DiscardKeepsOthers", faults: faults{discard: discardWhere(func(*brokenStore, string, slot) bool { return true })}},
		{name: "DiscardFoldsSubjects", fails: "SubjectsCompareAsBytes", faults: faults{discard: discardWhere(func(_ *brokenStore, subject string, at slot) bool {
			return strings.EqualFold(at.subject, subject)
		})}},

		{name: "ZeroNowIsNotFound", fails: "ZeroNowRefused", faults: faults{find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			if now.IsZero() {
				return notFound()
			}
			return s.rightFind(handles, now)
		}}},

		{name: "AcceptsEmptySubject", fails: "SubjectOutsideTheRuleRefused", faults: acceptsSubject("Create", isEmpty)},
		{name: "AcceptsLongSubject", fails: "SubjectOutsideTheRuleRefused", faults: acceptsSubject("Create", isLong)},
		{name: "AcceptsInvalidUTF8", fails: "SubjectOutsideTheRuleRefused", faults: acceptsSubject("Create", isNotUTF8)},
		{name: "AcceptsNUL", fails: "SubjectOutsideTheRuleRefused", faults: acceptsSubject("Create", holdsNUL)},
	}
	return slices.Concat(rows, careless(), forgotten(), raceable())
}

// careless are the stores that take a zero instant or an empty subject in one
// method.
func careless() []broken {
	rows := make([]broken, 0, 15)
	for _, method := range []string{"Create", "Find", "Spend", "Advance", "Consume", "Charge", "Refund", "Discard"} {
		rows = append(rows, broken{name: method + "AcceptsZeroNow", fails: "ZeroNowRefused", faults: acceptsZero(method)})
	}
	for _, method := range []string{"Spend", "Advance", "AdvanceRefund", "Consume", "Charge", "Refund", "Discard"} {
		rows = append(rows, broken{name: method + "AcceptsEmptySubject", fails: "SubjectOutsideTheRuleRefused", faults: acceptsSubject(method, isEmpty)})
	}
	return rows
}

// advanceBesideAnotherAlways never clears the slot it moves to.
func advanceBesideAnotherAlways(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, ok := s.live(a.ID, a.Token, now)
	if !ok || now.IsZero() || misnames(&a, &from) || a.ExpiresAt.After(from.HardExpiresAt) {
		s.mu.Unlock()
		defer s.mu.Lock()
		return s.rightAdvance(a, now)
	}
	s.drop(a.ID)
	s.beside(stepped(from, &a))
	s.giveBack(a.Refund)
	return true, nil
}

// raceable are stores that are right for one caller and wrong for two. Each
// declares its seam.
func raceable() []broken {
	return []broken{
		{name: "CapIsASumReadBeforeTheWrite", seam: "Spend", fails: "InterleavedSpend/LastPlace", faults: faults{spend: spendBySum(true)}},
		{name: "SpendReadsThenWrites", seam: "Spend", fails: "InterleavedSpend/LastAttempt", faults: faults{spend: spendReadsThenWrites}},
		{name: "SpendWritesBackTheRecord", seam: "Spend", fails: "InterleavedSpend/CreateInside", faults: faults{spend: spendWritesBack}},
		{name: "SpendWritesBackTheOldDigest", seam: "Spend", fails: "InterleavedSpend/AdvanceInside", faults: faults{spend: spendWritesBack}},
		{name: "SpendRevivesConsumed", seam: "Spend", fails: "InterleavedSpend/ConsumeInside", faults: faults{spend: spendWritesBack}},
		{name: "SpendRevivesDiscarded", seam: "Spend", fails: "InterleavedSpend/DiscardInside", faults: faults{spend: spendWritesBack}},
		{name: "SpendWritesStaleCounter", seam: "Spend", fails: "InterleavedSpend/RefundInside", faults: faults{spend: spendWritesStaleCounter}},

		{name: "CounterReadThenWritten", seam: "Charge", fails: "InterleavedCharge/LastPlace", faults: faults{charge: chargeReadsThenWrites}},
		{name: "FreshCounterReadThenInserted", seam: "Charge", fails: "InterleavedCharge/FreshCounter", faults: faults{charge: chargeInSteps(whenFresh, (*brokenStore).addStale)}},
		{name: "EndedWindowReadThenReset", seam: "Charge", fails: "InterleavedCharge/EndedWindow", faults: faults{charge: chargeInSteps(whenEnded, (*brokenStore).addStale)}},
		{name: "ChargeWritesStaleCount", seam: "Charge", fails: "InterleavedCharge/RefundInside", faults: faults{charge: chargeInSteps(always, (*brokenStore).addStale)}},

		{name: "CreateReadsThenInserts", seam: "Create", fails: "InterleavedCreate/CreateInside", faults: faults{create: createReadsThenInserts}},
		{name: "CreateDropsTheMovedRecord", seam: "Create", fails: "InterleavedCreate/AdvanceInside", faults: faults{create: createDropsTheHolder}},
		{name: "CreateWithoutTheLock", seam: "Create", fails: "InterleavedCreate/AdvanceIntoTheSlot", faults: faults{create: createWithoutTheLock}},
		{name: "CreateLeavesTwoWhenRaced", seam: "Create", fails: "InterleavedCreate/AdvanceIntoTheSlot", faults: faults{create: createReadsThenInserts}},
		{name: "CreateTakesTheStaleCount", seam: "Create", fails: "InterleavedCreate/SpendInside", faults: faults{create: createTakesTheStaleCount}},

		{name: "RefundReadsThenWrites", seam: "Refund", fails: "InterleavedRefund/RefundInside", faults: faults{refund: refundReadsThenWrites}},
		{name: "RefundWritesStaleCount", seam: "Refund", fails: "InterleavedRefund/ChargeInside", faults: faults{refund: refundWritesStaleCount}},
		{name: "RefundChecksTheWindowFirst", seam: "Refund", fails: "InterleavedRefund/NewWindowInside", faults: faults{refund: refundChecksTheWindowFirst}},

		{name: "AdvanceReadsThenWrites", seam: "Advance", fails: "InterleavedAdvance/OneWinner", faults: faults{advance: advanceUnlessGone}},
		{name: "AdvanceWithoutTheLock", seam: "Advance", fails: "InterleavedAdvance/OneSlot", faults: faults{advance: advanceBesideAnother(errUnique)}},
		{name: "AdvanceLeavesTwoWhenRaced", seam: "Advance", fails: "InterleavedAdvance/OneSlot", faults: faults{advance: advanceBesideAnother(nil)}},
		{name: "AdvanceWritesStaleCount", seam: "Advance", fails: "InterleavedAdvance/SpendInside", faults: faults{advance: advanceStaleCount}},
		{name: "AdvanceRevivesConsumed", seam: "Advance", fails: "InterleavedAdvance/ConsumeInside", faults: faults{advance: advanceRevives}},
		{name: "AdvanceRevivesSuperseded", seam: "Advance", fails: "InterleavedAdvance/CreateInside", faults: faults{advance: advanceRevives}},
		{name: "AdvanceRevivesDiscarded", seam: "Advance", fails: "InterleavedAdvance/DiscardInside", faults: faults{advance: advanceRevives}},

		{name: "ConsumeReadsThenDeletes", seam: "Consume", fails: "InterleavedConsume/OneWinner", faults: faults{consume: consumeByID}},
		{name: "ConsumeDeletesTheAdvanced", seam: "Consume", fails: "InterleavedConsume/AdvanceInside", faults: faults{consume: consumeByID}},
		{name: "ConsumeWritesStaleCounter", seam: "Consume", fails: "InterleavedConsume/SpendInside", faults: faults{consume: consumeInSteps(func(s *brokenStore, read *challenge.Record, refund []challenge.Receipt, counters []counted) {
			s.drop(read.ID)
			for i, r := range refund {
				s.set(r.Counter, counters[i]) // as it was read
			}
			s.giveBack(refund)
		})}},
		{name: "ConsumeDeletesTheSlot", seam: "Consume", fails: "InterleavedConsume/CreateInside", faults: faults{consume: consumeInSteps(func(s *brokenStore, read *challenge.Record, refund []challenge.Receipt, _ []counted) {
			delete(s.records, slotOf(read))
			s.giveBack(refund)
		})}},

		{name: "DiscardSlotBySlot", seam: "Discard", fails: "InterleavedDiscard/AdvanceInside", faults: faults{discard: discardSlotBySlot}},
	}
}

func TestMutants(t *testing.T) {
	t.Parallel()
	stores := brokenStores()
	rows := make([]mutant.Mutant, len(stores))
	for i := range stores {
		rows[i] = stores[i].mutant()
	}
	mutant.Run(t, rows...)
}

// The parts the broken stores are made of are right without their fault: what a
// mutant fails by is the rule it lacks.
func TestMutants_WithoutAFaultPass(t *testing.T) {
	t.Parallel()
	same := func(now time.Time) time.Time { return now }
	never := func(string) bool { return false }
	for name, f := range map[string]faults{
		"no fault":     {},
		"other clocks": withNow(same),
		"keys":         keyedBy(func(*challenge.Counter) {}),
		"edits": {
			create:  createEdited(func(*challenge.Record) {}),
			find:    findWhere(func(r *challenge.Record, handles []keyring.Digest) bool { return digestIn(handles, r.Token) }),
			spend:   spendAnswering(func(*brokenStore, challenge.SpendRequest, time.Time, *challenge.SpendResult) {}),
			advance: advanceGiving(func(s *brokenStore, receipts []challenge.Receipt) { s.giveBack(receipts) }),
			consume: consumeGiving(func(s *brokenStore, receipts []challenge.Receipt) { s.giveBack(receipts) }),
			charge:  chargeAnswering(func(*brokenStore, []challenge.Charge, time.Time, *challenge.SpendResult) {}),
			refund:  refundBy(func(s *brokenStore, receipts []challenge.Receipt) { s.giveBack(receipts) }),
			discard: discardWhere(func(_ *brokenStore, subject string, at slot) bool { return at.subject == subject }),
		},
		"more edits": {
			create:  createClearing(func(*challenge.Record, *challenge.Record) bool { return false }),
			find:    findAmong(func(handles []keyring.Digest) []keyring.Digest { return handles }),
			spend:   spendAsking(func(*brokenStore, *challenge.SpendRequest, time.Time) {}),
			advance: advanceEdited(func(*brokenStore, *challenge.Advance) {}),
			consume: consumeUnlessRefused(func(*brokenStore, consumption) {}),
			charge:  chargePreparing(func(_ *brokenStore, _ challenge.Charge, w counted, _ time.Time) counted { return w }),
		},
		"a look after a step": {
			create:  createOnlyIf(func(*brokenStore, *challenge.Record, time.Time) bool { return true }),
			advance: advanceThen(func(*brokenStore, *challenge.Advance, *challenge.Record, bool) {}),
		},
		"subjects": {
			create: acceptsSubject("Create", never).create, spend: acceptsSubject("Spend", never).spend,
			advance: acceptsSubject("AdvanceRefund", never).advance, consume: acceptsSubject("Consume", never).consume,
			charge: acceptsSubject("Charge", never).charge, refund: acceptsSubject("Refund", never).refund,
			discard: acceptsSubject("Discard", never).discard,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			Suite(Harness{NewSubject: newSubject, Atomic: allAtomic, New: func(*testing.T) challenge.Store { return open(f, nil, nil) }})(t)
		})
	}
	// The stores of two accesses are right as long as nobody comes between.
	for _, b := range raceable() {
		if b.name == "CapIsASumReadBeforeTheWrite" {
			continue // a sum forgets the challenges that are gone: it is wrong alone too
		}
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			h := &Harness{NewSubject: newSubject}
			for _, tc := range subtests {
				t.Run(tc.name, func(t *testing.T) { //nolint:paralleltest // as the suite runs them
					tc.run(t, newProbe(t, open(b.faults, nil, nil), h))
				})
			}
		})
	}
}

// A subtest no broken store fails could be gone and nobody would notice.
func TestMutants_CoverEverySubtest(t *testing.T) {
	t.Parallel()
	covered := map[string]bool{}
	for _, b := range brokenStores() {
		covered[b.fails] = true
	}
	for _, m := range undeclared() {
		covered[m.Fails] = true
	}
	for _, m := range misuses() {
		covered[m.Fails] = true
	}
	want := []string{"Harness"}
	for _, tc := range slices.Concat(subtests, concurrent) {
		want = append(want, tc.name)
	}
	forced := 0
	for _, m := range raced {
		for _, sc := range m.scenarios {
			want = append(want, "Interleaved"+m.method+"/"+sc.name)
			forced++
		}
	}
	for _, name := range want {
		if !covered[name] {
			t.Errorf("no broken store fails %s", name)
		}
	}
	if forced != interleavings {
		t.Errorf("%d interleavings, want %d", forced, interleavings)
	}
}
