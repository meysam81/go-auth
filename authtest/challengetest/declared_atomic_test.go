package challengetest

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
)

// liar is a store that names a method in Atomic that is not atomic. Only callers
// who really overlap show it, so a meeting makes them.
type liar struct {
	name, fails  string // fails is a subtest of concurrent
	wrong, rival string // one method when it races itself
	faults
	when func(s *brokenStore, key string) bool
}

var liars = []liar{
	{name: "CreateRacesUndeclared", fails: "ConcurrentCreate_OneLeft", wrong: "Create", rival: "Create", faults: faults{create: createReadsThenInserts}},
	{name: "CreateWithoutTheLockUndeclared", fails: "ConcurrentCreateAndAdvance_OneSlot", wrong: "Create", rival: "Advance", faults: faults{create: createWithoutTheLock}},
	{name: "SpendRacesUndeclared", fails: "ConcurrentSpend_NeverOverTheChallenge", wrong: "Spend", rival: "Spend", faults: faults{spend: spendWritesBack}},
	{name: "SpendCounterRacesUndeclared", fails: "ConcurrentSpend_NeverOverTheCounter", wrong: "Spend", rival: "Spend", faults: faults{spend: spendWritesStaleCounter}},
	{name: "SpendRevivesConsumedUndeclared", fails: "ConcurrentConsumeAndSpend", wrong: "Spend", rival: "Consume", faults: faults{spend: spendWritesBack}},
	{name: "SpendWritesBackUndeclared", fails: "ConcurrentCreateAndSpend", wrong: "Spend", rival: "Create", faults: faults{spend: spendWritesBack}},
	{name: "ChargeRacesUndeclared", fails: "ConcurrentCharge_NeverOverTheLimit", wrong: "Charge", rival: "Charge", faults: faults{charge: chargeInSteps(always, (*brokenStore).addStale)}},
	{name: "RefundRacesUndeclared", fails: "ConcurrentRefund_NeverBelowZero", wrong: "Refund", rival: "Refund", faults: faults{refund: refundReadsThenWrites}, when: (*brokenStore).oneLeft},
	{name: "RefundWritesStaleCountUndeclared", fails: "ConcurrentChargeAndRefund", wrong: "Refund", rival: "Charge", faults: faults{refund: refundWritesStaleCount}},
	{name: "AdvanceRacesUndeclared", fails: "ConcurrentAdvance_OneWinner", wrong: "Advance", rival: "Advance", faults: faults{advance: advanceUnlessGone}},
	{name: "AdvanceSlotRacesUndeclared", fails: "ConcurrentAdvance_OneSlot", wrong: "Advance", rival: "Advance", faults: faults{advance: advanceBesideAnother(errUnique)}},
	{name: "AdvanceStaleCountUndeclared", fails: "ConcurrentAdvanceAndSpend", wrong: "Advance", rival: "Spend", faults: faults{advance: advanceStaleCount}},
	{name: "AdvanceRevivesDiscardedUndeclared", fails: "ConcurrentAdvanceAndDiscard", wrong: "Advance", rival: "Discard", faults: faults{advance: advanceRevives}},
	{name: "ConsumeRacesUndeclared", fails: "ConcurrentConsume_OneWinner", wrong: "Consume", rival: "Consume", faults: faults{consume: consumeByID}},
	{name: "ConsumeDeletesTheAdvancedUndeclared", fails: "ConcurrentConsumeAndAdvance", wrong: "Consume", rival: "Advance", faults: faults{consume: consumeByID}},
	{name: "DiscardSlotBySlotUndeclared", fails: "ConcurrentAdvanceAndDiscard", wrong: "Discard", rival: "Advance", faults: faults{discard: discardSlotBySlot}},
	{name: "FindReadsTwice", fails: "ConcurrentFind_AnswersWhatWasAsked", wrong: "Find", rival: "Advance"},
}

// oneLeft reports whether the counter of key holds one attempt.
func (s *brokenStore) oneLeft(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, w := range s.counters {
		if counterKey(c) == key {
			return w.used == 1
		}
	}
	return false
}

// findReadsTwice reads the index, waits for a step, and reads the record without
// a look at its digest. The first step waits for the first reader.
func findReadsTwice() faults {
	var once, first sync.Once
	reading, rotated := make(chan struct{}), make(chan struct{})
	return faults{
		find: func(s *brokenStore, handles []keyring.Digest, now time.Time) (challenge.Record, error) {
			r, err := s.rightFind(handles, now)
			if err != nil || !atOnce() {
				return r, err
			}
			once.Do(func() { close(reading) })
			wait(rotated)
			s.mu.Lock()
			defer s.mu.Unlock()
			return cloneRecord(s.byID(r.ID)), nil
		},
		advance: func(s *brokenStore, a challenge.Advance, now time.Time) (bool, error) {
			if atOnce() {
				wait(reading)
				defer first.Do(func() { close(rotated) })
			}
			return s.rightAdvance(a, now)
		},
	}
}

func undeclared() []mutant.Mutant {
	rows := make([]mutant.Mutant, len(liars))
	for i := range liars {
		l := &liars[i]
		rows[i] = mutant.Mutant{Name: l.name, Fails: l.fails, Suite: Suite(Harness{
			NewSubject: newSubject, Atomic: allAtomic,
			New: func(t *testing.T) challenge.Store {
				if !strings.HasSuffix(t.Name(), "/"+l.fails) {
					return NewMemoryStore() // the two would not meet
				}
				if l.wrong == "Find" {
					return open(findReadsTwice(), nil, nil)
				}
				return open(l.faults, nil, &meeting{wrong: l.wrong, rival: l.rival, when: l.when})
			},
		})}
	}
	return rows
}

// Attack: a harness names a method in Atomic that is not (CWE-367). For every
// raced method, and for Create both ways it can fail, a store that does is
// caught by callers who really race.
func TestDeclaredAtomic_EveryRacedMethodIsCaught(t *testing.T) {
	t.Parallel()
	for _, method := range allAtomic {
		if !slices.ContainsFunc(liars, func(l liar) bool { return l.wrong == method }) {
			panic(fmt.Sprintf("no store names %s in Atomic wrongly", method))
		}
	}
	mutant.Run(t, undeclared()...)
}
