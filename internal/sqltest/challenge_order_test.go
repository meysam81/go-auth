package sqltest

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/challenge"
)

// PostgreSQL ends the side of a deadlock whose wait lasts deadlock_timeout first. Only a
// superuser, or a role that was granted it, may set that.
const (
	endedFirst = "10ms"
	neverEnded = "10min"
)

// anotherStepUp is the step-up of another session of racer. It is charged to a counter of
// its own session and then to the one that it shares with the first.
func anotherStepUp() (r challenge.Record, charges []challenge.Charge) {
	a := arg{subject: racer().subject, flow: "another", id: []byte{9, 9}, at: t0}
	own := a.charges()[0]
	own.Counter.Session = a.challenge().Session
	return a.challenge(), append([]challenge.Charge{own}, a.charges()...)
}

// ofAnother are the calls that hold the challenge of anotherStepUp and then want its
// counters. An answer of Consume reads as spent or refused.
var ofAnother = map[string]struct {
	wants stated // the statement on a counter
	call  func(ctx context.Context, s stores) (challenge.Outcome, error)
	taken int // attempts taken from the shared counter before the call: its own, and that of racer
}{
	"Spend": {
		wants: takeOne, taken: 1,
		call: func(ctx context.Context, s stores) (challenge.Outcome, error) {
			r, charges := anotherStepUp()
			got, err := s.challenges.Spend(ctx, challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: challengeLimit, Charges: charges}, t0)
			return got.Outcome, err
		},
	},
	"Consume": {
		wants: giveOne, taken: 2,
		call: func(ctx context.Context, s stores) (challenge.Outcome, error) {
			r, charges := anotherStepUp()
			receipts := make([]challenge.Receipt, len(charges))
			for i, c := range charges {
				receipts[i] = challenge.Receipt{Counter: c.Counter, WindowEnds: t0.Add(c.Window)}
			}
			switch ok, err := s.challenges.Consume(ctx, r.ID, r.Token, receipts, t0); {
			case ok:
				return challenge.OutcomeSpent, err
			case err == nil:
				return challenge.OutcomeRefused, nil
			default:
				return 0, err
			}
		},
	},
}

// ending is a transaction in the order that the package documentation gives: a call that
// takes the subject's row, Consume, and a call that deletes the subject's challenges.
type ending struct {
	begin, end string // of takesTheSubject
	counters   int    // rows of sharedCounter once it was committed
}

var endings = []ending{{begin: "RevokeSubject", end: "Discard", counters: 1}, {begin: "Purge", end: "DeleteSubject", counters: 0}}

// consumed runs the transaction up to its last call. It holds the shared counter then,
// to which Consume has given an attempt back.
func (e ending) consumed(t *testing.T, bound stores) {
	t.Helper()
	ctx, first := t.Context(), racer()
	if err := takesTheSubject[e.begin](ctx, bound.on(), bound); err != nil {
		t.Fatalf("%s: %v", e.begin, err)
	}
	if ok, err := bound.challenges.Consume(ctx, first.challengeID(), first.handoff(), first.receipts(), t0); err != nil || !ok {
		t.Fatalf("Consume = (%v, %v)", ok, err)
	}
}

func (e ending) last(ctx context.Context, bound stores) error {
	return takesTheSubject[e.end](ctx, bound.on(), bound)
}

// The rows of racer that the test looks at.
const (
	sharedCounter = "goauth_challenge_counters" + ofRacer + " AND session = ''"
	ownCounter    = "goauth_challenge_counters" + ofRacer + " AND session <> ''" // of anotherStepUp
	liveFamily    = "goauth_families" + ofRacer + " AND revoked_at IS NULL"
)

func used(counter string, n int) string { return fmt.Sprintf("%s AND used = %d", counter, n) }

// What is left over in the documented order. The transaction holds a counter, because
// Consume gives the attempts back, and wants every challenge of the subject; a call for
// another challenge holds that and wants the counter. The database ends one of the two:
// an outage and never an answer, with nothing of it written, and it can be made again
// (deadlock, CWE-833).
func TestChallengeStore_ConsumedUnitMeetsAnotherChallenge(t *testing.T) {
	t.Parallel()
	for _, e := range endings {
		for name := range ofAnother {
			t.Run(e.end+" is ended beside "+name, func(t *testing.T) { t.Parallel(); e.isEnded(t, name) })
			t.Run(name+" is ended beside "+e.end, func(t *testing.T) { t.Parallel(); e.endsAnother(t, name) })
		}
	}
}

func twoStepUps(t *testing.T, name, unitTimeout, anotherTimeout string) (admin, unit, another *pool) {
	t.Helper()
	timeout := func(d string) options { return options{params: map[string]string{"deadlock_timeout": d}} }
	pools := onPostgres.migratedAll(t, options{}, timeout(unitTimeout), timeout(anotherTimeout))
	s := newStores(t, pools[0].handle(t))
	seed(t, s, 1)
	r, charges := anotherStepUp()
	createAll(t, s, r)
	if ofAnother[name].taken > 1 {
		if got, err := s.challenges.Charge(t.Context(), charges, t0); err != nil || got.Outcome != challenge.OutcomeSpent {
			t.Fatalf("Charge = (%+v, %v)", got, err)
		}
	}
	pools[0].requireRows(t, "before", map[string]int{used(sharedCounter, ofAnother[name].taken): 1, "goauth_challenges" + ofRacer: 2, liveFamily: 1})
	return pools[0], pools[1], pools[2]
}

// isEnded lets the other call wait first, so that the last call of the transaction closes
// the circle, and it alone looks for one.
func (e ending) isEnded(t *testing.T, name string) {
	t.Helper()
	admin, unit, another := twoStepUps(t, name, endedFirst, neverEnded)
	other, s := ofAnother[name], newStores(t, another.handle(t))
	tx, bound, h := openTx(t, unit)
	e.consumed(t, bound)
	var result challenge.Outcome
	call := started(func() (err error) { result, err = other.call(t.Context(), s); return err })
	blockedBy(t, admin, another, call, h)
	err := e.last(t.Context(), bound)
	requireFault(t, e.end, nil, err)
	if sqlState(err) != deadlockDetected {
		t.Errorf("%s = %v, want a deadlock", e.end, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := call.wait(t); err != nil || result != challenge.OutcomeSpent {
		t.Errorf("%s = (%v, %v), want it to go on", name, result, err)
	}
	// Spend took one more, Consume gave one back, and nothing came from the transaction.
	left := map[string]int{"Spend": 2, "Consume": 1}
	admin.requireRows(t, "after the transaction was ended", map[string]int{
		used(sharedCounter, left[name]): 1, liveFamily: 1,
	})
	if !challenged(t, newStores(t, admin.handle(t)), racer().handoff()) {
		t.Error("the challenge that the transaction consumed is gone")
	}
	again, bound, _ := openTx(t, unit)
	e.consumed(t, bound)
	if err := e.last(t.Context(), bound); err != nil {
		t.Errorf("%s again = %v", e.end, err)
	}
	e.commits(t, admin, again)
}

func (e ending) commits(t *testing.T, admin *pool, tx *sql.Tx) {
	t.Helper()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	admin.requireRows(t, "the transaction that went on", map[string]int{
		"goauth_challenges" + ofRacer: 0, liveFamily: 0, sharedCounter: e.counters,
	})
}

// endsAnother holds the other call between its challenge and its counters until the
// transaction waits for the challenge.
func (e ending) endsAnother(t *testing.T, name string) {
	t.Helper()
	admin, unit, another := twoStepUps(t, name, neverEnded, endedFirst)
	other, s := ofAnother[name], newStores(t, another.handle(t))
	h := another.w.holdAt(t, overlapLimit, func(x event) bool { return squeeze(x.text) == onPostgres.marks(other.wants.asked()) })
	call := started(func() error {
		result, err := other.call(t.Context(), s)
		requireFault(t, name, result, err)
		return err
	})
	h.wait(t)
	tx, bound, _ := openTx(t, unit)
	e.consumed(t, bound)
	last := started(func() error { return e.last(t.Context(), bound) })
	blockedBy(t, admin, unit, last, h)
	h.release()
	if err := call.wait(t); sqlState(err) != deadlockDetected {
		t.Errorf("%s = %v, want a deadlock", name, err)
	}
	if err := last.wait(t); err != nil {
		t.Fatalf("%s = %v, want it to go on", e.end, err)
	}
	e.commits(t, admin, tx)
	if e.counters > 0 { // the transaction gave one back, and nothing came from the other call
		admin.requireRows(t, "after the call was ended", map[string]int{
			used(sharedCounter, other.taken-1): 1, used(ownCounter, 1): other.taken - 1,
		})
	}
	was := admin.snapshot(t)
	if result, err := other.call(t.Context(), s); err != nil || result != challenge.OutcomeRefused {
		t.Errorf("%s again = (%v, %v), want it refused", name, result, err)
	}
	admin.requireUnchanged(t, name+" again, for a challenge that is gone", was)
}
