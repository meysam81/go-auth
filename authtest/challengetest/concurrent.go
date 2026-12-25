package challengetest

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

const callers = 32

// concurrent are the rules that callers who really race prove, for the methods a
// harness names in Atomic too.
var concurrent = []subtest{
	{"ConcurrentCreate_OneLeft", concurrentCreate},
	{"ConcurrentCreateAndAdvance_OneSlot", concurrentCreateAndAdvance},
	{"ConcurrentSpend_NeverOverTheChallenge", concurrentSpendChallenge},
	{"ConcurrentSpend_NeverOverTheCounter", concurrentSpendCounter},
	{"ConcurrentCharge_NeverOverTheLimit", concurrentCharge},
	{"ConcurrentRefund_NeverBelowZero", concurrentRefund},
	{"ConcurrentChargeAndRefund", concurrentChargeAndRefund},
	{"ConcurrentAdvance_OneWinner", concurrentAdvance},
	{"ConcurrentAdvance_OneSlot", concurrentAdvanceOneSlot},
	{"ConcurrentAdvanceAndSpend", concurrentAdvanceAndSpend},
	{"ConcurrentAdvanceAndDiscard", concurrentAdvanceAndDiscard},
	{"ConcurrentConsume_OneWinner", concurrentConsume},
	{"ConcurrentConsumeAndAdvance", concurrentConsumeAndAdvance},
	{"ConcurrentConsumeAndSpend", concurrentConsumeAndSpend},
	{"ConcurrentCreateAndSpend", concurrentCreateAndSpend},
	{"ConcurrentFind_AnswersWhatWasAsked", concurrentFind},
}

// together makes the calls at the same moment and fails on the first error of
// any.
func together(t *testing.T, calls ...func() error) {
	t.Helper()
	errs := make([]error, len(calls))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() {
			<-start
			errs[i] = call()
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d of %d at once: %v", i, len(calls), err)
		}
	}
}

// times returns n calls of one function.
func times(n int, call func(i int) error) []func() error {
	calls := make([]func() error, n)
	for i := range calls {
		calls[i] = func() error { return call(i) }
	}
	return calls
}

// pairs makes two calls for each of n subjects, all at once, the order in which
// the two are started alternating.
func pairs(t *testing.T, n int, of func(i int) (first, second func() error)) {
	t.Helper()
	calls := make([]func() error, 0, 2*n)
	for i := range n {
		first, second := of(i)
		if i%2 == 1 {
			first, second = second, first
		}
		calls = append(calls, first, second)
	}
	together(t, calls...)
}

// kept counts the records of a list that the store still holds.
func (p *probe) kept(t *testing.T, records []challenge.Record, now time.Time) int {
	t.Helper()
	n := 0
	for i := range records {
		if p.found(t, records[i].Token, now) {
			n++
		}
	}
	return n
}

func concurrentCreate(t *testing.T, p *probe) {
	records := make([]challenge.Record, callers)
	for i := range records {
		records[i] = p.build(t, challenge.SignIn, "", future)
	}
	together(t, times(callers, func(i int) error { return p.store.Create(p.ctx, cloneRecord(&records[i]), future) })...)
	if n := p.kept(t, records, future); n != 1 {
		t.Errorf("%d challenges are open in one slot, want 1", n)
	}
}

// racing is one subject of many that race apart from each other.
type racing struct {
	probe
	records []challenge.Record
	step    *challenge.Advance
	applied bool
	spent   challenge.SpendResult
}

// crowd returns n subjects, each prepared by f.
func (p *probe) crowd(t *testing.T, n int, f func(r *racing)) []*racing {
	t.Helper()
	all := make([]*racing, n)
	for i := range all {
		all[i] = &racing{probe: *p}
		all[i].subject = p.h.NewSubject(t)
		f(all[i])
	}
	return all
}

func (r *racing) advancing(a *challenge.Advance, now time.Time) func() error {
	return func() error {
		applied, err := r.store.Advance(r.ctx, *a, now)
		r.applied = applied
		return err
	}
}

func concurrentCreateAndAdvance(t *testing.T, p *probe) {
	all := p.crowd(t, callers, func(r *racing) {
		moving := r.made(t, challenge.SignIn, "", future)
		r.step = r.into(t, &moving, challenge.Recovery, future)
		r.records = []challenge.Record{r.build(t, challenge.Recovery, "", future), *after(&moving, r.step)}
	})
	pairs(t, len(all), func(i int) (func() error, func() error) {
		r := all[i]
		return func() error { return r.store.Create(r.ctx, cloneRecord(&r.records[0]), future) }, r.advancing(r.step, future)
	})
	for _, r := range all {
		if !r.applied {
			t.Fatal("a move into a slot that is being created was refused")
		}
		if n := r.kept(t, r.records, future); n != 1 {
			t.Fatalf("%d challenges are open in one slot, want 1", n)
		}
	}
}

func concurrentSpendChallenge(t *testing.T, p *probe) {
	const places = 10
	r := p.made(t, challenge.StepUp, "family-1", future)
	outcomes := make([]challenge.Outcome, callers)
	request := challenge.SpendRequest{ID: r.ID, Token: r.Token, PerChallenge: places, Charges: []challenge.Charge{charge(p.whole(), plenty)}}
	together(t, times(callers, func(i int) error {
		res, err := p.store.Spend(p.ctx, request, future)
		outcomes[i] = res.Outcome
		return err
	})...)
	if got := tally(outcomes); got != [4]int{0, places, callers - places, 0} {
		t.Errorf("%d callers for %d attempts: refused, spent, exhausted, locked = %v", callers, places, got)
	}
	r.Attempts = places
	p.holds(t, "every attempt that was answered as spent", &r, future)
	p.count(t, "every attempt that was answered as spent", p.whole(), places, future)
}

func tally(outcomes []challenge.Outcome) (n [4]int) {
	for _, o := range outcomes {
		n[o]++
	}
	return n
}

func concurrentSpendCounter(t *testing.T, p *probe) {
	const places = 10
	records := make([]challenge.Record, callers)
	for i := range records {
		records[i] = p.made(t, challenge.StepUp, fmt.Sprintf("family-%d", i), future)
	}
	outcomes := make([]challenge.Outcome, callers)
	together(t, times(callers, func(i int) error {
		res, err := p.store.Spend(p.ctx, challenge.SpendRequest{
			ID: records[i].ID, Token: records[i].Token, PerChallenge: plenty,
			Charges: []challenge.Charge{charge(p.session(records[i].Session), plenty), charge(p.whole(), places)},
		}, future)
		outcomes[i] = res.Outcome
		return err
	})...)
	if got := tally(outcomes); got != [4]int{0, places, 0, callers - places} {
		t.Errorf("%d challenges of one subject for %d attempts: refused, spent, exhausted, locked = %v", callers, places, got)
	}
	p.count(t, "every attempt that was answered as spent", p.whole(), places, future)
	for i := range records {
		if outcomes[i] == challenge.OutcomeSpent {
			records[i].Attempts++
		}
		p.holds(t, "a spend that was refused took nothing", &records[i], future)
		p.count(t, "a spend that was refused took nothing", p.session(records[i].Session), records[i].Attempts, future)
	}
}

func concurrentCharge(t *testing.T, p *probe) {
	const places = 10
	ended := exact.Add(window)
	for name, prepare := range map[string]func(c challenge.Counter) int{ // returns how many places are taken
		"a fresh counter":     func(challenge.Counter) int { return 0 },
		"an open window":      func(c challenge.Counter) int { p.take(t, c, 3, ended.Add(-time.Minute)); return 3 },
		"a window that ended": func(c challenge.Counter) int { p.take(t, c, places, exact); return 0 },
	} {
		c := p.session(name)
		free := places - prepare(c)
		outcomes := make([]challenge.Outcome, callers)
		together(t, times(callers, func(i int) error {
			res, err := p.store.Charge(p.ctx, []challenge.Charge{charge(c, places)}, ended)
			outcomes[i] = res.Outcome
			return err
		})...)
		if got := tally(outcomes); got != [4]int{0, free, 0, callers - free} {
			t.Errorf("%s: %d callers for %d places: refused, spent, exhausted, locked = %v", name, callers, free, got)
		}
		p.count(t, name, c, places, ended)
	}
}

func concurrentRefund(t *testing.T, p *probe) {
	c := p.whole()
	receipts := p.take(t, c, 5, future)
	together(t, times(callers, func(int) error { return p.store.Refund(p.ctx, receipts[:1], future) })...)
	p.allows(t, "more receipts than attempts, at once", c, 3, 3, future)
}

func concurrentChargeAndRefund(t *testing.T, p *probe) {
	c := p.whole()
	receipts := p.take(t, c, callers/2, future)
	pairs(t, callers/2, func(i int) (func() error, func() error) {
		return func() error { return p.store.Refund(p.ctx, receipts[i:i+1], future) },
			func() error {
				res, err := p.store.Charge(p.ctx, []challenge.Charge{charge(c, plenty)}, future)
				if err == nil && res.Outcome != challenge.OutcomeSpent {
					return fmt.Errorf("outcome %d with places left", res.Outcome)
				}
				return err
			}
	})
	p.count(t, "as many given back as taken", c, callers/2, future)
}

func concurrentAdvance(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	receipts := p.take(t, p.whole(), 3, future)
	steps, applied := make([]*challenge.Advance, callers), make([]bool, callers)
	for i := range steps {
		steps[i] = p.step(t, &r, future)
		steps[i].Refund = receipts[:1]
	}
	together(t, times(callers, func(i int) (err error) {
		applied[i], err = p.store.Advance(p.ctx, *steps[i], future)
		return err
	})...)
	winners := 0
	for i := range steps {
		if applied[i] {
			winners++
			p.holds(t, "the step that was answered as applied", after(&r, steps[i]), future)
		} else {
			p.gone(t, "a step that was refused", future, steps[i].Next)
		}
	}
	if winners != 1 {
		t.Errorf("%d of %d steps from one digest applied, want 1", winners, callers)
	}
	p.count(t, "one refund", p.whole(), 2, future)
}

func concurrentAdvanceOneSlot(t *testing.T, p *probe) {
	all := p.crowd(t, 2*callers/4, func(*racing) {})
	type move struct {
		step    *challenge.Advance
		applied bool
		record  challenge.Record
	}
	moves := make([][2]*move, len(all))
	for i, r := range all {
		for j, class := range []challenge.Class{challenge.SignIn, challenge.FederatedSignIn} {
			from := r.made(t, class, "", future)
			m := &move{step: r.into(t, &from, challenge.Recovery, future)}
			m.record = *after(&from, m.step)
			moves[i][j] = m
		}
	}
	pairs(t, len(all), func(i int) (func() error, func() error) {
		run := func(m *move) func() error {
			return func() (err error) {
				m.applied, err = p.store.Advance(p.ctx, *m.step, future)
				return err
			}
		}
		return run(moves[i][0]), run(moves[i][1])
	})
	for i, r := range all {
		if !moves[i][0].applied || !moves[i][1].applied {
			t.Fatal("a move into a slot was refused because another one raced it")
		}
		if n := r.kept(t, []challenge.Record{moves[i][0].record, moves[i][1].record}, future); n != 1 {
			t.Fatalf("%d challenges are open in one slot, want 1", n)
		}
	}
}

// racers is how many subjects race a pair of calls each: with their two calls
// they fill the connections a harness holds open.
const racers = callers / 2

func (r *racing) spending(of *challenge.Record, now time.Time) func() error {
	return func() error {
		res, err := r.store.Spend(r.ctx, challenge.SpendRequest{
			ID: of.ID, Token: of.Token, PerChallenge: plenty, Charges: []challenge.Charge{charge(r.whole(), plenty)},
		}, now)
		r.spent = res
		return err
	}
}

// spentOnce returns 1 when the racing spend was answered as spent.
func (r *racing) spentOnce() int {
	if r.spent.Outcome == challenge.OutcomeSpent {
		return 1
	}
	return 0
}

func concurrentAdvanceAndSpend(t *testing.T, p *probe) {
	all := p.crowd(t, racers, func(r *racing) {
		r.records = []challenge.Record{r.made(t, challenge.SignIn, "", future)}
		r.step = r.step1(t)
	})
	pairs(t, len(all), func(i int) (func() error, func() error) {
		return all[i].advancing(all[i].step, future), all[i].spending(&all[i].records[0], future)
	})
	for _, r := range all {
		if !r.applied {
			t.Fatal("a step was refused because an attempt raced it")
		}
		want := after(&r.records[0], r.step)
		want.Attempts = r.spentOnce()
		r.holds(t, "an attempt that was answered as spent, and no other, is counted", want, future)
		r.count(t, "an attempt that was answered as spent, and no other, is counted", r.whole(), r.spentOnce(), future)
	}
}

// step1 is a step of the first record.
func (r *racing) step1(t *testing.T) *challenge.Advance {
	t.Helper()
	return r.probe.step(t, &r.records[0], future)
}

func concurrentAdvanceAndDiscard(t *testing.T, p *probe) {
	all := p.crowd(t, racers, func(r *racing) {
		r.records = []challenge.Record{r.made(t, challenge.SignIn, "", future)}
		r.step = r.into(t, &r.records[0], challenge.Recovery, future)
	})
	pairs(t, len(all), func(i int) (func() error, func() error) {
		r := all[i]
		return r.advancing(r.step, future), func() error { return r.store.Discard(r.ctx, r.subject, future) }
	})
	for _, r := range all {
		r.gone(t, "a discard that a step raced", future, r.records[0].Token, r.step.Next)
	}
}

func concurrentConsume(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	receipts := p.take(t, p.whole(), 3, future)
	consumed := make([]bool, callers)
	together(t, times(callers, func(i int) (err error) {
		consumed[i], err = p.store.Consume(p.ctx, r.ID, r.Token, receipts[:1], future)
		return err
	})...)
	if n := len(slices.DeleteFunc(consumed, func(ok bool) bool { return !ok })); n != 1 {
		t.Errorf("%d of %d completions of one challenge succeeded, want 1", n, callers)
	}
	p.count(t, "one refund", p.whole(), 2, future)
	p.gone(t, "a consumed challenge", future, r.Token)
}

func (r *racing) consuming(of *challenge.Record, ok *bool, now time.Time) func() error {
	return func() (err error) {
		*ok, err = r.store.Consume(r.ctx, of.ID, of.Token, nil, now)
		return err
	}
}

func concurrentConsumeAndAdvance(t *testing.T, p *probe) {
	consumed := make([]bool, racers)
	all := p.crowd(t, racers, func(r *racing) {
		r.records = []challenge.Record{r.made(t, challenge.SignIn, "", future)}
		r.step = r.step1(t)
	})
	pairs(t, len(all), func(i int) (func() error, func() error) {
		return all[i].consuming(&all[i].records[0], &consumed[i], future), all[i].advancing(all[i].step, future)
	})
	for i, r := range all {
		if consumed[i] == r.applied {
			t.Fatalf("consumed %v and advanced %v from one digest: exactly one may end it", consumed[i], r.applied)
		}
		if r.found(t, r.step.Next, future) != r.applied {
			t.Fatalf("the step was answered %v and its digest is found: %v", r.applied, !r.applied)
		}
	}
}

func concurrentConsumeAndSpend(t *testing.T, p *probe) {
	consumed := make([]bool, racers)
	all := p.crowd(t, racers, func(r *racing) { r.records = []challenge.Record{r.made(t, challenge.SignIn, "", future)} })
	pairs(t, len(all), func(i int) (func() error, func() error) {
		return all[i].consuming(&all[i].records[0], &consumed[i], future), all[i].spending(&all[i].records[0], future)
	})
	for i, r := range all {
		if !consumed[i] {
			t.Fatal("a completion was refused because an attempt raced it")
		}
		r.gone(t, "a challenge that was consumed while an attempt raced it", future, r.records[0].Token)
		r.count(t, "an attempt that was answered as spent, and no other, is counted", r.whole(), r.spentOnce(), future)
	}
}

func concurrentCreateAndSpend(t *testing.T, p *probe) {
	all := p.crowd(t, racers, func(r *racing) {
		r.records = []challenge.Record{r.made(t, challenge.SignIn, "", future), r.build(t, challenge.SignIn, "", future)}
	})
	pairs(t, len(all), func(i int) (func() error, func() error) {
		r := all[i]
		return func() error { return r.store.Create(r.ctx, cloneRecord(&r.records[1]), future) }, r.spending(&r.records[0], future)
	})
	for _, r := range all {
		r.holds(t, "a new challenge starts at its own count", &r.records[1], future)
		r.gone(t, "the one it replaced", future, r.records[0].Token)
		r.count(t, "an attempt that was answered as spent, and no other, is counted", r.whole(), r.spentOnce(), future)
	}
}

// concurrentFind reads while steps rotate the digest: an index and a record read
// apart from each other can answer a record under a digest nobody asked for.
func concurrentFind(t *testing.T, p *probe) {
	r := p.made(t, challenge.SignIn, "", future)
	const steps = 32
	rotations := make([]*challenge.Advance, steps)
	states := append(make([]challenge.Record, 0, steps+1), r)
	for i := range rotations {
		last := &states[len(states)-1]
		rotations[i] = p.step(t, last, future)
		rotations[i].Stage = fmt.Sprintf("step %d", i)
		states = append(states, *after(last, rotations[i]))
	}
	const readers = 8
	calls := append(make([]func() error, 0, readers+1), func() error {
		for i, a := range rotations {
			if ok, err := p.store.Advance(p.ctx, *a, future); err != nil || !ok {
				return fmt.Errorf("step %d = %v, %w", i, ok, err)
			}
		}
		return nil
	})
	for reader := range readers {
		calls = append(calls, func() error {
			for i := range 4 * steps {
				asked := &states[(i+reader)%len(states)]
				got, err := p.store.Find(p.ctx, []keyring.Digest{asked.Token}, future)
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				if at := roundtrip.Diff(got, *asked); at != "" {
					return fmt.Errorf("asked for the digest of %q and got another state of the challenge, %q: %s differs", asked.Stage, got.Stage, at)
				}
			}
			return nil
		})
	}
	together(t, calls...)
}
