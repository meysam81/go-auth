package challengetest

import (
	"testing"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// scenario forces two calls to interleave: race runs the second inside the
// first, between two of its accesses to the data. Its checks accept what either
// order of the two allows.
type scenario struct {
	name string
	run  func(t *testing.T, p *probe, race func(first, second func()))
}

var (
	createScenarios = []scenario{
		{"CreateInside", createInsideCreate},
		{"AdvanceInside", advanceInsideCreate},
		{"AdvanceIntoTheSlot", advanceIntoTheSlot},
		{"SpendInside", spendInsideCreate},
	}
	spendScenarios = []scenario{
		{"LastAttempt", lastAttempt},
		{"LastPlace", lastPlaceOfTwo},
		{"CreateInside", createInsideSpend},
		{"AdvanceInside", advanceInsideSpend},
		{"ConsumeInside", consumeInsideSpend},
		{"DiscardInside", discardInsideSpend},
		{"RefundInside", refundInsideSpend},
	}
	chargeScenarios = []scenario{
		{"LastPlace", lastPlace},
		{"FreshCounter", freshCounter},
		{"EndedWindow", endedWindow},
		{"RefundInside", refundInsideCharge},
	}
	refundScenarios = []scenario{
		{"RefundInside", refundInsideRefund},
		{"ChargeInside", chargeInsideRefund},
		{"NewWindowInside", newWindowInsideRefund},
	}
	advanceScenarios = []scenario{
		{"OneWinner", advanceOneWinner},
		{"OneSlot", advanceOneSlot},
		{"SpendInside", spendInsideAdvance},
		{"ConsumeInside", consumeInsideAdvance},
		{"CreateInside", createInsideAdvance},
		{"DiscardInside", discardInsideAdvance},
	}
	consumeScenarios = []scenario{
		{"OneWinner", consumeOneWinner},
		{"AdvanceInside", advanceInsideConsume},
		{"SpendInside", spendInsideConsume},
		{"CreateInside", createInsideConsume},
	}
	discardScenarios = []scenario{
		{"AdvanceInside", advanceInsideDiscard},
	}
)

// result is what one of two racing calls answered.
type result struct {
	ok    bool
	spent challenge.SpendResult
	err   error
}

func (p *probe) creating(r *challenge.Record, out *result) func() {
	return func() { out.err = p.store.Create(p.ctx, cloneRecord(r), exact) }
}

func (p *probe) advancing(a *challenge.Advance, out *result) func() {
	return func() { out.ok, out.err = p.store.Advance(p.ctx, *a, exact) }
}

func (p *probe) consuming(r *challenge.Record, refund []challenge.Receipt, out *result) func() {
	return func() { out.ok, out.err = p.store.Consume(p.ctx, r.ID, r.Token, refund, exact) }
}

func (p *probe) spending(r *challenge.Record, perChallenge, limit int, out *result) func() {
	return func() {
		out.spent, out.err = p.store.Spend(p.ctx, challenge.SpendRequest{
			ID: r.ID, Token: r.Token, PerChallenge: perChallenge, Charges: []challenge.Charge{charge(p.whole(), limit)},
		}, exact)
	}
}

func (p *probe) charging(limit int, out *result) func() {
	return func() {
		out.spent, out.err = p.store.Charge(p.ctx, []challenge.Charge{charge(p.whole(), limit)}, exact)
	}
}

func (p *probe) refunding(receipts []challenge.Receipt, out *result) func() {
	return func() { out.err = p.store.Refund(p.ctx, receipts, exact) }
}

// answered requires both calls to have answered at all: a race is never an
// error.
func answered(t *testing.T, results ...*result) {
	t.Helper()
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("call %d of two that raced: %v", i+1, r.err)
		}
	}
}

func (r *result) took() bool { return r.spent.Outcome == challenge.OutcomeSpent }

// one returns 1 when ok.
func one(ok bool) int {
	if ok {
		return 1
	}
	return 0
}

// only requires exactly one of two tokens to be found.
func (p *probe) only(t *testing.T, why string, handles ...keyring.Digest) {
	t.Helper()
	n := 0
	for _, handle := range handles {
		n += one(p.found(t, handle, exact))
	}
	if n != 1 {
		t.Fatalf("%s: %d challenges are open, want 1", why, n)
	}
}

func createInsideCreate(t *testing.T, p *probe, race func(first, second func())) {
	a, b := p.build(t, challenge.SignIn, "", exact), p.build(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.creating(&a, &x), p.creating(&b, &y))
	answered(t, &x, &y)
	p.only(t, "two challenges created in one slot", a.Token, b.Token)
}

func advanceInsideCreate(t *testing.T, p *probe, race func(first, second func())) {
	old := p.made(t, challenge.SignIn, "", exact)
	fresh := p.build(t, challenge.SignIn, "", exact)
	step := p.into(t, &old, challenge.Recovery, exact)
	var x, y result
	race(p.creating(&fresh, &x), p.advancing(step, &y))
	answered(t, &x, &y)
	p.holds(t, "a challenge created while another left the slot", &fresh, exact)
	p.gone(t, "the digest before the step", exact, old.Token)
	if y.ok {
		p.holds(t, "a step that was answered as applied", after(&old, step), exact)
	} else {
		p.gone(t, "a step that was refused", exact, step.Next)
	}
}

// advanceIntoTheSlot needs an empty slot: over a held one the insert waits for
// the row and the pair ends well without the subject's lock too.
func advanceIntoTheSlot(t *testing.T, p *probe, race func(first, second func())) {
	moving := p.made(t, challenge.SignIn, "", exact)
	fresh := p.build(t, challenge.Recovery, "", exact)
	step := p.into(t, &moving, challenge.Recovery, exact)
	var x, y result
	race(p.creating(&fresh, &x), p.advancing(step, &y))
	answered(t, &x, &y)
	if !y.ok {
		t.Fatal("a move into a slot that is being created was refused")
	}
	p.gone(t, "the digest before the step", exact, moving.Token)
	p.only(t, "one challenge created in a slot and one moved there", fresh.Token, step.Next)
	if p.found(t, fresh.Token, exact) {
		p.holds(t, "the created challenge", &fresh, exact)
	} else {
		p.holds(t, "the moved challenge", after(&moving, step), exact)
	}
}

func spendInsideCreate(t *testing.T, p *probe, race func(first, second func())) {
	old, fresh := p.made(t, challenge.SignIn, "", exact), p.build(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.creating(&fresh, &x), p.spending(&old, plenty, plenty, &y))
	answered(t, &x, &y)
	p.holds(t, "a new challenge starts at its own count", &fresh, exact)
	p.count(t, "an attempt that was answered as spent, and no other, is counted", p.whole(), one(y.took()), exact)
}

func lastAttempt(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.spending(&r, 1, plenty, &x), p.spending(&r, 1, plenty, &y))
	answered(t, &x, &y)
	if one(x.took())+one(y.took()) != 1 || one(x.spent.Outcome == challenge.OutcomeExhausted)+one(y.spent.Outcome == challenge.OutcomeExhausted) != 1 {
		t.Fatalf("two callers for the last attempt: outcomes %d and %d", x.spent.Outcome, y.spent.Outcome)
	}
	r.Attempts = 1
	p.holds(t, "the last attempt", &r, exact)
	p.count(t, "the last attempt", p.whole(), 1, exact)
}

func lastPlaceOfTwo(t *testing.T, p *probe, race func(first, second func())) {
	a, b := p.made(t, challenge.StepUp, "family-1", exact), p.made(t, challenge.StepUp, "family-2", exact)
	// Every attempt is on a challenge, so a cap that is a sum over the challenges
	// stands at the number of the counter and is right without a race.
	for _, r := range []*challenge.Record{&a, &a, &b, &b} {
		p.spend(t, "a fixture", r, plenty, exact, challenge.OutcomeSpent, charge(p.whole(), plenty))
		r.Attempts++
	}
	var x, y result
	race(p.spending(&a, plenty, 5, &x), p.spending(&b, plenty, 5, &y))
	answered(t, &x, &y)
	oneTookTheLast(t, &x, &y)
	a.Attempts += one(x.took())
	b.Attempts += one(y.took())
	p.holds(t, "a spend that was locked out took nothing", &a, exact)
	p.holds(t, "a spend that was locked out took nothing", &b, exact)
	p.count(t, "the last place", p.whole(), 5, exact)
}

func oneTookTheLast(t *testing.T, x, y *result) {
	t.Helper()
	locked := one(x.spent.Outcome == challenge.OutcomeLocked) + one(y.spent.Outcome == challenge.OutcomeLocked)
	if one(x.took())+one(y.took()) != 1 || locked != 1 {
		t.Fatalf("two callers for the last place of a counter: outcomes %d and %d", x.spent.Outcome, y.spent.Outcome)
	}
}

func createInsideSpend(t *testing.T, p *probe, race func(first, second func())) {
	old, fresh := p.made(t, challenge.SignIn, "", exact), p.build(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.spending(&old, plenty, plenty, &x), p.creating(&fresh, &y))
	answered(t, &x, &y)
	p.holds(t, "a challenge that was created while the old one was tried", &fresh, exact)
	p.gone(t, "the challenge that was replaced", exact, old.Token)
	p.count(t, "an attempt that was answered as spent, and no other, is counted", p.whole(), one(x.took()), exact)
}

func advanceInsideSpend(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.step(t, &r, exact)
	step.Stage = "next"
	var x, y result
	race(p.spending(&r, plenty, plenty, &x), p.advancing(step, &y))
	answered(t, &x, &y)
	p.steppedBesideASpend(t, &r, step, &x, &y)
}

func (p *probe) steppedBesideASpend(t *testing.T, r *challenge.Record, step *challenge.Advance, spend, advance *result) {
	t.Helper()
	if !advance.ok {
		t.Fatal("a step was refused because an attempt raced it")
	}
	want := after(r, step)
	want.Attempts = one(spend.took())
	p.holds(t, "an attempt that was answered as spent, and no other, is counted", want, exact)
	p.gone(t, "the digest before the step", exact, r.Token)
	p.count(t, "an attempt that was answered as spent, and no other, is counted", p.whole(), one(spend.took()), exact)
}

func consumeInsideSpend(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.spending(&r, plenty, plenty, &x), p.consuming(&r, nil, &y))
	answered(t, &x, &y)
	if !y.ok {
		t.Fatal("a completion was refused because an attempt raced it")
	}
	p.gone(t, "a challenge that was consumed while it was tried", exact, r.Token)
	p.count(t, "an attempt that was answered as spent, and no other, is counted", p.whole(), one(x.took()), exact)
}

func discardInsideSpend(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.spending(&r, plenty, plenty, &x), func() { y.err = p.store.Discard(p.ctx, p.subject, exact) })
	answered(t, &x, &y)
	p.gone(t, "a challenge that was discarded while it was tried", exact, r.Token)
	p.count(t, "an attempt that was answered as spent, and no other, is counted", p.whole(), one(x.took()), exact)
}

func refundInsideSpend(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	receipts := p.take(t, p.whole(), 3, exact)
	var x, y result
	race(p.spending(&r, plenty, 5, &x), p.refunding(receipts[:1], &y))
	answered(t, &x, &y)
	if !x.took() {
		t.Fatalf("outcome %d with places left", x.spent.Outcome)
	}
	p.count(t, "one attempt taken and one given back", p.whole(), 3, exact)
}

func lastPlace(t *testing.T, p *probe, race func(first, second func())) {
	p.take(t, p.whole(), 4, exact)
	var x, y result
	race(p.charging(5, &x), p.charging(5, &y))
	answered(t, &x, &y)
	oneTookTheLast(t, &x, &y)
	p.count(t, "the last place", p.whole(), 5, exact)
}

func freshCounter(t *testing.T, p *probe, race func(first, second func())) {
	var x, y result
	race(p.charging(1, &x), p.charging(1, &y))
	answered(t, &x, &y)
	oneTookTheLast(t, &x, &y)
	p.count(t, "the one place of a fresh counter", p.whole(), 1, exact)
}

func endedWindow(t *testing.T, p *probe, race func(first, second func())) {
	p.take(t, p.whole(), 3, exact.Add(-window))
	var x, y result
	race(p.charging(1, &x), p.charging(1, &y))
	answered(t, &x, &y)
	oneTookTheLast(t, &x, &y)
	p.count(t, "the one place of a new window", p.whole(), 1, exact)
}

func refundInsideCharge(t *testing.T, p *probe, race func(first, second func())) {
	receipts := p.take(t, p.whole(), 3, exact)
	var x, y result
	race(p.charging(5, &x), p.refunding(receipts[:1], &y))
	answered(t, &x, &y)
	if !x.took() {
		t.Fatalf("outcome %d with places left", x.spent.Outcome)
	}
	p.count(t, "one attempt taken and one given back", p.whole(), 3, exact)
}

func refundInsideRefund(t *testing.T, p *probe, race func(first, second func())) {
	receipts := p.take(t, p.whole(), 1, exact)
	var x, y result
	race(p.refunding(receipts, &x), p.refunding(receipts, &y))
	answered(t, &x, &y)
	p.allows(t, "one receipt given back twice at once", p.whole(), 2, 2, exact)
}

func chargeInsideRefund(t *testing.T, p *probe, race func(first, second func())) {
	receipts := p.take(t, p.whole(), 3, exact)
	var x, y result
	race(p.refunding(receipts[:1], &x), p.charging(plenty, &y))
	answered(t, &x, &y)
	if !y.took() {
		t.Fatalf("outcome %d with places left", y.spent.Outcome)
	}
	p.count(t, "one attempt given back and one taken", p.whole(), 3, exact)
}

func newWindowInsideRefund(t *testing.T, p *probe, race func(first, second func())) {
	receipts := p.take(t, p.whole(), 2, exact.Add(-window))
	var x, y result
	race(p.refunding(receipts[:1], &x), p.charging(1, &y))
	answered(t, &x, &y)
	if !y.took() {
		t.Fatalf("outcome %d in a window that has ended", y.spent.Outcome)
	}
	p.count(t, "a receipt of the window before", p.whole(), 1, exact)
}

func advanceOneWinner(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	receipts := p.take(t, p.whole(), 3, exact)
	a, b := p.step(t, &r, exact), p.step(t, &r, exact)
	a.Refund, b.Refund = receipts[:1], receipts[:1]
	var x, y result
	race(p.advancing(a, &x), p.advancing(b, &y))
	answered(t, &x, &y)
	if x.ok == y.ok {
		t.Fatalf("two steps from one digest: applied %v and %v, want exactly one", x.ok, y.ok)
	}
	winner, loser := a, b
	if y.ok {
		winner, loser = b, a
	}
	p.holds(t, "the step that was answered as applied", after(&r, winner), exact)
	p.gone(t, "the step that was refused", exact, loser.Next, r.Token)
	p.count(t, "one refund", p.whole(), 2, exact)
}

func advanceOneSlot(t *testing.T, p *probe, race func(first, second func())) {
	a, b := p.made(t, challenge.SignIn, "", exact), p.made(t, challenge.FederatedSignIn, "", exact)
	toA, toB := p.into(t, &a, challenge.Recovery, exact), p.into(t, &b, challenge.Recovery, exact)
	var x, y result
	race(p.advancing(toA, &x), p.advancing(toB, &y))
	answered(t, &x, &y)
	if !x.ok || !y.ok {
		t.Fatalf("two moves into one slot: applied %v and %v, want both, the later replacing the earlier", x.ok, y.ok)
	}
	p.gone(t, "the digests before the moves", exact, a.Token, b.Token)
	p.only(t, "two challenges moved into one slot", toA.Next, toB.Next)
}

func spendInsideAdvance(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.step(t, &r, exact)
	step.Stage = "next"
	var x, y result
	race(p.advancing(step, &x), p.spending(&r, plenty, plenty, &y))
	answered(t, &x, &y)
	p.steppedBesideASpend(t, &r, step, &y, &x)
}

func consumeInsideAdvance(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.step(t, &r, exact)
	var x, y result
	race(p.advancing(step, &x), p.consuming(&r, nil, &y))
	answered(t, &x, &y)
	p.endedOnce(t, &r, step, &x, &y)
}

func (p *probe) endedOnce(t *testing.T, r *challenge.Record, step *challenge.Advance, advance, consume *result) {
	t.Helper()
	if advance.ok == consume.ok {
		t.Fatalf("advanced %v and consumed %v from one digest: exactly one may end it", advance.ok, consume.ok)
	}
	p.gone(t, "the digest that both presented", exact, r.Token)
	if advance.ok {
		p.holds(t, "a step that was answered as applied", after(r, step), exact)
	} else {
		p.gone(t, "a consumed challenge", exact, step.Next)
	}
}

func createInsideAdvance(t *testing.T, p *probe, race func(first, second func())) {
	old, fresh := p.made(t, challenge.SignIn, "", exact), p.build(t, challenge.SignIn, "", exact)
	step := p.step(t, &old, exact)
	var x, y result
	race(p.advancing(step, &x), p.creating(&fresh, &y))
	answered(t, &x, &y)
	p.holds(t, "a challenge that was created while the old one moved on", &fresh, exact)
	p.gone(t, "the challenge that was replaced", exact, old.Token, step.Next)
}

func discardInsideAdvance(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.into(t, &r, challenge.Recovery, exact)
	var x, y result
	race(p.advancing(step, &x), func() { y.err = p.store.Discard(p.ctx, p.subject, exact) })
	answered(t, &x, &y)
	p.gone(t, "a challenge that was discarded while it moved", exact, r.Token, step.Next)
}

func consumeOneWinner(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	receipts := p.take(t, p.whole(), 3, exact)
	var x, y result
	race(p.consuming(&r, receipts[:1], &x), p.consuming(&r, receipts[:1], &y))
	answered(t, &x, &y)
	if x.ok == y.ok {
		t.Fatalf("two completions of one challenge: %v and %v, want exactly one", x.ok, y.ok)
	}
	p.count(t, "one refund", p.whole(), 2, exact)
	p.gone(t, "a consumed challenge", exact, r.Token)
}

func advanceInsideConsume(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.step(t, &r, exact)
	var x, y result
	race(p.consuming(&r, nil, &x), p.advancing(step, &y))
	answered(t, &x, &y)
	p.endedOnce(t, &r, step, &y, &x)
}

func spendInsideConsume(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	receipts := p.take(t, p.whole(), 3, exact)
	var x, y result
	race(p.consuming(&r, receipts[:1], &x), p.spending(&r, plenty, plenty, &y))
	answered(t, &x, &y)
	if !x.ok {
		t.Fatal("a completion was refused because an attempt raced it")
	}
	p.gone(t, "a consumed challenge", exact, r.Token)
	p.count(t, "one attempt given back, and one taken when it was answered as spent", p.whole(), 2+one(y.took()), exact)
}

func createInsideConsume(t *testing.T, p *probe, race func(first, second func())) {
	old, fresh := p.made(t, challenge.SignIn, "", exact), p.build(t, challenge.SignIn, "", exact)
	var x, y result
	race(p.consuming(&old, nil, &x), p.creating(&fresh, &y))
	answered(t, &x, &y)
	p.holds(t, "a challenge that was created while the old one was consumed", &fresh, exact)
	p.gone(t, "the old one", exact, old.Token)
}

func advanceInsideDiscard(t *testing.T, p *probe, race func(first, second func())) {
	r := p.made(t, challenge.SignIn, "", exact)
	step := p.into(t, &r, challenge.Recovery, exact)
	var x, y result
	race(func() { x.err = p.store.Discard(p.ctx, p.subject, exact) }, p.advancing(step, &y))
	answered(t, &x, &y)
	p.gone(t, "a challenge that moved while the subject was discarded", exact, r.Token, step.Next)
}
