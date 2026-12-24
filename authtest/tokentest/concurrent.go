package tokentest

import (
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

const (
	raceCallers  = 32 // how many callers of one method start at once
	raceSubjects = 16 // how many subjects two methods race for at once
)

// together makes every call at the same moment and returns when all have
// returned. A call records what it got and never ends its goroutine.
func together(calls ...func()) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, call := range calls {
		wg.Go(func() {
			<-start
			call()
		})
	}
	close(start)
	wg.Wait()
}

func (s *probe) tryConsume(r token.Record) error {
	_, err := s.store.Consume(s.ctx, r.Purpose, only(r), s.now)
	return err
}

func concurrentInsert(t *testing.T, s *probe) {
	records := make([]token.Record, raceCallers)
	digest := secret(t, s.ring)[0]
	for i := range records {
		records[i] = s.record(t, s.subject(t))
		records[i].Digest = digest
	}
	won := mutant.Concurrent(t, "Insert", raceCallers, store.ErrDuplicate, func(i int) error {
		return s.store.Insert(s.ctx, records[i], s.now)
	})
	s.consume(t, "the record of the Insert that answered nil", only(records[won]), records[won], s.now)
	s.spent(t, "that record again", records[won])
}

// The attack: one link opened in many requests at once (CWE-367).
func concurrentConsume(t *testing.T, s *probe) {
	r := s.inserted(t, s.subject(t))
	mutant.Concurrent(t, "Consume", raceCallers, store.ErrNotFound, func(int) error { return s.tryConsume(r) })
	s.spent(t, "after the race", r)
}

// The attack of concurrentConsume on a secret that is stored under two keys, which
// nobody may have: a Consume that marks one record after the other lets the next
// caller see a single one, and grants it.
func concurrentConsumeTwoKeys(t *testing.T, s *probe) {
	first, _, digests := s.twoKeys(t)
	errs := make([]error, raceCallers)
	calls := make([]func(), raceCallers)
	for i := range calls {
		calls[i] = func() { _, errs[i] = s.store.Consume(s.ctx, first.Purpose, digests, s.now) }
	}
	together(calls...)
	for _, err := range errs {
		requireAlone(t, "a concurrent Consume of one secret under two keys", err, store.ErrNotFound)
	}
	s.consumeNotFound(t, "after the race", first.Purpose, digests, s.now)
}

func concurrentImport(t *testing.T, s *probe) {
	r := s.record(t, s.subject(t))
	digests := secret(t, s.ring)
	r.Digest = digests[0]
	mutant.Concurrent(t, "Import", raceCallers, store.ErrDuplicate, func(int) error {
		return s.imports.Import(s.ctx, r, digests, s.now)
	})
	s.consume(t, "after the race", digests, r, s.now)
	s.spent(t, "that record again", r)
}

// imports2 returns two Imports of one secret, as two instances make them whose
// rings have another active key.
func (s *probe) imports2(t *testing.T) (records [2]token.Record, digests []keyring.Digest) {
	t.Helper()
	subject := s.subject(t)
	digests = secret(t, s.ring)
	for i := range records {
		records[i] = s.record(t, subject)
		records[i].Digest = digests[i]
	}
	return records, digests
}

func concurrentImportTwoKeys(t *testing.T, s *probe) {
	records, digests := s.imports2(t)
	won := mutant.Concurrent(t, "Import of one secret under two keys", raceCallers, store.ErrDuplicate, func(i int) error {
		return s.imports.Import(s.ctx, records[i%2], digests, s.now)
	})
	s.consume(t, "after the race", digests, records[won%2], s.now)
	s.consumeNotFound(t, "that secret again", suitePurpose, digests, s.now)
}

// oneLeft requires that every Replace succeeded and that one of the tokens they
// stored works.
func (s *probe) oneLeft(t *testing.T, what string, records []token.Record, errs []error) {
	t.Helper()
	works := 0
	for i, err := range errs {
		must(t, what, err)
		if s.tryConsume(records[i]) == nil {
			works++
		}
	}
	if works != 1 {
		t.Fatalf("%s: %d tokens of the subject work, want 1", what, works)
	}
}

// The attack: two resets asked for at once leave two live links (CWE-367).
func concurrentReplace(t *testing.T, s *probe) {
	subject := s.subject(t)
	older := s.inserted(t, subject)
	records, errs, calls := make([]token.Record, raceCallers), make([]error, raceCallers), make([]func(), raceCallers)
	for i := range calls {
		records[i] = s.record(t, subject)
		calls[i] = func() { errs[i] = s.store.Replace(s.ctx, records[i], s.now) }
	}
	together(calls...)
	s.oneLeft(t, "concurrent Replaces of one subject", records, errs)
	s.spent(t, "the older token", older)
}

func concurrentReplaceSameDigest(t *testing.T, s *probe) {
	r := s.record(t, s.subject(t))
	mutant.Concurrent(t, "Replace with one digest", raceCallers, store.ErrDuplicate, func(int) error {
		return s.store.Replace(s.ctx, r, s.now)
	})
	s.consume(t, "after the race", only(r), r, s.now)
	s.spent(t, "that record again", r)
}

func concurrentInvalidate(t *testing.T, s *probe) {
	const live = 8
	subject := s.subject(t)
	for range live {
		s.inserted(t, subject)
	}
	counts, errs, calls := make([]int, raceCallers), make([]error, raceCallers), make([]func(), raceCallers)
	for i := range calls {
		calls[i] = func() { counts[i], errs[i] = s.store.Invalidate(s.ctx, suitePurpose, subject, s.now) }
	}
	together(calls...)
	s.countedOnce(t, "concurrent Invalidates of one subject", counts, errs, live)
}

// countedOnce requires that the calls counted each of the live records once.
func (s *probe) countedOnce(t *testing.T, what string, counts []int, errs []error, live int) {
	t.Helper()
	sum := 0
	for i, err := range errs {
		must(t, what, err)
		sum += counts[i]
	}
	if sum != live {
		t.Fatalf("%s counted %d live records, want %d", what, sum, live)
	}
}

// pair is two calls that race for one subject, and what they answered.
type pair struct {
	older, next           token.Record // stored before the race, and by its Replace
	consumed, invalidated error
	replaced              error
	count                 int
}

func (s *probe) newPair(t *testing.T) *pair {
	t.Helper()
	older := s.inserted(t, s.subject(t))
	return &pair{older: older, next: s.record(t, older.Subject)}
}

func (s *probe) consumeOlder(p *pair) func() {
	return func() { p.consumed = s.tryConsume(p.older) }
}

func (s *probe) invalidateSubject(p *pair) func() {
	return func() {
		p.count, p.invalidated = s.store.Invalidate(s.ctx, p.older.Purpose, p.older.Subject, s.now)
	}
}

func (s *probe) replaceOlder(p *pair) func() {
	return func() { p.replaced = s.store.Replace(s.ctx, p.next, s.now) }
}

// either requires that the older token was granted or counted, one of the two.
func (s *probe) either(t *testing.T, p *pair) {
	t.Helper()
	must(t, "Invalidate beside a Consume", p.invalidated)
	switch {
	case p.consumed == nil && p.count == 0:
	case p.consumed != nil && p.count == 1:
		requireAlone(t, "Consume beside an Invalidate that counted the token", p.consumed, store.ErrNotFound)
	default:
		t.Fatalf("Consume answered %v and Invalidate counted %d: want a grant or a count of 1, not both and not neither", p.consumed, p.count)
	}
	s.spent(t, "after a Consume beside an Invalidate", p.older)
}

// countedOne requires that the Invalidate counted one token, the older one or
// the new one: in either order one is live when it runs.
func (s *probe) countedOne(t *testing.T, p *pair) {
	t.Helper()
	must(t, "Replace beside an Invalidate", p.replaced)
	must(t, "Invalidate beside a Replace", p.invalidated)
	if p.count != 1 {
		t.Fatalf("Invalidate beside a Replace counted %d, want 1", p.count)
	}
	s.spent(t, "the older token after a Replace beside an Invalidate", p.older)
	s.held(t, "after a Replace beside an Invalidate", p.next)
}

// newWorks requires that the token of the Replace works and the older one does
// not, whether or not the Consume had it first.
func (s *probe) newWorks(t *testing.T, p *pair) {
	t.Helper()
	must(t, "Replace beside a Consume", p.replaced)
	if p.consumed != nil {
		requireAlone(t, "Consume beside a Replace", p.consumed, store.ErrNotFound)
	}
	s.spent(t, "the older token after a Replace beside a Consume", p.older)
	s.consume(t, "the token of a Replace beside a Consume", only(p.next), p.next, s.now)
}

// racePairs races two calls for each of 16 subjects, all at once, and judges
// each pair.
func (s *probe) racePairs(t *testing.T, judge func(t *testing.T, p *pair), first, second func(p *pair) func()) {
	t.Helper()
	pairs, calls := make([]*pair, raceSubjects), make([]func(), 0, 2*raceSubjects)
	for i := range pairs {
		pairs[i] = s.newPair(t)
		calls = append(calls, first(pairs[i]), second(pairs[i]))
	}
	together(calls...)
	for _, p := range pairs {
		judge(t, p)
	}
}

func concurrentConsumeAndInvalidate(t *testing.T, s *probe) {
	s.racePairs(t, s.either, s.consumeOlder, s.invalidateSubject)
}

func concurrentReplaceAndInvalidate(t *testing.T, s *probe) {
	s.racePairs(t, s.countedOne, s.replaceOlder, s.invalidateSubject)
}

func concurrentConsumeAndReplace(t *testing.T, s *probe) {
	s.racePairs(t, s.newWorks, s.consumeOlder, s.replaceOlder)
}

// interleaving is one forced interleaving of a raced method; see
// [mutant.Scenario].
type interleaving struct {
	name string
	run  func(t *testing.T, s *probe, race func(first, second func()))
}

// raced holds the raced methods of the contract, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each. Import comes last: a
// store may go without it.
var raced = []struct {
	method    string
	scenarios []interleaving
}{
	{"Insert", []interleaving{{"OneWinner", insertInsideInsert}}},
	{"Replace", []interleaving{
		{"OneLeft", replaceInsideReplace},
		{"SameDigest", replaceInsideReplaceSameDigest},
		{"InvalidateInside", inside((*probe).countedOne, (*probe).replaceOlder, (*probe).invalidateSubject)},
	}},
	{"Consume", []interleaving{
		{"OneWinner", consumeInsideConsume},
		{"TwoKeys", consumeInsideConsumeTwoKeys},
		{"InvalidateInside", inside((*probe).either, (*probe).consumeOlder, (*probe).invalidateSubject)},
		{"ReplaceInside", inside((*probe).newWorks, (*probe).consumeOlder, (*probe).replaceOlder)},
	}},
	{"Invalidate", []interleaving{
		{"CountedOnce", invalidateInsideInvalidate},
		{"ConsumeInside", inside((*probe).either, (*probe).invalidateSubject, (*probe).consumeOlder)},
		{"ReplaceInside", inside((*probe).countedOne, (*probe).invalidateSubject, (*probe).replaceOlder)},
	}},
	{"Import", []interleaving{{"OneWinner", importInsideImport}, {"TwoKeys", importInsideImportTwoKeys}}},
}

// The interleaved subtests are their concurrent twins with the timing forced: the
// second call runs between the two accesses of the first. They write their
// fixtures through the store with the seam, so each begins with a call that must
// not spend it, and they accept the outcome of either order.

// inside runs second inside first, for one subject.
func inside(judge func(*probe, *testing.T, *pair), first, second func(*probe, *pair) func()) func(*testing.T, *probe, func(first, second func())) {
	return func(t *testing.T, s *probe, race func(first, second func())) {
		p := s.newPair(t)
		race(first(s, p), second(s, p))
		judge(s, t, p)
	}
}

// raceTwo runs call(1) inside call(0) and returns both answers.
func raceTwo(race func(first, second func()), call func(i int) error) []error {
	errs := make([]error, 2)
	race(func() { errs[0] = call(0) }, func() { errs[1] = call(1) })
	return errs
}

func insertInsideInsert(t *testing.T, s *probe, race func(first, second func())) {
	s.inserted(t, s.subject(t))
	records := [2]token.Record{s.record(t, s.subject(t)), s.record(t, s.subject(t))}
	records[1].Digest = records[0].Digest
	errs := raceTwo(race, func(i int) error { return s.store.Insert(s.ctx, records[i], s.now) })
	won := records[mutant.OneWinner(t, "Insert inside an Insert of one digest", errs, store.ErrDuplicate)]
	s.consume(t, "the Insert that answered nil", only(won), won, s.now)
}

func replaceInsideReplace(t *testing.T, s *probe, race func(first, second func())) {
	p := s.newPair(t)
	records := []token.Record{p.next, s.record(t, p.older.Subject)}
	errs := raceTwo(race, func(i int) error { return s.store.Replace(s.ctx, records[i], s.now) })
	s.oneLeft(t, "Replace inside a Replace", records, errs)
	s.spent(t, "the older token", p.older)
}

func replaceInsideReplaceSameDigest(t *testing.T, s *probe, race func(first, second func())) {
	p := s.newPair(t)
	errs := raceTwo(race, func(int) error { return s.store.Replace(s.ctx, p.next, s.now) })
	mutant.OneWinner(t, "Replace inside a Replace with one digest", errs, store.ErrDuplicate)
	s.consume(t, "the Replace that answered nil", only(p.next), p.next, s.now)
	s.spent(t, "that token again", p.next)
}

func consumeInsideConsume(t *testing.T, s *probe, race func(first, second func())) {
	r := s.inserted(t, s.subject(t))
	errs := raceTwo(race, func(int) error { return s.tryConsume(r) })
	mutant.OneWinner(t, "Consume inside a Consume", errs, store.ErrNotFound)
}

func consumeInsideConsumeTwoKeys(t *testing.T, s *probe, race func(first, second func())) {
	first, _, digests := s.twoKeys(t)
	errs := raceTwo(race, func(int) error {
		_, err := s.store.Consume(s.ctx, first.Purpose, digests, s.now)
		return err
	})
	for _, err := range errs {
		requireAlone(t, "Consume inside a Consume of one secret under two keys", err, store.ErrNotFound)
	}
	s.consumeNotFound(t, "that secret again", first.Purpose, digests, s.now)
}

func invalidateInsideInvalidate(t *testing.T, s *probe, race func(first, second func())) {
	r := s.inserted(t, s.subject(t))
	counts := make([]int, 2)
	errs := raceTwo(race, func(i int) (err error) {
		counts[i], err = s.store.Invalidate(s.ctx, r.Purpose, r.Subject, s.now)
		return err
	})
	s.countedOnce(t, "Invalidate inside an Invalidate", counts, errs, 1)
	s.spent(t, "after both", r)
}

func importInsideImport(t *testing.T, s *probe, race func(first, second func())) {
	records, digests := s.imports2(t)
	s.inserted(t, records[0].Subject)
	errs := raceTwo(race, func(int) error { return s.imports.Import(s.ctx, records[0], digests, s.now) })
	mutant.OneWinner(t, "Import inside an Import", errs, store.ErrDuplicate)
	s.consume(t, "after both", digests, records[0], s.now)
}

func importInsideImportTwoKeys(t *testing.T, s *probe, race func(first, second func())) {
	records, digests := s.imports2(t)
	s.inserted(t, records[0].Subject)
	errs := raceTwo(race, func(i int) error { return s.imports.Import(s.ctx, records[i], digests, s.now) })
	won := records[mutant.OneWinner(t, "Import inside an Import of one secret under two keys", errs, store.ErrDuplicate)]
	s.consume(t, "after both", digests, won, s.now)
	s.consumeNotFound(t, "that secret again", won.Purpose, digests, s.now)
}
