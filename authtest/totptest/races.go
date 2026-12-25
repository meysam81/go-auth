package totptest

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

const (
	raceCallers = 32 // how many callers the many-caller subtests start at once
	raceRounds  = 20 // how often a scenario is run with real concurrency
)

// interleaving is one pair of calls that overlap. It accepts what either order
// of them allows, so it holds for a forced interleaving and for two calls that
// start together.
type interleaving struct {
	name string
	run  func(t *testing.T, s probe, race func(first, second func()))
}

// raced holds the raced methods of the contract, the vocabulary of
// [Harness.Atomic], and the interleavings that prove each.
var raced = []struct {
	method    string
	imports   bool // it needs the capability Import
	scenarios []interleaving
}{
	{method: "CountAttempt", scenarios: []interleaving{
		{"TwoCounts", twoCounts},
		{"LastPlace", twoCountsForTheLastPlace},
		{"RemovalInside", removalInsideCount},
		{"EnrolmentInside", enrolmentInsideCount},
	}},
	{method: "AdvanceStep", scenarios: []interleaving{
		{"SameStep", twoAdvancesToOneStep},
		{"HigherStepInside", higherStepInsideAdvance},
		{"EnrolmentInside", enrolmentInsideAdvance},
		{"RemovalInside", removalInsideAdvance},
	}},
	{method: "Enable", scenarios: []interleaving{
		{"OneWinner", twoEnables},
		{"EnrolmentInside", enrolmentInsideEnable},
		{"RemovalInside", removalInsideEnable},
	}},
	{method: "Reseal", scenarios: []interleaving{
		{"TwoReseals", twoReseals},
		{"EnrolmentInside", enrolmentInsideReseal},
		{"RemovalInside", removalInsideReseal},
	}},
	{method: "Insert", imports: true, scenarios: []interleaving{
		{"OneWinner", twoInserts},
		{"EnrolmentInside", enrolmentInsideInsert},
	}},
}

// atOnce returns a race that starts both calls at the same moment and waits for
// them. A scheduler with few processors tends to run them in the order they were
// made, so swapped makes the second one first.
func atOnce(swapped bool) func(first, second func()) {
	return func(first, second func()) {
		if swapped {
			first, second = second, first
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, call := range []func(){first, second} {
			wg.Go(func() {
				<-start
				call()
			})
		}
		close(start)
		wg.Wait()
	}
}

// noError ends the subtest when a call that raced failed.
func noError(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("a call that raced another failed: %v", err)
	}
}

func (s probe) nothingLeft(t *testing.T, why, subject string) {
	t.Helper()
	s.noPending(t, why, subject, exact)
	s.noCurrent(t, why, subject)
}

// counts is what one CountAttempt answered.
type counts struct {
	failures int
	counted  bool
	err      error
}

func (s probe) countOnce(subject, id string, limit int) counts {
	n, counted, err := s.store.CountAttempt(s.ctx, subject, id, limit, exact)
	return counts{n, counted, err}
}

// The attack: send two guesses at once, so that both read the same count and one
// of them is free (CWE-307, CWE-367).
func twoCounts(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	var a, b counts
	race(func() { a = s.countOnce(r.Subject, r.ID, 100) }, func() { b = s.countOnce(r.Subject, r.ID, 100) })
	noError(t, a.err, b.err)
	if !a.counted || !b.counted || a.failures+b.failures != 3 || a.failures*b.failures != 2 {
		t.Fatalf("two attempts at once were counted as %d and %d, want 1 and 2", a.failures, b.failures)
	}
	s.count(t, "after two attempts at once", r.Subject, r.ID, 100, exact, 3)
}

// The attack: two guesses for the one place that is left (CWE-307).
func twoCountsForTheLastPlace(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	s.failed(t, &r, limit-1)
	var a, b counts
	race(func() { a = s.countOnce(r.Subject, r.ID, limit) }, func() { b = s.countOnce(r.Subject, r.ID, limit) })
	noError(t, a.err, b.err)
	if a.counted == b.counted {
		t.Fatalf("two attempts for the last place: counted %v and %v, want exactly one", a.counted, b.counted)
	}
	r.Failures, r.State = limit, totp.Disabled
	s.holds(t, "after two attempts for the last place", r)
}

func removalInsideCount(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	var a counts
	var removed error
	race(func() { a = s.countOnce(r.Subject, r.ID, limit) }, func() { removed = s.store.Delete(s.ctx, r.Subject, exact) })
	noError(t, a.err, removed)
	s.nothingLeft(t, "a removal during an attempt", r.Subject)
}

func enrolmentInsideCount(t *testing.T, s probe, race func(first, second func())) {
	old := s.pending(t, s.newSubject(t))
	s.count(t, "a guess at the first secret", old.Subject, old.ID, limit, exact, 1)
	fresh := pendingRecord(t, old.Subject, exact)
	var a counts
	var put error
	race(func() { a = s.countOnce(old.Subject, old.ID, limit) }, func() { put = s.store.PutPending(s.ctx, fresh, exact) })
	noError(t, a.err, put)
	s.holds(t, "a new enrolment during an attempt on the old one", fresh)
}

// The attack: one code sent in two requests at once (CWE-367).
func twoAdvancesToOneStep(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	var ok [2]bool
	var errs [2]error
	advance := func(i int) func() {
		return func() { ok[i], errs[i] = s.store.AdvanceStep(s.ctx, r.Subject, r.ID, 10, exact) }
	}
	race(advance(0), advance(1))
	noError(t, errs[:]...)
	if ok[0] == ok[1] {
		t.Fatalf("two calls for one step answered %v and %v, want exactly one true", ok[0], ok[1])
	}
	r.LastStep = 10
	s.holds(t, "after two calls for one step", r)
}

// The attack: a stored step that falls makes the code between usable again
// (replay, CWE-294).
func higherStepInsideAdvance(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	var higher bool
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.AdvanceStep(s.ctx, r.Subject, r.ID, 10, exact) },
		func() { higher, errs[1] = s.store.AdvanceStep(s.ctx, r.Subject, r.ID, 11, exact) },
	)
	noError(t, errs[:]...)
	if !higher {
		t.Fatal("the higher of two steps was refused")
	}
	r.LastStep = 11
	s.holds(t, "after two steps at once", r)
}

func enrolmentInsideAdvance(t *testing.T, s probe, race func(first, second func())) {
	old := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, old.Subject)
	var enabled bool
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.AdvanceStep(s.ctx, old.Subject, old.ID, 10, exact) },
		func() {
			enabled, errs[1] = s.store.Enable(s.ctx, pending.Subject, pending.ID, pending.Secret, 5, exact)
		},
	)
	noError(t, errs[:]...)
	if !enabled {
		t.Fatal("Enable during a step of the old secret answered false")
	}
	s.holds(t, "a new secret during a step of the old one", promoted(pending, pending.Secret, 5, exact))
}

func removalInsideAdvance(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.AdvanceStep(s.ctx, r.Subject, r.ID, 10, exact) },
		func() { errs[1] = s.store.Delete(s.ctx, r.Subject, exact) },
	)
	noError(t, errs[:]...)
	s.nothingLeft(t, "a removal during a step", r.Subject)
}

func twoEnables(t *testing.T, s probe, race func(first, second func())) {
	r := s.pending(t, s.newSubject(t))
	seals := [2]keyring.Sealed{newSecret(t), newSecret(t)}
	var ok [2]bool
	var errs [2]error
	enable := func(i int) func() {
		return func() {
			ok[i], errs[i] = s.store.Enable(s.ctx, r.Subject, r.ID, seals[i], uint64(10+i), exact)
		}
	}
	race(enable(0), enable(1))
	noError(t, errs[:]...)
	if ok[0] == ok[1] {
		t.Fatalf("two calls for one enrolment answered %v and %v, want exactly one true", ok[0], ok[1])
	}
	won := slices.Index(ok[:], true)
	s.holds(t, "the Enable that answered true", promoted(r, seals[won], uint64(10+won), exact))
	s.noPending(t, "after two calls for one enrolment", r.Subject, exact)
}

func enrolmentInsideEnable(t *testing.T, s probe, race func(first, second func())) {
	current := s.enrolled(t, s.newSubject(t), 1)
	old := s.pending(t, current.Subject)
	fresh := pendingRecord(t, current.Subject, exact)
	var enabled bool
	var errs [2]error
	race(
		func() {
			enabled, errs[0] = s.store.Enable(s.ctx, old.Subject, old.ID, old.Secret, 10, exact)
		},
		func() { errs[1] = s.store.PutPending(s.ctx, fresh, exact) },
	)
	noError(t, errs[:]...)
	if enabled {
		current = promoted(old, old.Secret, 10, exact)
	}
	s.holds(t, "a new enrolment while the old one is enabled", fresh, current)
}

func removalInsideEnable(t *testing.T, s probe, race func(first, second func())) {
	r := s.pending(t, s.newSubject(t))
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.Enable(s.ctx, r.Subject, r.ID, r.Secret, 10, exact) },
		func() { errs[1] = s.store.Delete(s.ctx, r.Subject, exact) },
	)
	noError(t, errs[:]...)
	s.nothingLeft(t, "a removal during Enable", r.Subject)
}

func twoReseals(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	seals := [2]keyring.Sealed{newSecret(t), newSecret(t)}
	var ok [2]bool
	var errs [2]error
	reseal := func(i int) func() {
		return func() {
			ok[i], errs[i] = s.store.Reseal(s.ctx, r.Subject, r.ID, r.Secret, seals[i], exact)
		}
	}
	race(reseal(0), reseal(1))
	noError(t, errs[:]...)
	if ok[0] == ok[1] {
		t.Fatalf("two calls over the same bytes answered %v and %v, want exactly one true", ok[0], ok[1])
	}
	r.Secret = seals[slices.Index(ok[:], true)]
	s.holds(t, "the Reseal that answered true", r)
}

// The attack is an accident: a key rotation that puts an old secret back over
// the one its owner has just enrolled.
func enrolmentInsideReseal(t *testing.T, s probe, race func(first, second func())) {
	old := s.enrolled(t, s.newSubject(t), 1)
	pending := s.pending(t, old.Subject)
	sealed := newSecret(t)
	var enabled bool
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.Reseal(s.ctx, old.Subject, old.ID, old.Secret, sealed, exact) },
		func() {
			enabled, errs[1] = s.store.Enable(s.ctx, pending.Subject, pending.ID, pending.Secret, 5, exact)
		},
	)
	noError(t, errs[:]...)
	if !enabled {
		t.Fatal("Enable during a Reseal of the old secret answered false")
	}
	s.holds(t, "a new secret during a Reseal of the old one", promoted(pending, pending.Secret, 5, exact))
}

func removalInsideReseal(t *testing.T, s probe, race func(first, second func())) {
	r := s.enrolled(t, s.newSubject(t), 1)
	sealed := newSecret(t)
	var errs [2]error
	race(
		func() { _, errs[0] = s.store.Reseal(s.ctx, r.Subject, r.ID, r.Secret, sealed, exact) },
		func() { errs[1] = s.store.Delete(s.ctx, r.Subject, exact) },
	)
	noError(t, errs[:]...)
	s.nothingLeft(t, "a removal during Reseal", r.Subject)
}

func twoInserts(t *testing.T, s probe, race func(first, second func())) {
	subject := s.newSubject(t)
	records := [2]totp.Record{enabledRecord(t, subject, exact), enabledRecord(t, subject, exact)}
	var errs [2]error
	race(
		func() { errs[0] = s.importer.Insert(s.ctx, records[0], exact) },
		func() { errs[1] = s.importer.Insert(s.ctx, records[1], exact) },
	)
	won := mutant.OneWinner(t, "Insert inside an Insert", errs[:], store.ErrDuplicate)
	s.holds(t, "the Insert that answered nil", records[won])
}

func enrolmentInsideInsert(t *testing.T, s probe, race func(first, second func())) {
	pending := s.pending(t, s.newSubject(t))
	r := enabledRecord(t, pending.Subject, exact)
	var enabled bool
	var inserted, err error
	race(
		func() { inserted = s.importer.Insert(s.ctx, r, exact) },
		func() {
			enabled, err = s.store.Enable(s.ctx, pending.Subject, pending.ID, pending.Secret, 5, exact)
		},
	)
	noError(t, err)
	if inserted != nil && !errors.Is(inserted, store.ErrDuplicate) {
		t.Fatalf("Insert during an enrolment: error = %v, want nil or store.ErrDuplicate", inserted)
	}
	if !enabled {
		t.Fatal("Enable during an Insert answered false")
	}
	s.holds(t, "an enrolment during an Insert", promoted(pending, pending.Secret, 5, exact))
}

// errLost stands for an answer of false.
var errLost = errors.New("false")

func lost(ok bool, err error) error {
	if err == nil && !ok {
		return errLost
	}
	return err
}

// The attack: many guesses at once, each reading the same count (CWE-307).
func concurrentCount(t *testing.T, s probe) {
	const places = 10
	r := s.enrolled(t, s.newSubject(t), 1)
	answers := make([]counts, raceCallers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range answers {
		wg.Go(func() {
			<-start
			answers[i] = s.countOnce(r.Subject, r.ID, places)
		})
	}
	close(start)
	wg.Wait()
	var counted []int
	for _, a := range answers {
		noError(t, a.err)
		if a.counted {
			counted = append(counted, a.failures)
		}
	}
	slices.Sort(counted)
	if want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}; !slices.Equal(counted, want) {
		t.Fatalf("%d attempts at once with %d places were counted as %v, want %v (it must be one atomic step, never a read then a write)", raceCallers, places, counted, want)
	}
	r.Failures, r.State = places, totp.Disabled
	s.holds(t, "after more attempts at once than there are places", r)
}

// The attack: one code sent in many requests at once (CWE-367).
func concurrentAdvance(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	mutant.Concurrent(t, "AdvanceStep", raceCallers, errLost, func(int) error {
		return lost(s.store.AdvanceStep(s.ctx, r.Subject, r.ID, 10, exact))
	})
	r.LastStep = 10
	s.holds(t, "after one step from many callers", r)
}

// Which of the lower steps are accepted depends on the order. The highest one
// is, and it is what stays. A write without the condition leaves the highest
// step when that caller happens to write last, so there are several rounds, and
// the callers take the steps in the other order every second time.
func concurrentAdvanceHighest(t *testing.T, s probe) {
	for round := range 6 {
		r := s.enrolled(t, s.newSubject(t), 1)
		ok, errs := make([]bool, raceCallers), make([]error, raceCallers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for caller := range ok {
			i := caller
			if round%2 == 1 {
				i = raceCallers - 1 - caller
			}
			wg.Go(func() {
				<-start
				ok[i], errs[i] = s.store.AdvanceStep(s.ctx, r.Subject, r.ID, uint64(10+i), exact)
			})
		}
		close(start)
		wg.Wait()
		noError(t, errs...)
		if !ok[raceCallers-1] {
			t.Fatal("the highest of many steps at once was refused")
		}
		r.LastStep = 10 + raceCallers - 1
		s.holds(t, "after many steps at once", r)
	}
}

func concurrentEnable(t *testing.T, s probe) {
	r := s.pending(t, s.newSubject(t))
	seals := manySecrets(t)
	won := mutant.Concurrent(t, "Enable", raceCallers, errLost, func(i int) error {
		return lost(s.store.Enable(s.ctx, r.Subject, r.ID, seals[i], uint64(10+i), exact))
	})
	s.holds(t, "the Enable that answered true", promoted(r, seals[won], uint64(10+won), exact))
}

func concurrentReseal(t *testing.T, s probe) {
	r := s.enrolled(t, s.newSubject(t), 1)
	seals := manySecrets(t)
	won := mutant.Concurrent(t, "Reseal", raceCallers, errLost, func(i int) error {
		return lost(s.store.Reseal(s.ctx, r.Subject, r.ID, r.Secret, seals[i], exact))
	})
	r.Secret = seals[won]
	s.holds(t, "the Reseal that answered true", r)
}

func concurrentInsert(t *testing.T, s probe) {
	subject := s.newSubject(t)
	records := make([]totp.Record, raceCallers)
	for i := range records {
		records[i] = enabledRecord(t, subject, exact)
	}
	won := mutant.Concurrent(t, "Insert", raceCallers, store.ErrDuplicate, func(i int) error {
		return s.importer.Insert(s.ctx, records[i], exact)
	})
	s.holds(t, "the Insert that answered nil", records[won])
}

func manySecrets(t *testing.T) []keyring.Sealed {
	t.Helper()
	seals := make([]keyring.Sealed, raceCallers)
	for i := range seals {
		seals[i] = newSecret(t)
	}
	return seals
}
