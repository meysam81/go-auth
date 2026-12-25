package totptest

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// meetingLimit is how long a call waits for the ones it must overlap. No result
// depends on it: a wait that reaches it ends the test binary.
const meetingLimit = time.Minute

// meeting makes the calls of a race overlap in the order that shows a fault,
// however the scheduler starts them: the held call reads, then its rivals run,
// then the held call goes on. A rival that comes first waits for that read.
// The calls that prepare the race and the ones that check it pass through.
type meeting struct {
	method string // the method of the held call
	before int    // how many calls for a subject prepare its race
	rivals int    // how many calls compete with the held one
	inner  func() // the seam of the suite, run between the two accesses
	limit  time.Duration

	mu      sync.Mutex
	subject string // a race has a subject of its own
	calls   int
	held    bool
	parked  bool
	running int           // rivals that have not run yet
	read    chan struct{} // closed when the held call has read
	ran     chan struct{} // closed when every rival has run
}

func newMeeting(method string, before, rivals int, inner func()) *meeting {
	return &meeting{method: method, before: before, rivals: rivals, inner: inner, limit: meetingLimit}
}

// enter begins a call for subject and returns what the call runs when it has
// run. mayHold is false for a call that shows no fault when it is the held one. A nil
// meeting lets every call pass.
func (m *meeting) enter(method, subject string, mayHold bool) (leave func()) {
	if m == nil {
		return func() {}
	}
	m.mu.Lock()
	if subject != m.subject {
		m.subject, m.calls, m.held, m.parked, m.running = subject, 0, false, false, m.rivals
		m.read, m.ran = make(chan struct{}), make(chan struct{})
	}
	m.calls++
	switch {
	case m.calls <= m.before || m.calls > m.before+1+m.rivals:
		m.mu.Unlock()
		return func() {}
	case method == m.method && mayHold && !m.held:
		m.held = true
		m.mu.Unlock()
		return func() {}
	}
	read := m.read
	m.mu.Unlock()
	m.await(read, "the held call never read")
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.running--
		if m.running == 0 {
			close(m.ran)
		}
	}
}

// between is what the store runs between two accesses. Only the held call can
// be the first to come here in a race, for every rival waits for it.
func (m *meeting) between() {
	m.mu.Lock()
	parks, ran := m.held && !m.parked, m.ran
	if parks {
		m.parked = true
		close(m.read)
	}
	m.mu.Unlock()
	m.inner()
	if parks {
		m.await(ran, "a competing call never ran")
	}
}

// await panics at the limit: a failure of the subtest would read as a broken
// store that was caught.
func (m *meeting) await(done <-chan struct{}, missing string) {
	timer := time.NewTimer(m.limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		panic(fmt.Sprintf("totptest: the calls of a race on %s did not overlap within %v: %s", m.method, m.limit, missing))
	}
}

// metStore is a broken store whose raced calls meet.
type metStore struct {
	brokenStore
	meeting *meeting
}

func newMetStore(fault string, m *meeting) *metStore {
	return &metStore{brokenStore: brokenStore{fault: fault, between: m.between}, meeting: m}
}

func (s *metStore) PutPending(ctx context.Context, r totp.Record, now time.Time) error {
	defer s.meeting.enter("PutPending", r.Subject, true)()
	return s.brokenStore.PutPending(ctx, r, now)
}

func (s *metStore) CountAttempt(ctx context.Context, subject, id string, limit int, now time.Time) (failures int, counted bool, err error) {
	defer s.meeting.enter("CountAttempt", subject, true)()
	return s.brokenStore.CountAttempt(ctx, subject, id, limit, now)
}

// AdvanceStep holds a call for the lowest step the races use: a write without
// the condition shows only when the lower step is the last to write.
func (s *metStore) AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error) {
	defer s.meeting.enter("AdvanceStep", subject, step == 10)()
	return s.brokenStore.AdvanceStep(ctx, subject, id, step, now)
}

func (s *metStore) Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error) {
	defer s.meeting.enter("Enable", subject, true)()
	return s.brokenStore.Enable(ctx, subject, id, secret, step, now)
}

func (s *metStore) Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error) {
	defer s.meeting.enter("Reseal", subject, true)()
	return s.brokenStore.Reseal(ctx, subject, id, old, sealed, now)
}

func (s *metStore) Delete(ctx context.Context, subject string, now time.Time) error {
	defer s.meeting.enter("Delete", subject, true)()
	return s.brokenStore.Delete(ctx, subject, now)
}

func (s *metStore) Insert(ctx context.Context, r totp.Record, now time.Time) error {
	defer s.meeting.enter("Insert", r.Subject, true)()
	return s.brokenStore.Insert(ctx, r, now)
}

// inSubtest reports whether t is the subtest of the suite that name names.
func inSubtest(t *testing.T, name string) bool { return strings.HasSuffix(t.Name(), "/"+name) }

// caught returns the mutant of a store that races and that the suite must fail
// in the subtest fails, where its calls meet. In the other subtests its two
// accesses are close together.
func (r race) caught(fails string, h Harness) mutant.Mutant {
	open := func(t *testing.T, between func()) totp.Store {
		if inSubtest(t, fails) {
			return newMetStore(r.fault, newMeeting(r.method, r.before, r.rivals, between))
		}
		return &brokenStore{fault: r.fault, between: between}
	}
	h.New = func(t *testing.T) totp.Store { return open(t, func() {}) }
	if h.Seam != nil {
		h.Seam = open
	}
	return mutant.Mutant{Name: r.fault, Fails: fails, Suite: Suite(h)}
}

// The attack is on the proof itself: a race whose calls never overlap must not
// pass for one that was run, whichever call is missing.
func TestMeeting_NoOverlapIsLoud(t *testing.T) {
	t.Parallel()
	for name, call := range map[string]func(m *meeting){
		"NoRival":    func(m *meeting) { m.enter("Enable", "account", true); m.between() },
		"NoHeldCall": func(m *meeting) { m.enter("Delete", "account", true) },
		"OneRivalLeft": func(m *meeting) {
			m.rivals = 2
			m.inner = func() { m.enter("Delete", "account", true)() }
			m.enter("Enable", "account", true)
			m.between()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMeeting("Enable", 0, 1, func() {})
			m.limit = time.Millisecond
			defer func() {
				if recover() == nil {
					t.Error("the calls did not overlap and nothing was reported")
				}
			}()
			call(m)
		})
	}
}

// Whichever call the scheduler starts first, the held one reads, the rival runs
// and the held one writes; what prepares and what follows the race waits for
// nothing.
func TestMeeting_OrderDoesNotDependOnTheStart(t *testing.T) {
	t.Parallel()
	for name, race := range map[string]func(first, second func()){
		"HeldFirst": func(held, rival func()) {
			entered := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() { close(entered); held() })
			<-entered
			rival()
			wg.Wait()
		},
		"RivalFirst": func(held, rival func()) {
			entered := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() { close(entered); rival() })
			<-entered
			held()
			wg.Wait()
		},
		"AtOnce":  atOnce(false),
		"Swapped": atOnce(true),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMeeting("Enable", 1, 1, func() {})
			for _, subject := range []string{"first", "second"} {
				var order []string
				m.enter("Enable", subject, true)()
				race(func() {
					defer m.enter("Enable", subject, true)()
					order = append(order, "read")
					m.between()
					order = append(order, "write")
				}, func() {
					leave := m.enter("Delete", subject, true)
					order = append(order, "rival")
					leave()
				})
				m.enter("Enable", subject, true)()
				if want := []string{"read", "rival", "write"}; !slices.Equal(order, want) {
					t.Errorf("the calls for %s ran as %v, want %v", subject, order, want)
				}
			}
		})
	}
}
