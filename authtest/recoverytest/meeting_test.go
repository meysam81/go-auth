package recoverytest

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
	"github.com/meysam81/go-auth/v2/recovery"
)

// meetingLimit is how long a call waits for the ones it must overlap. No result
// depends on it: a wait that reaches it ends the test binary.
const meetingLimit = time.Minute

// meeting makes the calls of a race overlap in the order that shows a fault,
// however the scheduler starts them: the held call reads, then its rivals run,
// then the held call goes on. A rival that comes first waits for that read, and a
// call beyond the rivals waits for the end of the held one, or it could undo what
// they did. The calls that prepare the race pass through.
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
	over    chan struct{} // closed when the held call has ended
}

func newMeeting(method string, before, rivals int, inner func()) *meeting {
	return &meeting{method: method, before: before, rivals: rivals, inner: inner, limit: meetingLimit}
}

// enter begins a call for subject and returns what the call runs when it has
// run. A read is part of a race only when it is the held call.
func (m *meeting) enter(method, subject string) (leave func()) {
	if method != m.method && (method == "Find" || method == "Status") {
		return func() {}
	}
	m.mu.Lock()
	if subject != m.subject {
		m.subject, m.calls, m.held, m.parked, m.running = subject, 0, false, false, m.rivals
		m.read, m.ran, m.over = make(chan struct{}), make(chan struct{}), make(chan struct{})
	}
	m.calls++
	read, over, later := m.read, m.over, m.calls > m.before+1+m.rivals
	switch {
	case m.calls <= m.before:
		m.mu.Unlock()
		return func() {}
	case method == m.method && !m.held:
		m.held = true
		m.mu.Unlock()
		return func() { close(over) }
	}
	m.mu.Unlock()
	if later {
		m.await(over, "the held call never ended")
		return func() {}
	}
	m.await(read, "the held call never read")
	return m.arrive
}

// arrive counts a rival that has run. A rival that waits for a lock of the held
// call can go no further, so a store that knows of it calls arrive then; the end
// of that one rival counts no second time.
func (m *meeting) arrive() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running == 0 {
		return
	}
	m.running--
	if m.running == 0 {
		close(m.ran)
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
		panic(fmt.Sprintf("recoverytest: the calls of a race on %s did not overlap within %v: %s", m.method, m.limit, missing))
	}
}

// metStore is a store whose raced calls meet.
type metStore struct {
	recovery.Store
	meeting *meeting
}

func (s metStore) Replace(ctx context.Context, sheet recovery.Sheet, now time.Time) error {
	defer s.meeting.enter("Replace", sheet.Subject)()
	return s.Store.Replace(ctx, sheet, now)
}

func (s metStore) Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	defer s.meeting.enter("Find", subject)()
	return s.Store.Find(ctx, subject, digests, now)
}

func (s metStore) Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (recovery.Status, error) {
	defer s.meeting.enter("Spend", subject)()
	return s.Store.Spend(ctx, subject, digests, now)
}

func (s metStore) Status(ctx context.Context, subject string) (recovery.Status, error) {
	defer s.meeting.enter("Status", subject)()
	return s.Store.Status(ctx, subject)
}

func (s metStore) Delete(ctx context.Context, subject string, now time.Time) error {
	defer s.meeting.enter("Delete", subject)()
	return s.Store.Delete(ctx, subject, now)
}

// caught returns the mutant of a store that races and that the suite must fail
// in the subtest fails, where its calls meet. In the other subtests its two
// accesses are close together. open is given no meeting there.
func (r race) caught(name, fails string, h Harness, open func(m *meeting, between func()) recovery.Store) mutant.Mutant {
	seam := func(t *testing.T, between func()) recovery.Store {
		if !strings.HasSuffix(t.Name(), "/"+fails) {
			return open(nil, between)
		}
		m := newMeeting(r.method, r.before, r.rivals, between)
		return metStore{open(m, m.between), m}
	}
	h.New = func(t *testing.T) recovery.Store { return seam(t, func() {}) }
	if h.Seam != nil {
		h.Seam = seam
	}
	return mutant.Mutant{Name: name, Fails: fails, Suite: Suite(h)}
}

// The attack is on the proof itself: a race whose calls never overlap must not
// pass for one that was run, whichever call is missing.
func TestMeeting_NoOverlapIsLoud(t *testing.T) {
	t.Parallel()
	for name, call := range map[string]func(m *meeting){
		"NoRival":    func(m *meeting) { m.enter("Replace", "account"); m.between() },
		"NoHeldCall": func(m *meeting) { m.enter("Delete", "account") },
		"OneRivalLeft": func(m *meeting) {
			m.rivals = 2
			m.inner = func() { m.enter("Delete", "account")() }
			m.enter("Replace", "account")
			m.between()
		},
		// Let through, it could undo what the rival did.
		"LaterCallBeforeTheEnd": func(m *meeting) {
			m.inner = func() { m.enter("Delete", "account")(); m.enter("Delete", "account") }
			m.enter("Replace", "account")
			m.between()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMeeting("Replace", 0, 1, func() {})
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
			m := newMeeting("Replace", 1, 1, func() {})
			for _, subject := range []string{"first", "second"} {
				var order []string
				m.enter("Replace", subject)()
				race(func() {
					defer m.enter("Replace", subject)()
					order = append(order, "read")
					m.between()
					order = append(order, "write")
				}, func() {
					leave := m.enter("Delete", subject)
					order = append(order, "rival")
					leave()
				})
				m.enter("Replace", subject)()
				if want := []string{"read", "rival", "write"}; !slices.Equal(order, want) {
					t.Errorf("the calls for %s ran as %v, want %v", subject, order, want)
				}
			}
		})
	}
}
