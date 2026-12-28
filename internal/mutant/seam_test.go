package mutant

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// events records what happened, in order.
type events struct {
	mu  sync.Mutex
	log []string
}

func (e *events) add(what string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.log = append(e.log, what)
}

func (e *events) require(t *testing.T, want ...string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Equal(e.log, want) {
		t.Fatalf("events = %q, want %q", e.log, want)
	}
}

func race(t *testing.T, s *Seam, wantRan bool, first, second func()) {
	t.Helper()
	ran, err := s.Race(first, second)
	if err != nil {
		t.Fatalf("Race: %v", err)
	}
	if ran != wantRan {
		t.Fatalf("Race: ran = %v, want %v", ran, wantRan)
	}
}

func TestSeam_UnarmedCallsDoNothing(t *testing.T) {
	t.Parallel()
	s, e := NewSeam(), &events{}
	for range 3 {
		s.Between()
	}
	race(t, s, true, func() { e.add("read"); s.Between(); e.add("write") }, func() { e.add("second") })
	e.require(t, "read", "second", "write")
}

func TestSeam_CompetitorRunsOnceInsideTheFirstCall(t *testing.T) {
	t.Parallel()
	s, e := NewSeam(), &events{}
	race(t, s, true, func() {
		s.Between()
		e.add("after the first Between")
		s.Between()
		e.add("after the second Between")
	}, func() {
		s.Between() // the competitor goes through the same store
		e.add("competitor")
	})
	e.require(t, "competitor", "after the first Between", "after the second Between")
}

// A correct store that holds a lock over both accesses neither deadlocks nor
// hands the race to the competitor.
func TestSeam_BlockedCompetitorFinishesAfterTheFirst(t *testing.T) {
	t.Parallel()
	s, e := NewSeam(), &events{}
	s.window = 50 * time.Millisecond
	var row sync.Mutex
	race(t, s, true, func() {
		row.Lock()
		defer row.Unlock()
		began := time.Now()
		s.Between()
		if waited := time.Since(began); waited < s.window {
			t.Errorf("Between returned after %v, before its window of %v", waited, s.window)
		}
		e.add("first")
	}, func() {
		row.Lock()
		defer row.Unlock()
		e.add("second")
	})
	e.require(t, "first", "second")
}

func TestSeam_NotRunStillRunsBoth(t *testing.T) {
	t.Parallel()
	s, e := NewSeam(), &events{}
	race(t, s, false, func() { e.add("first") }, func() { e.add("second") })
	e.require(t, "first", "second")
}

func TestSeam_StuckCompetitorIsAnError(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	defer close(release)
	for _, reached := range []bool{true, false} {
		s := &Seam{window: time.Millisecond, grace: 20 * time.Millisecond}
		ran, err := s.Race(func() {
			if reached {
				s.Between()
			}
		}, func() { <-release })
		if err == nil || ran != reached {
			t.Errorf("Race = (%v, %v), want (%v, an error)", ran, err, reached)
		}
	}
}

func TestSeam_ArmedForOneRaceOnly(t *testing.T) {
	t.Parallel()
	s, e := NewSeam(), &events{}
	race(t, s, false, func() {}, func() { e.add("second") })
	s.Between()
	e.require(t, "second")
	race(t, s, true, s.Between, func() { e.add("third") }) // and it can be armed again
	e.require(t, "second", "third")
}

// The window lets a blocked call be told from a slow one, and leaves a store
// with a busy timeout of five seconds time to answer.
func TestNewSeam_Durations(t *testing.T) {
	t.Parallel()
	if s := NewSeam(); s.window != 2*time.Second || s.grace != 30*time.Second {
		t.Fatalf("window %v and grace %v, want 2s and 30s", s.window, s.grace)
	}
}

// A machine under load is no lock: the competitor of a store that takes none is only
// slow, and a store whose two accesses then saw the same data would pass for a sound one.
func TestSeam_PatienceWaitsForASlowCompetitor(t *testing.T) { //nolint:paralleltest // it changes every seam of the process
	t.Cleanup(func() { patient.Store(nil) })
	for name, waits := range map[string]bool{"told that nothing blocks": true, "told nothing": false} {
		patient.Store(nil)
		if waits {
			Patience(time.Minute, func() { t.Error("the competitor came back, and the seam expired") })
		}
		s, e := NewSeam(), &events{}
		s.window = time.Millisecond
		slow := make(chan struct{})
		race(t, s, true, func() {
			if !waits {
				defer close(slow) // it is done only once the first call has gone on
			}
			s.Between()
			e.add("write")
		}, func() {
			if waits {
				time.Sleep(20 * s.window)
			} else {
				<-slow
			}
			e.add("second")
		})
		t.Log(name)
		if waits {
			e.require(t, "second", "write")
		} else {
			e.require(t, "write", "second")
		}
	}
}

func TestSeam_PatienceThatExpiresIsLoud(t *testing.T) { //nolint:paralleltest // see above
	t.Cleanup(func() { patient.Store(nil) })
	expired := 0
	Patience(10*time.Millisecond, func() { expired++ })
	var row sync.Mutex
	s := NewSeam()
	race(t, s, true, func() {
		row.Lock()
		defer row.Unlock()
		s.Between()
	}, func() {
		row.Lock()
		defer row.Unlock()
	})
	if expired != 1 {
		t.Errorf("a competitor that waits for the first call ended the process %d times, want once", expired)
	}
}
