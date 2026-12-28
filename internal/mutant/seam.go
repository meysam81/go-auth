package mutant

import (
	"errors"
	"sync/atomic"
	"time"
)

// Seam runs a competing call inside another call, between two data accesses.
type Seam struct {
	armed  atomic.Pointer[func()]
	window time.Duration // how long the first call waits for a competitor that is blocked on it
	grace  time.Duration // how long the competitor may still take once the first call returned
}

// patience is how long the seams of this process wait, in place of their window.
type patience struct {
	limit   time.Duration
	expired func()
}

var patient atomic.Pointer[patience]

// Patience makes every seam of this process wait for the competing call up to limit, and
// call expired when it is not back by then. A test binary that runs one broken store
// knows whether the competitor can wait for a lock there. Where it cannot, one that has
// not finished is only slow, and Between waits for it: on a loaded machine both accesses
// of the broken call would otherwise see the same data, and the store would pass for a
// sound one. expired must then end the process, for it was wrong to say so, and a test
// that merely fails would count as the catch.
func Patience(limit time.Duration, expired func()) {
	patient.Store(&patience{limit: limit, expired: expired})
}

// NewSeam returns a seam that nothing has armed.
func NewSeam() *Seam { return &Seam{window: 2 * time.Second, grace: 30 * time.Second} }

// Between is the function a suite gives to a store, which calls it between two
// data accesses. It does nothing until [Seam.Race] arms it, and then runs the
// competing call once.
func (s *Seam) Between() {
	if run := s.armed.Swap(nil); run != nil { // disarmed before the competitor starts, so it does not recurse
		(*run)()
	}
}

// Race runs first and, inside the first call it makes to [Seam.Between],
// second. Between returns when second has finished, or after two seconds: then
// second waits for a lock that first holds, and it finishes once first has. See
// [Patience] for a store where it never does. When
// first never calls Between, second runs after it, and ran is false.
//
// Both functions record their results in variables; neither may end its
// goroutine, as t.Fatal does. An error means that second never finished.
func (s *Seam) Race(first, second func()) (ran bool, err error) {
	done := make(chan struct{})
	start := func() {
		go func() {
			defer close(done)
			second()
		}()
	}
	compete := func() {
		start()
		p := patient.Load()
		if p == nil {
			wait(done, s.window)
			return
		}
		if !wait(done, p.limit) {
			p.expired()
		}
	}
	s.armed.Store(&compete)
	first()
	ran = s.armed.Swap(nil) == nil
	if !ran {
		start()
	}
	if !wait(done, s.grace) {
		return ran, errors.New("mutant: the competing call did not finish after the first one returned")
	}
	return ran, nil
}

// wait reports whether done was closed within limit.
func wait(done <-chan struct{}, limit time.Duration) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
