package redisstore

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/session"
	"github.com/redis/go-redis/v9"
)

// apart is by how much the clock of the instance that signs in is ahead of the clock
// of the one that revokes: nothing, either side of what a hold lasts, and more.
var apart = []time.Duration{
	0, holdFor - tick, holdFor, holdFor + time.Second, time.Minute,
	tick - holdFor, -holdFor, -holdFor - time.Second, -time.Minute,
}

// patient gives the hold that a revoke is about to set an hour, so that no speed of
// the machine ends it between two rounds of the call.
func patient(cmd redis.Cmder) {
	if scriptOf(cmd) == revokeSubjectScript {
		// After the name, the script and the number of keys come the keys, the instant of
		// the caller and the lifetime of the hold.
		cmd.Args()[3+len(keysOf(cmd))+1] = time.Hour.Milliseconds()
	}
}

// Someone who signs in again and again, through an instance whose clock differs from
// that of the one that revokes, cannot keep "sign out everywhere" from ending
// (CWE-613). A sign-in runs before every script of the revoke. It is an ordinary
// Create, which the first round must shut out whatever either clock shows.
func TestRevokeSubject_SignInsByAnotherClockCannotStarveIt_CWE613(t *testing.T) {
	t.Parallel()
	open(t).load(t)
	for _, off := range apart {
		t.Run(off.String(), func(t *testing.T) {
			t.Parallel()
			s := newStores(t)
			subject, now := name(t, "sub-"), at.Add(off)
			fams := []*family{s.active(t, subject, at)}
			refused := 0
			w := &watch{each: func(_ int, cmd redis.Cmder) {
				patient(cmd)
				r, row := record(t, subject, now)
				if err := s.sessions.Create(t.Context(), r, row, now); err != nil {
					infrastructure(t, "a sign-in while the revoke waits", err)
					refused++
					return
				}
				fams = append(fams, &family{rec: r, digests: digests{row.Digest}})
			}}
			n, err := s.sessions.RevokeSubject(w.in(t.Context()), subject, "", at)
			if err != nil || n != 3 || len(fams) != 3 || refused != 2 || w.count() != 4 {
				t.Errorf("RevokeSubject = %d, %v, after %d scripts, with %d sessions and %d sign-ins refused; want 3 after 4, with 3 and 2",
					n, err, w.count(), len(fams), refused)
			}
			for i, f := range fams {
				if got := s.get(t, f.rec.Family).State; got != session.StateRevoked {
					t.Errorf("the session %d is in state %d", i, got)
				}
			}
			if left := s.expiry(t, s.sessions.holdKey(subject)) - s.instant(t); left < time.Minute {
				t.Errorf("the hold of this test ends in %v: the speed of the machine decides", left)
			}
		})
	}
}

// contest is what the revokes of a test met.
type contest struct {
	revokes, again, starved, slow int // again: they needed another round
	signIns, refused              atomic.Int64
}

// contested revokes a subject whom 16 callers sign in without pause, by a clock that
// is off from the one that revokes.
func (s *stores) contested(t *testing.T, off time.Duration, c *contest) {
	t.Helper()
	const callers = 16
	ctx, subject := t.Context(), name(t, "sub-")
	first := s.active(t, subject, at)
	var (
		stop    atomic.Bool
		wg      sync.WaitGroup
		arrived sync.WaitGroup
		busy    = make(chan struct{})
	)
	arrived.Add(callers)
	for range callers {
		wg.Go(func() {
			once := sync.OnceFunc(arrived.Done)
			for !stop.Load() {
				r, row := record(t, subject, at.Add(off))
				if err := s.sessions.Create(ctx, r, row, at.Add(off)); err != nil {
					c.refused.Add(1)
					continue
				}
				c.signIns.Add(1)
				once()
			}
		})
	}
	go func() { arrived.Wait(); close(busy) }()
	defer stop.Store(true)
	await(t, "a sign-in of every caller", busy)
	w := &watch{}
	began := time.Now()
	n, err := s.sessions.RevokeSubject(w.in(ctx), subject, "", at)
	took := time.Since(began)
	stop.Store(true)
	wg.Wait()
	c.revokes++
	if w.count() > 2 {
		c.again++
	}
	switch {
	case err == nil:
		if got := s.get(t, first.rec.Family).State; n < callers+1 || got != session.StateRevoked {
			t.Errorf("RevokeSubject = %d with %d sessions before it; the first is in state %d", n, callers+1, got)
		}
	case took < holdFor:
		c.starved++
		t.Errorf("sign-ins starve the revoke, which took %v: %v", took, err)
	default: // a hold ended before the round it was for: the machine stood still
		c.slow++
	}
}

// The same without a hook: 16 loops of sign-ins, a connection each, against 20 revokes.
func TestRevokeSubject_EndsUnderSignInLoopsOfAnotherClock(t *testing.T) {
	t.Parallel()
	open(t).load(t)
	s := newStores(t)
	s = s.over(s.dial(t, nil))
	hold(t, s.sessions.client)
	for _, off := range apart { //nolint:paralleltest // each has every connection for itself
		t.Run(off.String(), func(t *testing.T) {
			var c contest
			const revokes = 20
			for range revokes {
				s.contested(t, off, &c)
			}
			t.Logf("sign-ins by a clock %v ahead: %d revokes, %d of them in more than one round, %d starved, %d too slow to tell; %d sign-ins, %d refused",
				off, c.revokes, c.again, c.starved, c.slow, c.signIns.Load(), c.refused.Load())
			if c.slow == revokes || c.again == 0 {
				t.Error("no revoke met a sign-in, or none ended within the time of a hold: the test proves nothing")
			}
		})
	}
}

// Create asks only whether the hold is there. No instant of a caller ends it, and none
// prolongs it.
func TestHold_LastsAsLongAsItsKey(t *testing.T) {
	t.Parallel()
	s := newStores(t)
	subject := name(t, "sub-")
	s.hold(t, subject)
	for _, off := range append([]time.Duration{-wrong, 24 * time.Hour, wrong}, apart...) {
		r, row := record(t, subject, at.Add(off))
		infrastructure(t, "Create under the hold, "+off.String()+" ahead", s.sessions.Create(t.Context(), r, row, at.Add(off)))
	}
	s.expire(t, s.sessions.holdKey(subject))
	for _, off := range apart {
		s.pending(t, subject, at.Add(off))
	}
}

// Every round that meets a new family holds the subject for the whole time again, also
// one of another revoke whose clock is behind or ahead. The server counts the time.
func TestHold_EachRoundRenewsIt(t *testing.T) {
	t.Parallel()
	const held = 5 * time.Second // the contract states it
	s := newStores(t)
	subject := name(t, "sub-")
	key := s.sessions.holdKey(subject)
	for _, off := range append([]time.Duration{-wrong, wrong}, apart...) {
		before := s.instant(t)
		w := between(1, func() { s.member(t, subject, at) })
		if _, err := s.sessions.RevokeSubject(w.in(t.Context()), subject, "", at.Add(off)); err != nil {
			t.Fatal(err)
		}
		end, after := s.expiry(t, key), s.instant(t)
		if end < before+held || end > after+held {
			t.Errorf("after a revoke by a clock %v ahead the hold ends %v to %v after the call, want %v", off, end-after, end-before, held)
		}
		// The next revoke sets the time anew, whatever is left: here an hour, which no speed
		// of the machine takes away before it.
		if err := s.admin.Set(t.Context(), key, 1, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

// A purge asks only whether the tombstone and the mark are there, so a sign-in by any
// clock is refused from its first script on, and what was there before is not usable
// (CWE-613).
func TestPurge_SignInsByAnotherClockAreRefused_CWE613(t *testing.T) {
	t.Parallel()
	s, m := newStores(t), manager(t)
	for _, off := range append([]time.Duration{-wrong, wrong}, apart...) {
		subject, now := name(t, "sub-"), at.Add(off)
		fams := []*family{s.active(t, subject, at)}
		try := func(want error) {
			t.Helper()
			r, row := record(t, subject, now)
			if err := s.sessions.Create(t.Context(), r, row, now); want == nil && err != nil || want != nil && !only(err, want) {
				t.Errorf("a sign-in %v ahead: %v, want %v", off, err, want)
			}
			fams = append(fams, &family{rec: r, digests: digests{row.Digest}})
		}
		w := &watch{before: map[int]func(redis.Cmder){
			0: func(redis.Cmder) { try(nil) },
			1: func(redis.Cmder) {
				try(session.ErrPurged)
				s.unusable(t, m, subject, fams)
			},
		}}
		if err := s.sessions.Purge(w.in(t.Context()), subject, at); err != nil {
			t.Fatal(err)
		}
		try(session.ErrPurged)
		s.purged(t, subject, fams...)
	}
}
