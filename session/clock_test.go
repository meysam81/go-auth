package session_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// The attack: an unset clock. Against a zero instant every expired session is
// live, so no method takes one, or one that is zero to the microsecond (CWE-613).
func TestZeroNow_Refused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	req := w.signIn()
	w.forget()
	for _, now := range []time.Time{{}, time.Time{}.Add(tick - 1), time.Time{}.In(time.FixedZone("", 3600))} {
		for name, run := range everyMethod(w, req, i.Session, now) {
			requireInfra(t, name+" at a zero instant", run())
		}
		// The session has expired by any real clock.
		_, err := w.verify(i.Token, now)
		requireInfra(t, "Verify of an expired session", err)
	}
	w.requireCalls("zero instants")
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events", n)
	}
	if _, err := w.verify(i.Token, exact.Add(lifetime)); err == nil {
		t.Error("the session outlives its expiry")
	}
}

func TestClock_BackwardsNeitherRefusesNorMovesVisit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	seen := exact.Add(time.Hour)
	if _, err := w.verify(i.Token, seen); err != nil {
		t.Fatal(err)
	}
	s, err := w.verify(i.Token, exact)
	if err != nil {
		t.Fatalf("an hour before the last visit: %v", err)
	}
	if got := w.record(i.Session.Family).LastSeenAt; !got.Equal(seen) || !s.IdleAt.Equal(seen.Add(idle)) {
		t.Errorf("the visit moved to %v, IdleAt is %v", got, s.IdleAt)
	}
}

// Two instances disagree about the time. Up to the skew nobody notices; beyond
// it a clock that is behind gets no token, and one that is ahead sees a token
// past its window.
func TestClock_SkewedInstances(t *testing.T) {
	t.Parallel()
	for why, tc := range map[string]struct {
		at     time.Duration // the second instance's clock, from the rotation
		reason audit.Reason  // empty: it replays
		state  session.State
	}{
		"behind by the deadline and the skew":                      {-deadline - skew, "", session.StateActive},
		"behind by a microsecond more":                             {-deadline - skew - tick, audit.ReasonNotActive, session.StateActive},
		"ahead by the skew, at the last microsecond of the window": {grace + skew - tick, "", session.StateActive},
		"ahead by a microsecond more":                              {grace + skew, audit.ReasonUsed, session.StateRevoked},
	} {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t)
			i := w.mintAt(exact.Add(-time.Hour))
			first := w.refresh(i.Token, exact)
			w.m = w.manager(w.cfg) // another instance
			got, err := w.tryRefresh(i.Token, exact.Add(tc.at))
			if tc.reason == "" {
				if err != nil || got.Token.Reveal() != first.Token.Reveal() {
					t.Errorf("%s: %v, want the same successor", why, err)
				}
			} else {
				w.requireRefusal(why, err, session.ErrInvalidSession, tc.reason, i.Session.Family)
			}
			w.requireState(why, i.Session.Family, tc.state)
		})
	}
}

// Stores keep microseconds, so an instant with more is not the one that comes
// back, and a comparison at a limit would depend on who made it.
func TestClock_InstantsAreMicroseconds(t *testing.T) {
	t.Parallel()
	w := newWorld(t, func(c *session.Config) {
		c.Lifetime, c.Idle = lifetime+1, idle+1
		c.Rotation = session.Rotating(grace-1, skew+1, 1000)
	})
	whole := func(why string, instants ...time.Time) {
		t.Helper()
		for _, at := range instants {
			if !at.Equal(at.Truncate(tick)) {
				t.Errorf("%s: %v has more than microseconds", why, at)
			}
		}
	}
	session1 := func(why string, s session.Session) { t.Helper(); whole(why, s.AuthTime, s.CreatedAt, s.ExpiresAt) }
	first, err := w.tryMint(w.signIn(), base)
	if err != nil {
		t.Fatal(err)
	}
	session1("Mint", first.Session)
	second, err := w.tryRefresh(first.Token, base.Add(time.Second+1))
	if err != nil {
		t.Fatal(err)
	}
	session1("Refresh", second.Session)
	third, err := w.reauth(w.stepUp(second.Session, base.Add(time.Minute)), base.Add(time.Minute+1))
	if err != nil {
		t.Fatal(err)
	}
	session1("Reauthenticate", third.Session)
	if _, err = w.verify(third.Token, base.Add(time.Hour+1)); err != nil {
		t.Fatal(err)
	}
	if err = w.end(third.Token, base.Add(time.Hour+1)); err != nil {
		t.Fatal(err)
	}
	if _, err = w.m.Sweep(w.ctx, w.st, base); err != nil {
		t.Fatal(err)
	}
	for _, method := range w.tape.methods() {
		for _, c := range w.tape.of(method) {
			whole(method, c.now)
			for _, arg := range c.args {
				switch v := arg.(type) {
				case session.Record:
					whole(method, v.AuthTime, v.CreatedAt, v.ActivateBy, v.LastSeenAt, v.ExpiresAt)
				case session.TokenRow:
					whole(method, v.CreatedAt)
				case session.Rotation:
					whole(method, v.Next.CreatedAt)
				case session.Rekey:
					whole(method, v.AuthTime, v.Next.CreatedAt, v.DropRotatedSince)
				}
			}
		}
	}
}

// One call has one instant. Only the activation is dated later, by what the call
// took, so that a grace window starts when the successor becomes current.
func TestClock_ActivateGetsNowPlusElapsed(t *testing.T) {
	t.Parallel()
	const slow = 1500 * time.Millisecond
	for _, op := range []string{"Mint", "Refresh", "Reauthenticate"} {
		synctest.Test(t, func(t *testing.T) {
			w := newWorld(t)
			old := w.mint()
			w.tape.on(admit, 1, func() { time.Sleep(slow) })
			var got session.Issued
			var err error
			switch op {
			case "Mint":
				got, err = w.tryMint(w.signIn(func(r *session.MintRequest) { r.Replaces = old.Session.Family }), base)
			case "Refresh":
				got, err = w.tryRefresh(old.Token, base)
			default:
				got, err = w.reauth(w.stepUp(old.Session, base), base)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{"Create", "Rotate", "Rekey", "Revoke", "Activate"} {
				for _, c := range w.tape.of(method) {
					want := exact
					if method == "Activate" {
						want = base.Add(slow).Truncate(tick)
					}
					if !c.now.Equal(want) {
						t.Errorf("%s: %s got %v, want %v", op, method, c.now, want)
					}
				}
			}
			seen := exact
			if op == "Refresh" {
				seen = base.Add(slow).Truncate(tick)
			}
			if !got.Session.IdleAt.Equal(seen.Add(idle)) {
				t.Errorf("%s: IdleAt %v, want %v", op, got.Session.IdleAt, seen.Add(idle))
			}
		})
	}
}
