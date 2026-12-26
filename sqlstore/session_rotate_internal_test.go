package sqlstore

import (
	"fmt"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

const tick = time.Microsecond

// rotationCase is one state of a family and one question about it.
type rotationCase struct {
	state     session.State
	expires   time.Duration      // from now
	presented session.TokenState // TokenUnset for a token the family does not have
	behind    uint64             // generations between the presented token and the head
	rotated   time.Duration      // when the presented token was rotated, from now
	sealed    bool               // the presented token holds a successor
	pending   *time.Duration     // when the pending successor was made, from now; nil for none
	grace     time.Duration
	skew      time.Duration
}

const casePendingFor = 5 * time.Second

// want is the table of the contract once more, written as the conditions of each line.
func (c rotationCase) want() session.RotateOutcome {
	var (
		live    = c.state == session.StateActive && c.expires > 0
		early   = c.rotated > casePendingFor+c.skew
		inside  = -c.rotated < c.grace+c.skew
		last    = c.behind == 1
		young   = c.pending != nil && -*c.pending < casePendingFor
		current = c.presented == session.TokenCurrent
		old     = c.presented == session.TokenRotated
	)
	lines := []struct {
		applies bool
		outcome session.RotateOutcome
	}{
		{!live, session.RotateRefused},
		{c.presented == session.TokenUnset, session.RotateUnknown},
		{c.presented == session.TokenPending, session.RotateRefused},
		{current && young, session.RotateRetry},
		{current, session.RotateRotated},
		{old && c.grace == 0, session.RotateReuseDetected},
		{old && early, session.RotateRefused},
		{old && inside && last && c.sealed, session.RotateReplayed},
		{old && inside && last, session.RotateRefused},
		{old, session.RotateReuseDetected},
	}
	for _, line := range lines {
		if line.applies {
			return line.outcome
		}
	}
	panic("no line applies")
}

func (c rotationCase) outcome(now time.Time) session.RotateOutcome {
	const head = 9
	d := decision{state: c.state, generation: head, expiresAt: now.Add(c.expires), current: &session.TokenRow{State: session.TokenCurrent, Generation: head}}
	if c.presented != session.TokenUnset {
		d.presented = &session.TokenRow{State: c.presented, Generation: head - c.behind}
		if c.presented == session.TokenRotated {
			d.presented.RotatedAt = now.Add(c.rotated)
		}
		if c.sealed {
			d.presented.Successor = keyring.Sealed{1}
		}
	}
	if c.pending != nil {
		d.pending = &session.TokenRow{State: session.TokenPending, Generation: head + 1, CreatedAt: now.Add(*c.pending)}
	}
	return d.outcome(&session.Rotation{Grace: c.grace, Skew: c.skew, PendingFor: casePendingFor}, now)
}

// The attack: a token that was used is presented again, by whoever copied it. Every state
// and every instant of the table, one step before it, at it and after it (RFC 9700,
// section 4.14.2).
func TestRotation_EveryLineOfTheTable(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	around := func(at time.Duration) []time.Duration { return []time.Duration{at - tick, at, at + tick} }
	made := append(around(-casePendingFor), 0)
	pendings := make([]*time.Duration, len(made)+1) // the last one stays nil: none
	for i := range made {
		pendings[i] = &made[i]
	}
	seen := map[session.RotateOutcome]int{}
	for _, window := range []struct{ grace, skew time.Duration }{{10 * time.Second, 2 * time.Second}, {10 * time.Second, 0}, {0, 2 * time.Second}, {0, 0}} {
		instants := append(around(casePendingFor+window.skew), around(-window.grace-window.skew)...)
		instants = append(instants, around(-window.grace)...)
		instants = append(instants, 0)
		for _, state := range []session.State{session.StateUnset, session.StatePending, session.StateActive, session.StateRevoked, 4} {
			for _, expires := range around(0) {
				for _, presented := range []session.TokenState{session.TokenUnset, session.TokenPending, session.TokenCurrent, session.TokenRotated} {
					for _, pending := range pendings {
						for _, sealed := range []bool{true, false} {
							for _, behind := range []uint64{1, 2, 0} {
								for _, rotated := range instants {
									c := rotationCase{state, expires, presented, behind, rotated, sealed, pending, window.grace, window.skew}
									got, want := c.outcome(now), c.want()
									if got != want {
										t.Fatalf("%s: outcome %d, want %d", c, got, want)
									}
									seen[got]++
								}
							}
						}
					}
				}
			}
		}
	}
	for outcome := session.RotateUnknown; outcome <= session.RotateRefused; outcome++ {
		if seen[outcome] == 0 {
			t.Errorf("no case answered outcome %d", outcome)
		}
	}
}

func (c rotationCase) String() string {
	pending := "none"
	if c.pending != nil {
		pending = c.pending.String()
	}
	return fmt.Sprintf("family %d expires %v, token %d, %d behind, rotated %v, sealed %v, pending %s, grace %v, skew %v",
		c.state, c.expires, c.presented, c.behind, c.rotated, c.sealed, pending, c.grace, c.skew)
}

// Where two lines apply, the first answers. In another order an ended family would
// report a theft, and a slow answer would look like one.
func TestRotation_FirstLineDecides(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	young := -tick
	good := rotationCase{
		state: session.StateActive, expires: time.Hour, presented: session.TokenRotated, behind: 1, rotated: -time.Second, sealed: true,
		grace: 10 * time.Second, skew: time.Second,
	}
	for name, tc := range map[string]struct {
		change func(c *rotationCase)
		want   session.RotateOutcome
	}{
		"an ended family before an unknown token": {func(c *rotationCase) { c.state, c.presented = session.StateRevoked, session.TokenUnset }, session.RotateRefused},
		"an ended family before a reuse":          {func(c *rotationCase) { c.state, c.grace = session.StateRevoked, 0 }, session.RotateRefused},
		"an expired family before a rotation":     {func(c *rotationCase) { c.expires, c.presented = 0, session.TokenCurrent }, session.RotateRefused},
		"a rotation in flight before another":     {func(c *rotationCase) { c.presented, c.pending = session.TokenCurrent, &young }, session.RotateRetry},
		"no grace before an early clock":          {func(c *rotationCase) { c.grace, c.rotated = 0, time.Hour }, session.RotateReuseDetected},
		"an early clock before an old token":      {func(c *rotationCase) { c.rotated, c.behind = time.Hour, 5 }, session.RotateRefused},
		"an old token before no successor":        {func(c *rotationCase) { c.behind, c.sealed = 2, false }, session.RotateReuseDetected},
		"the window before no successor":          {func(c *rotationCase) { c.rotated, c.sealed = -time.Hour, false }, session.RotateReuseDetected},
		"a replay beside a rotation in flight":    {func(c *rotationCase) { c.pending = &young }, session.RotateReplayed},
	} {
		c := good
		tc.change(&c)
		if got := c.outcome(now); got != tc.want {
			t.Errorf("%s: outcome %d, want %d", name, got, tc.want)
		}
	}
}

func BenchmarkRotationOutcome(b *testing.B) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	d := decision{
		state: session.StateActive, generation: 2, expiresAt: now.Add(time.Hour), current: &session.TokenRow{State: session.TokenCurrent, Generation: 2},
		presented: &session.TokenRow{State: session.TokenRotated, Generation: 1, RotatedAt: now, Successor: keyring.Sealed{1}},
	}
	r := session.Rotation{Grace: 10 * time.Second, Skew: time.Second, PendingFor: casePendingFor}
	b.ReportAllocs()
	for b.Loop() {
		if d.outcome(&r, now) != session.RotateReplayed {
			b.Fatal("not a replay")
		}
	}
}
