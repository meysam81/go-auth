package sqltest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// sweptTables are the fields of Swept and the table that each counts.
var sweptTables = []struct{ field, table string }{
	{"Flows", "goauth_flows"},
	{"Sessions", "goauth_families"},
	{"Tokens", "goauth_tokens"},
	{"Challenges", "goauth_challenges"},
	{"ChallengeCounters", "goauth_challenge_counters"},
	{"Attempts", "goauth_attempts"},
	{"PendingTOTP", "goauth_totp"},
}

// countsOf is how many rows each table of sweptTables holds, as a Swept.
func (p *pool) countsOf(t *testing.T) sqlstore.Swept {
	t.Helper()
	var out sqlstore.Swept
	if fields := reflect.TypeFor[sqlstore.Swept]().NumField(); fields != len(sweptTables) {
		t.Fatalf("Swept has %d fields, and %d have a table here", fields, len(sweptTables))
	}
	for _, s := range sweptTables {
		reflect.ValueOf(&out).Elem().FieldByName(s.field).SetInt(int64(p.count(t, s.table)))
	}
	return out
}

// added is a plus b times n, field by field.
func added(a, b sqlstore.Swept, n int) sqlstore.Swept {
	out := a
	to, from := reflect.ValueOf(&out).Elem(), reflect.ValueOf(b)
	for i := range to.NumField() {
		to.Field(i).SetInt(to.Field(i).Int() + int64(n)*from.Field(i).Int())
	}
	return out
}

// oneOfEach is how many rows expiring makes for each field.
var oneOfEach = sqlstore.Swept{Flows: 2, Sessions: 3, Tokens: 2, Challenges: 1, ChallengeCounters: 1, Attempts: 1, PendingTOTP: 1}

func TestSweep_RemovesOnlyExpired(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		seedEverything(t, p, 1) // everything of it ends later than the instant
		before := t0.Add(-24 * time.Hour)
		survivors := p.countsOf(t)
		others := map[string]int{}
		for _, table := range []string{
			"goauth_attempt_marks", "goauth_subjects", "goauth_recovery_sheets", "goauth_recovery_codes",
			"goauth_webauthn_credentials", "goauth_webauthn_handles", "goauth_session_tokens",
		} {
			others[table] = p.count(t, table)
		}
		p.put(t, expiring("live", before.Add(time.Microsecond))...)
		others["goauth_session_tokens"] += 2 * oneOfEach.Sessions // the rotated ones of a live family too
		was := p.snapshot(t)
		p.put(t, expiring("ended", before.Add(-time.Microsecond))...)
		p.put(t, expiring("ending", before)...)
		// Beside an instant with a remainder nothing else ends.
		swept, err := sqlstore.Sweep(t.Context(), s.on(), before.Add(999*time.Nanosecond), 100)
		requireSame(t, "Sweep", swept, added(sqlstore.Swept{}, oneOfEach, 2), err)
		requireSame(t, "what is left", p.countsOf(t), added(survivors, oneOfEach, 1), nil)
		p.requireRows(t, "what Sweep never deletes", others)
		p.requireUnchanged(t, "Sweep, of what has not ended,", was)
		p.requireRows(t, "tokens without a family", map[string]int{orphans: 0})
	})
}

// sweepsEnrolments lets a sweep meet every authenticator that it must leave. The attack: a
// store that takes a confirmed one switches the second factor of an account off, and nobody
// removed it (CWE-287). What ends an enrolment is its own expiry alone.
func sweepsEnrolments(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	p := d.migrated(t, options{rules: rules})
	s, ctx, end := newStores(t, p.handle(t)), t.Context(), t0.UnixMicro()
	p.put(
		t, totpRow("ended", 1, totp.Pending, end-1), totpRow("ending", 1, totp.Pending, end),
		totpRow("live", 1, totp.Pending, end+1), totpRow("without an end", 1, totp.Pending, nil),
		// Insert stores the expiry that a confirmed record is given, and nothing reads it.
		totpRow("enabled", 2, totp.Enabled, end-1), totpRow("disabled", 2, totp.Disabled, end), totpRow("plain", 2, totp.Enabled, nil),
		// This one is replacing its authenticator, and let the enrolment expire.
		totpRow("both", 1, totp.Pending, end-1), totpRow("both", 2, totp.Enabled, end-1),
	)
	type seen struct{ pending, current bool }
	look := func(subject string) (out seen) {
		t.Helper()
		_, pendingErr := s.totps.Pending(ctx, subject, t0)
		_, currentErr := s.totps.Current(ctx, subject)
		for _, err := range []error{pendingErr, currentErr} {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Fatal(err)
			}
		}
		return seen{pendingErr == nil, currentErr == nil}
	}
	subjects := map[string]seen{
		"ended": {}, "ending": {}, "live": {pending: true}, "without an end": {},
		"enabled": {current: true}, "disabled": {current: true}, "plain": {current: true}, "both": {current: true},
	}
	for _, want := range []int{3, 0} {
		// The sweep changes no answer: what it takes was gone for every caller.
		for subject, want := range subjects {
			if got := look(subject); got != want {
				t.Errorf("%s: the store finds %+v, want %+v", subject, got, want)
			}
		}
		swept, err := sqlstore.Sweep(ctx, s.on(), t0, 100)
		requireSame(t, "Sweep", swept, sqlstore.Swept{PendingTOTP: want}, err)
		p.requireRows(t, "after the sweep", map[string]int{
			"goauth_totp WHERE slot = 2": 4, "goauth_totp WHERE slot = 1": 2, "goauth_totp WHERE slot = 1 AND subject IN ('live', 'without an end')": 2,
		})
	}
}

func TestSweep_PendingAuthenticatorsAlone(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { sweepsEnrolments(t, d) })
}

func TestSweep_TakesAtMostTheLimit(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		for n := range 7 {
			name := fmt.Sprintf("%d", n)
			for _, r := range expiring(name, t0) {
				// One of each kind, so that every field counts to seven.
				if r.values["used_at"] == nil && (r.table != "goauth_families" || r.values["state"] == 2) {
					p.put(t, r)
				}
			}
		}
		for _, want := range []int{3, 3, 1, 0} {
			swept, err := sqlstore.Sweep(t.Context(), s.on(), t0, 3)
			requireSame(t, "Sweep", swept, sqlstore.Swept{Flows: want, Sessions: want, Tokens: want, Challenges: want, ChallengeCounters: want, Attempts: want, PendingTOTP: want}, err)
		}
	})
}

// familyWhole fails unless every family that is left has both of its tokens, and every
// token its family.
func (p *pool) familyWhole(t *testing.T, what string) {
	t.Helper()
	p.requireRows(t, what, map[string]int{
		orphans: 0,
		"goauth_families f WHERE (SELECT count(*) FROM goauth_session_tokens t WHERE t.family = f.family) <> 2": 0,
	})
}

// sweepBroken lets every event of a sweep of one family fail in turn.
func sweepBroken(t *testing.T, d db, rules ...*rule) {
	t.Helper()
	p := d.migrated(t, options{rules: rules})
	s := newStores(t, p.handle(t))
	for _, when := range []phase{before, after} {
		for nth := 1; ; nth++ {
			p.put(t, familyRow(fmt.Sprintf("%s %d", when, nth), 2, 1, t0.UnixMicro())...)
			had := p.countsOf(t)
			p.w.forget()
			p.w.failAt(nth, when)
			swept, err := sqlstore.Sweep(t.Context(), s.on(), t0, 10)
			p.w.unhook()
			events := 0
			for _, e := range p.w.events() {
				if e.phase == before {
					events++
				}
			}
			what := fmt.Sprintf("a failure %s event %d", when, nth)
			if err != nil && events < nth { // or every later turn would end so too, and there is no last one
				t.Fatalf("%s: Sweep failed after %d events, of which none was made to: %v", what, events, err)
			}
			p.familyWhole(t, what)
			// What was counted is gone. A commit whose answer was lost is the one end that
			// is not known.
			if left := p.countsOf(t); err == nil || when == before {
				requireSame(t, what+": what is left", left, added(had, swept, -1), nil)
			}
			if err == nil {
				if nth == 1 || swept.Sessions == 0 {
					t.Errorf("%s: Sweep = %+v without an error", what, swept)
				}
				break
			}
		}
	}
}

func TestSweep_FamilyGoesWhole(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { sweepBroken(t, d) })
}

func TestSweep_CountsBesideAnError(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		reached := map[string]bool{}
		for nth := 1; ; nth++ {
			p.put(t, expiring(fmt.Sprintf("%d", nth), t0)...)
			had := p.countsOf(t)
			failed := false
			events := 0
			p.w.on(func(_ context.Context, e event) error {
				if e.phase == before {
					events++
					if events == nth {
						failed = true
						return errInjected
					}
				}
				return nil
			})
			swept, err := sqlstore.Sweep(t.Context(), s.on(), t0, 100)
			p.w.unhook()
			requireSame(t, fmt.Sprintf("a failure at event %d: what is left", nth), p.countsOf(t), added(had, swept, -1), nil)
			if (err != nil) != failed {
				t.Fatalf("a failure at event %d: %v, and Sweep = %v", nth, failed, err)
			}
			for i, f := range sweptTables {
				if reflect.ValueOf(swept).Field(i).Int() > 0 && failed {
					reached[f.field] = true
				}
			}
			if err == nil {
				break
			}
			if _, err = sqlstore.Sweep(t.Context(), s.on(), t0, 100); err != nil { // so that the next one begins with as much
				t.Fatal(err)
			}
		}
		// Every field but the last was counted beside an error at least once.
		if len(reached) != len(sweptTables)-1 {
			t.Errorf("the fields %v were counted beside an error, want all but the last", reached)
		}
	})
}

// The instant decides, and no clock of the database or of this process.
func TestSweep_InstantDecides(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		past, future := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
		p.put(t, expiring("past", past.Add(time.Second))...)
		p.put(t, expiring("future", future)...)
		for _, tc := range []struct {
			before time.Time
			want   int
		}{{past, 0}, {past.Add(time.Second), 1}, {future.Add(-time.Microsecond), 0}, {future, 1}} {
			swept, err := sqlstore.Sweep(t.Context(), s.on(), tc.before, 100)
			requireSame(t, fmt.Sprintf("Sweep of what ended by %v", tc.before), swept, added(sqlstore.Swept{}, oneOfEach, tc.want), err)
		}
	})
}

// The attack: a refresh token is stolen, the thief and the owner both rotate, and before the
// second of them comes a sweep whose clock is ahead has forgotten the token that the first
// one presented (RFC 9700, section 4.14.2). A sweep that took the rotated tokens of a family
// which the other instances still serve would let that go unseen. It takes a family with all
// of its tokens, so that the session is over, or nothing of it.
func TestSweep_ClockAheadNeverTakesATokenAlone(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx, ahead := newStores(t, p.handle(t)), t.Context(), t0.Add(10*time.Minute)
		family := func(n byte, ends time.Time) arg {
			a := arg{subject: "s", flow: fmt.Sprintf("family-%d", n), id: []byte{1, n}, handle: []byte{1, n}, at: t0}
			seedSession(t, s, a)
			mustExec(t, p, d.marks(`UPDATE goauth_families SET expires_at = ? WHERE family = ?`), ends.UnixMicro(), a.family())
			return a
		}
		due := []arg{family(1, t0.Add(time.Microsecond)), family(2, ahead)}
		later := []arg{family(3, ahead.Add(time.Microsecond)), family(4, t0.Add(time.Hour))}
		if n := p.count(t, "goauth_session_tokens WHERE state = 3"); n != 4 {
			t.Fatalf("%d rotated tokens before the sweep, want one of each family", n)
		}
		// More often than there are families, and with a small limit: no run leaves a part.
		for i, want := range []int{1, 1, 0, 0} {
			if got, err := sqlstore.Sweep(ctx, s.on(), ahead, 1); err != nil || got.Sessions != want {
				t.Fatalf("run %d of the sweep = %+v, %v, want %d families", i, got, err, want)
			}
			p.requireRows(t, "tokens without a family", map[string]int{orphans: 0})
		}
		p.requireRows(t, "after the sweeps", map[string]int{"goauth_families": 2, "goauth_session_tokens": 6, "goauth_session_tokens WHERE state = 3": 2})
		// What the instances with the right clock see. No token of a family that is gone opens
		// anything, the current one as little as the old one.
		for _, a := range due {
			for name, presented := range map[string]keyring.Digest{"current": a.head(), "rotated": a.old()} {
				if got, err := s.sessions.Rotate(ctx, a.rotation(presented), t0); err != nil || got.Outcome != session.RotateRefused {
					t.Errorf("Rotate of the %s token of a family that was swept = (%+v, %v), want refused", name, got, err)
				}
				if _, _, err := s.sessions.Lookup(ctx, []keyring.Digest{presented}); !errors.Is(err, store.ErrNotFound) {
					t.Errorf("Lookup of its %s token = %v, want store.ErrNotFound", name, err)
				}
			}
		}
		// And a reuse in a family that is left is detected as before.
		for _, a := range later {
			reuse := a.rotation(a.old())
			reuse.Grace = 0
			if got, err := s.sessions.Rotate(ctx, reuse, t0); err != nil || got.Outcome != session.RotateReuseDetected {
				t.Errorf("a token that was rotated, presented again after the sweep = (%+v, %v), want a detected reuse", got, err)
			}
			if r, err := s.sessions.Get(ctx, a.family()); err != nil || r.State != session.StateRevoked {
				t.Errorf("the family after it = (%+v, %v), want it revoked", r, err)
			}
		}
	})
}

// A rotation that comes while such a sweep has deleted the family and not committed waits,
// and finds no family: it writes no token that would outlive it.
func TestSweep_ClockAheadRacesRotate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		pools := d.migratedAll(t, options{}, options{}, options{})
		admin, sweeping, rotating := pools[0], pools[1], pools[2]
		seed(t, newStores(t, admin.handle(t)), 1)
		ahead := t0.Add(time.Hour) // both families of seed are due then, and live at t0
		sweeper, rotor := sweeping.handle(t), newStores(t, rotating.handle(t))
		h := sweeping.w.hold(t)
		var swept sqlstore.Swept
		sweep := started(func() (err error) { swept, err = sqlstore.Sweep(t.Context(), sweeper, ahead, 10); return err })
		h.wait(t)
		rotation := started(func() error { return rotateTo(session.RotateRefused)(t.Context(), sqlstore.Handle{}, rotor) })
		blockedBy(t, admin, rotating, rotation, h)
		h.release()
		if err := errors.Join(sweep.wait(t), rotation.wait(t)); err != nil {
			t.Fatal(err)
		}
		if swept.Sessions != 2 {
			t.Errorf("the sweep counts %d families, want 2", swept.Sessions)
		}
		admin.requireRows(t, "after the sweep", map[string]int{"goauth_families": 0, "goauth_session_tokens": 0})
	})
}
