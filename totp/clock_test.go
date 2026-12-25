package totp_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/totp"
)

// The attack is a caller's mistake: against a zero now every pending secret is
// unexpired (CWE-613).
func TestZeroNow_RefusedBeforeStorage(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	for name, zero := range map[string]time.Time{
		"the zero time":                     {},
		"the zero time in another zone":     time.Time{}.In(time.FixedZone("+14", 14*3600)),
		"999 ns after the zero time":        time.Time{}.Add(999),
		"999 ns after it, in a zone behind": time.Time{}.Add(999).In(time.FixedZone("-12", -12*3600)),
	} {
		for _, method := range methods {
			got, err := method.call(t, s.m, untouchable{}, subject, zero)
			wantPlain(t, method.name+" at "+name, err)
			wantZero(t, method.name+" at "+name, got)
		}
	}
	s.wantEvents(t, "calls at a zero now")
	for _, method := range methods { // one microsecond later is an instant
		s.st.forget()
		_, err := method.call(t, s.m, s.st, subject, time.Time{}.Add(time.Microsecond))
		if s.st.trace() == "" && method.name != "Import" { // before the epoch nothing is imported
			t.Errorf("%s one microsecond after the zero time made no store call: %v", method.name, err)
		}
	}
}

// Two instances serve one subject, and their clocks differ.
func TestVerify_ClocksDisagree(t *testing.T) {
	t.Parallel()
	for name, order := range map[string][2]time.Duration{
		"the slow clock first": {0, period},
		"the fast clock first": {period, 0},
	} {
		s := newScene(t)
		secret := s.enrolled(t, subject, now)
		instances := [2]*totp.Manager{s.m, newManager(t, s.cfg)}
		// The person reads the code of the present, which one of the clocks says.
		code := codeAt(t, secret, now)
		if _, err := instances[0].Verify(t.Context(), s.st, subject, code, now.Add(order[0])); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		held := s.currentOf(t, subject).LastStep
		_, err := instances[1].Verify(t.Context(), s.st, subject, code, now.Add(order[1]))
		wantRefused(t, name+": the same code on the other instance", err, totp.ErrInvalidCode)
		if last := s.currentOf(t, subject).LastStep; last != held {
			t.Errorf("%s: the stored step went from %d to %d", name, held, last)
		}
		next := codeAt(t, secret, now.Add(period))
		if _, err := instances[1].Verify(t.Context(), s.st, subject, next, now.Add(order[1])); err != nil {
			t.Errorf("%s: the next code: %v", name, err)
		}
	}

	// Two minutes apart, the wrong clock grants nothing, and its refusals count.
	for _, off := range []time.Duration{-2 * time.Minute, 2 * time.Minute} {
		s := newScene(t)
		secret := s.enrolled(t, subject, now.Add(-4*time.Minute))
		_, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now.Add(off))
		wantRefused(t, "a clock "+off.String()+" away", err, totp.ErrInvalidCode)
		if r := s.currentOf(t, subject); r.Failures != 1 {
			t.Errorf("a clock %v away: %d failures, want 1", off, r.Failures)
		}
		if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
			t.Errorf("the right clock after a wrong one, %v away: %v", off, err)
		}
	}
}

// The attack: replay codes seen earlier after the server's clock was set back
// (CWE-294).
func TestVerify_ClockGoesBackNeverReplays(t *testing.T) {
	t.Parallel()
	for _, back := range []time.Duration{period, time.Hour, 10 * 365 * 24 * time.Hour} {
		s := newScene(t)
		secret := s.enrolled(t, subject, now)
		if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
			t.Fatal(err)
		}
		held := s.currentOf(t, subject).LastStep
		earlier := now.Add(-back)
		for n, shown := range []time.Time{earlier.Add(-period), earlier, earlier.Add(period)} {
			s.forget()
			_, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, shown), earlier)
			wantRefused(t, "a code of "+back.String()+" ago", err, totp.ErrInvalidCode)
			s.wantEvents(t, "a code of "+back.String()+" ago", refusedAs(audit.ReasonReplayed))
			if r := s.currentOf(t, subject); r.LastStep != held || r.Failures != n+1 {
				t.Errorf("%v back: step %d with %d failures, want %d with %d", back, r.LastStep, r.Failures, held, n+1)
			}
		}
		next := now.Add(period)
		if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, next), next); err != nil {
			t.Errorf("%v back and forth again: %v", back, err)
		}
	}
}

func TestConfirm_ClocksDisagreeOnExpiry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		at   time.Duration // after the enrolling clock's now
		ok   bool
	}{
		{"a clock that is ahead, just before the expiry", ttl - time.Microsecond, true},
		{"a clock that is ahead, at the expiry", ttl, false},
		{"a clock that is a day ahead", 24 * time.Hour, false},
		{"a clock that is behind", -time.Hour, true},
	} {
		s := newScene(t)
		enrolling := newManager(t, s.cfg)
		e, err := enrolling.Enrol(t.Context(), s.st, subject, account, now)
		if err != nil {
			t.Fatal(err)
		}
		at := now.Add(tc.at)
		if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, at), at); (err == nil) != tc.ok {
			t.Errorf("%s: error = %v, want success %v", tc.name, err, tc.ok)
		}
	}
}

func TestConfirm_ClockBehindTheEnrolment(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	behind := now.Add(-2 * time.Minute)
	if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, behind), behind); err != nil {
		t.Fatal(err)
	}
	if r := s.currentOf(t, subject); !r.ConfirmedAt.Before(r.CreatedAt) {
		t.Fatalf("confirmed at %v, enrolled at %v: the clock was not behind", r.ConfirmedAt, r.CreatedAt)
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now); err != nil {
		t.Errorf("a record confirmed before it was enrolled: %v", err)
	}
}

// Stores keep microseconds. An instant that is finer than what is stored
// compares differently before and after it was written.
func TestNow_TruncatedToMicrosecond(t *testing.T) {
	t.Parallel()
	fine := func(at time.Time) bool { return at.Nanosecond()%1000 != 0 }
	if !fine(now) {
		t.Fatal("now has no remainder; the test proves nothing")
	}
	for _, lifetime := range []time.Duration{ttl, ttl + 789} {
		s := newScene(t, func(c *totp.Config) { c.PendingTTL = lifetime })
		e := s.enroll(t, subject, now)
		confirmed, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
		if err != nil {
			t.Fatal(err)
		}
		next := now.Add(period)
		verified, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, next), next)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.m.Reseal(t.Context(), s.st, subject, now); err != nil {
			t.Fatal(err)
		}
		if err = s.m.Remove(t.Context(), s.st, subject, now); err != nil {
			t.Fatal(err)
		}
		imported, err := s.importSecret(t, e.Secret.Reveal(), 0)
		if err != nil {
			t.Fatal(err)
		}
		for name, at := range map[string]time.Time{"Enrolment.ExpiresAt": e.ExpiresAt, "Verified.At of Confirm": confirmed.At, "Verified.At of Verify": verified.At, "CreatedAt of Import": imported.CreatedAt} {
			if fine(at) {
				t.Errorf("%s has a remainder below the microsecond: %v", name, at)
			}
		}
		calls := s.st.made()
		for i := range calls {
			for _, at := range []time.Time{calls[i].now, calls[i].record.CreatedAt, calls[i].record.ConfirmedAt, calls[i].record.ExpiresAt} {
				if fine(at) {
					t.Errorf("%s was given an instant with a remainder below the microsecond: %v", calls[i].method, at)
				}
			}
		}
	}
}
