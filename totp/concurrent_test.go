package totp_test

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/totp"
)

// meet returns a hook that holds the callers of one store method until n of them
// have come, so that a race is forced and not hoped for. No result depends on
// the limit: a test whose callers did not meet within it fails.
func meet(t *testing.T, method string, n int32) func(int, string) {
	t.Helper()
	var come atomic.Int32
	all := make(chan struct{})
	return func(_ int, m string) {
		if m != method {
			return
		}
		if come.Add(1) == n {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(time.Minute):
			t.Errorf("%d of %d callers of %s met: the race was not run", come.Load(), n, method)
		}
	}
}

// atOnce makes n calls at the same moment and returns their facts and errors.
func atOnce(n int, call func(i int) (totp.Verified, error)) ([]totp.Verified, []error) {
	facts, errs := make([]totp.Verified, n), make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			facts[i], errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	return facts, errs
}

// tally counts the events with a reason and the ones without.
func (s *scene) tally(kind audit.Kind, why audit.Reason) int {
	n := 0
	for _, e := range s.log.logged() {
		refused, isRefusal := e.(audit.TOTPRefused)
		if e.Kind() == kind && (!isRefusal || refused.Reason == why) {
			n++
		}
	}
	return n
}

// The attack: send one code in many requests at once (CWE-367).
func TestConcurrentSameCodeOneWinner(t *testing.T) {
	t.Parallel()
	const callers = 32
	s := newScene(t, func(c *totp.Config) { c.MaxFailures = 100 })
	code := codeAt(t, s.enrolled(t, subject, now), now)
	s.st.after = meet(t, "CountAttempt", callers)
	facts, errs := atOnce(callers, func(int) (totp.Verified, error) {
		return s.m.Verify(t.Context(), s.st, subject, code, now)
	})
	won := 0
	for i, err := range errs {
		if err == nil {
			won++
			wantFact(t, facts[i], s.currentOf(t, subject).ID, now)
			continue
		}
		wantRefused(t, "a caller that lost", err, totp.ErrInvalidCode)
		wantZero(t, "a caller that lost", facts[i])
	}
	if replayed := s.tally(audit.KindTOTPRefused, audit.ReasonReplayed); won != 1 || replayed != callers-1 {
		t.Errorf("%d facts and %d replays from %d callers with one code, want 1 and %d", won, replayed, callers, callers-1)
	}

	// The same with the second request inside the first, between count and accept.
	s = newScene(t)
	code = codeAt(t, s.enrolled(t, subject, now), now)
	var got [2]error
	inside := false
	s.st.after = func(_ int, m string) {
		if m == "CountAttempt" && !inside {
			inside = true
			_, got[1] = s.m.Verify(t.Context(), s.st, subject, code, now)
		}
	}
	_, got[0] = s.m.Verify(t.Context(), s.st, subject, code, now)
	if !inside {
		t.Fatal("the second request did not run inside the first")
	}
	mutant.OneWinner(t, "Verify inside a Verify", got[:], totp.ErrInvalidCode)
}

func TestConcurrentConfirmOneWinner(t *testing.T) {
	t.Parallel()
	const callers = 32
	s := newScene(t, func(c *totp.Config) { c.MaxFailures = 100 })
	e := s.enroll(t, subject, now)
	code := codeAt(t, e.Secret, now)
	s.st.after = meet(t, "CountAttempt", callers)
	_, errs := atOnce(callers, func(int) (totp.Verified, error) {
		return s.m.Confirm(t.Context(), s.st, subject, code, now)
	})
	mutant.OneWinner(t, "32 concurrent calls of Confirm", errs, totp.ErrInvalidCode)
	if r := s.currentOf(t, subject); r.ID != e.ID || r.State != totp.Enabled || r.LastStep != stepOf(now) {
		t.Errorf("record = %+v, want the enrolment enabled", r)
	}
	if n := s.tally(audit.KindTOTPConfirmed, audit.NoReason); n != 1 {
		t.Errorf("%d events totp_confirmed, want 1", n)
	}
}

// The attack: send more guesses at once than there are places (CWE-307). It holds
// what is counted and answered. That nothing is compared before it is counted is
// TestVerify_CallOrder and TestVerify_UncountedAttemptIsRefused.
func TestConcurrentGuessesStopAtCap(t *testing.T) {
	t.Parallel()
	const callers = 64
	s := newScene(t)
	wrong := wrongCode(t, s.enrolled(t, subject, now), now)
	s.st.after = meet(t, "Current", callers)
	var counted atomic.Int32
	s.st.count = func(n int, ok bool) (int, bool) {
		if ok {
			counted.Add(1)
		}
		return n, ok
	}
	_, errs := atOnce(callers, func(int) (totp.Verified, error) {
		return s.m.Verify(t.Context(), s.st, subject, wrong, now)
	})
	locked := 0
	for _, err := range errs {
		if errors.Is(err, totp.ErrLocked) {
			locked++
			continue
		}
		wantRefused(t, "a wrong code", err, totp.ErrInvalidCode)
	}
	disabledEvents := s.tally(audit.KindTOTPDisabled, audit.NoReason)
	if counted.Load() != maxFailures || locked != 1 || disabledEvents != 1 {
		t.Errorf("%d guesses at once: %d counted, %d answers ErrLocked, %d events totp_disabled; want %d, 1 and 1", callers, counted.Load(), locked, disabledEvents, maxFailures)
	}
	if r := s.currentOf(t, subject); r.State != totp.Disabled || r.Failures != maxFailures {
		t.Errorf("the record is in state %d with %d failures", r.State, r.Failures)
	}
}

// Someone guesses while the owner signs in. The owner's attempt had its place.
func TestVerify_SuccessCountedBeforeTheLastPlace(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	var once sync.Once
	s.st.after = func(_ int, m string) {
		if m != "CountAttempt" {
			return
		}
		once.Do(func() {
			for range maxFailures - 1 {
				if _, err := s.m.Verify(t.Context(), s.st.MemoryStore, subject, wrongCode(t, secret, now), now); err == nil {
					t.Error("a wrong code was accepted")
				}
			}
			if r := s.currentOf(t, subject); r.State != totp.Disabled {
				t.Errorf("the guesses left the record in state %d, want Disabled", r.State)
			}
		})
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Fatalf("a right code counted before the last place was taken: %v", err)
	}
	if r := s.currentOf(t, subject); r.State != totp.Enabled || r.Failures != 0 {
		t.Errorf("the record is in state %d with %d failures, want enabled with none", r.State, r.Failures)
	}
}

func TestManager_ConcurrentUse(t *testing.T) {
	t.Parallel()
	const callers = 16
	s := newScene(t)
	_, errs := atOnce(callers, func(i int) (totp.Verified, error) {
		who := "account-" + string(rune('a'+i))
		e, err := s.m.Enrol(t.Context(), s.st, who, account, now)
		if err != nil {
			return totp.Verified{}, err
		}
		code, err := codeOf(e, now)
		if err != nil {
			return totp.Verified{}, err
		}
		if _, err = s.m.Confirm(t.Context(), s.st, who, code, now); err != nil {
			return totp.Verified{}, err
		}
		err = s.m.Reseal(t.Context(), s.st, who, now)
		if err != nil {
			return totp.Verified{}, err
		}
		next, err := codeOf(e, now.Add(period))
		if err != nil {
			return totp.Verified{}, err
		}
		if _, err = s.m.Verify(t.Context(), s.st, who, next, now); err != nil {
			return totp.Verified{}, err
		}
		err = s.m.Remove(t.Context(), s.st, who, now)
		if err != nil {
			return totp.Verified{}, err
		}
		_, err = s.m.Import(t.Context(), s.st, who, e.Secret, 0, now)
		return totp.Verified{}, err
	})
	if i := slices.IndexFunc(errs, func(err error) bool { return err != nil }); i >= 0 {
		t.Errorf("caller %d: %v", i, errs[i])
	}
}
