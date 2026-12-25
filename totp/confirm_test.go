package totp_test

import (
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/totp"
)

// The attack (F-07): a secret that was never proved locks its owner out, or
// lets the person who planted it pass as having a second factor.
func TestPendingSecretIsNotAFactor(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
	wantRefused(t, "Verify with a code of a pending secret", err, totp.ErrInvalidCode)
	wantZero(t, "Verify with a code of a pending secret", got)
	r := s.pendingOf(t, subject)
	if r.Failures != 0 {
		t.Errorf("Verify counted %d failures on the pending record", r.Failures)
	}
	if in := totp.FingerprintInputs(r); !in.Answered() || in.Any() {
		t.Error("the pending record is held")
	}
}

func TestConfirm_Enables(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	at := now.Add(time.Minute)
	got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, at), at)
	if err != nil {
		t.Fatal(err)
	}
	wantFact(t, got, e.ID, at)
	r := s.currentOf(t, subject)
	truncated := at.Truncate(time.Microsecond)
	if r.ID != e.ID || r.State != totp.Enabled || r.LastStep != stepOf(at) || r.Failures != 0 || !r.ConfirmedAt.Equal(truncated) || !r.ExpiresAt.IsZero() {
		t.Errorf("record = %+v, want %s enabled at step %d, confirmed at %v", r, e.ID, stepOf(at), truncated)
	}
	s.opensAs(t, &r, totp.Enabled, e.Secret)
	if _, err := s.st.MemoryStore.Pending(t.Context(), subject, now); err == nil {
		t.Error("the pending record is still there")
	}
}

// The attack: see the code that confirms an enrolment and sign in with it (RFC
// 6238 section 5.2: a code is accepted once).
func TestConfirmingCodeCannotSignIn(t *testing.T) {
	t.Parallel()
	for offset := -1; offset <= 1; offset++ {
		s := newScene(t)
		e := s.enroll(t, subject, now)
		shown := now.Add(time.Duration(offset) * period)
		code := codeAt(t, e.Secret, shown)
		if _, err := s.m.Confirm(t.Context(), s.st, subject, code, now); err != nil {
			t.Fatalf("a code %d steps away: %v", offset, err)
		}
		s.forget()
		_, err := s.m.Verify(t.Context(), s.st, subject, code, now)
		wantRefused(t, "the confirming code", err, totp.ErrInvalidCode)
		s.wantEvents(t, "the confirming code", refusedAs("replayed"))
		next := shown.Add(period)
		if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, next), next); err != nil {
			t.Errorf("the code after the confirming one, %d steps away: %v", offset, err)
		}
	}
}

// The attack: two tabs enroll, and the code of the first enables a secret the
// second has replaced (CWE-367).
func TestReEnrolBetweenReadAndEnableLosesConfirm(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"CountAttempt", "Enable"} {
		s := newScene(t)
		current := s.enrolled(t, subject, now)
		held := s.currentOf(t, subject)
		first := s.enroll(t, subject, now)
		var second totp.Enrolment
		s.st.before = func(_ int, method string) {
			if method == at {
				var err error
				if second, err = s.m.Enrol(t.Context(), s.st.MemoryStore, subject, account, now); err != nil {
					t.Error(err)
				}
			}
		}
		got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, first.Secret, now), now)
		wantRefused(t, "an enrolment before "+at, err, totp.ErrInvalidCode)
		wantZero(t, "an enrolment before "+at, got)
		s.st.before = nil
		if r := s.currentOf(t, subject); r.ID != held.ID || r.LastStep != held.LastStep {
			t.Errorf("an enrolment before %s: the current record changed", at)
		}
		if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, current, now), now); err != nil {
			t.Errorf("an enrolment before %s: the current secret: %v", at, err)
		}
		if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, second.Secret, now), now); err != nil {
			t.Errorf("an enrolment before %s: the new pending secret: %v", at, err)
		}
	}
}

// CWE-613.
func TestExpiredPendingAtInstant(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		offset time.Duration
		ok     bool
	}{
		"one microsecond before": {-time.Microsecond, true},
		"at":                     {0, false},
		"one microsecond after":  {time.Microsecond, false},
	} {
		s := newScene(t)
		e := s.enroll(t, subject, now)
		at := e.ExpiresAt.Add(tc.offset)
		got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, at), at)
		if tc.ok {
			if err != nil {
				t.Errorf("%s the expiry: %v", name, err)
			}
			continue
		}
		wantRefused(t, name+" the expiry", err, totp.ErrInvalidCode)
		wantZero(t, name+" the expiry", got)
		if n := s.pendingOf(t, subject).Failures; n != 0 {
			t.Errorf("%s the expiry: %d failures were counted", name, n)
		}
	}
}

// The attack: start an enrolment on a stolen session and fail it, to switch off
// the owner's authenticator (CWE-645).
func TestPendingFailuresNeverDisableCurrent(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	current := s.enrolled(t, subject, now)
	e := s.enroll(t, subject, now)
	for n := 1; n <= maxFailures; n++ {
		want := totp.ErrInvalidCode
		if n == maxFailures {
			want = totp.ErrLocked
		}
		_, err := s.m.Confirm(t.Context(), s.st, subject, wrongCode(t, e.Secret, now), now)
		wantRefused(t, "a wrong code", err, want)
	}
	_, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
	wantRefused(t, "a right code with no place left", err, totp.ErrLocked)
	for _, event := range s.log.logged() {
		if event.Kind() == "totp_disabled" {
			t.Error("a pending record logged totp_disabled")
		}
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, current, now), now); err != nil {
		t.Errorf("the current secret: %v", err)
	}
	again := s.enroll(t, subject, now)
	if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, again.Secret, now), now); err != nil {
		t.Errorf("a new enrolment: %v", err)
	}
}

func TestReEnrolAfterDisable(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.enrolled(t, subject, now)
	s.disable(t, subject)
	old := s.currentOf(t, subject)
	e := s.enroll(t, subject, now)
	if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now); err != nil {
		t.Fatal(err)
	}
	if r := s.currentOf(t, subject); r.State != totp.Enabled || r.Failures != 0 || r.ID == old.ID || r.ID != e.ID {
		t.Errorf("record = %+v, want the new one enabled without failures", r)
	}
}

// A session minted on the old authenticator must not outlive its replacement.
func TestFingerprintInputs_ReEnrolledIDIsNew(t *testing.T) {
	t.Parallel()
	for name, disabled := range map[string]bool{"an enabled secret": false, "a disabled secret": true} {
		s := newScene(t)
		secret := s.enrolled(t, subject, now)
		fact, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
		if err != nil {
			t.Fatal(err)
		}
		if disabled {
			s.disable(t, subject)
		}
		if !totp.FingerprintInputs(s.currentOf(t, subject)).Contains(fact.Proof.ID) {
			t.Fatalf("%s: the proof is not held before the new enrolment", name)
		}
		e := s.enroll(t, subject, now)
		if _, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now); err != nil {
			t.Fatal(err)
		}
		in := totp.FingerprintInputs(s.currentOf(t, subject))
		if in.Contains(fact.Proof.ID) || !in.Contains([]byte(e.ID)) {
			t.Errorf("%s: after enrolling over it the held ids are %q", name, in.IDs())
		}
		if amr.Standard().Backed([]amr.Method{fact.Method}, []amr.Proof{fact.Proof}, stateWith(in)) {
			t.Errorf("%s: the proof of the replaced secret still backs a session", name)
		}
	}
}
