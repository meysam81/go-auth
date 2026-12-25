package totp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// guess sends n wrong codes and requires each to be refused with want.
func (s *scene) guess(tb testing.TB, secret keyring.Secret, n int, want error) {
	tb.Helper()
	for range n {
		got, err := s.m.Verify(tb.Context(), s.st, subject, wrongCode(tb, secret, now), now)
		wantRefused(tb, "a wrong code", err, want)
		wantZero(tb, "a wrong code", got)
	}
}

// The attack: try codes until one passes (CWE-307).
func TestVerify_CapBoundary(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	if r := s.currentOf(t, subject); r.State != totp.Enabled || r.Failures != maxFailures-1 {
		t.Fatalf("with one place left the record is in state %d with %d failures", r.State, r.Failures)
	}
	s.guess(t, secret, 1, totp.ErrLocked)
	if r := s.currentOf(t, subject); r.State != totp.Disabled || r.Failures != maxFailures {
		t.Fatalf("with no place left the record is in state %d with %d failures", r.State, r.Failures)
	}
	s.guess(t, secret, 1, totp.ErrLocked)
}

func TestSuccessClearsFailures(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Fatal(err)
	}
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	if r := s.currentOf(t, subject); r.State != totp.Enabled {
		t.Errorf("the record is in state %d, want Enabled", r.State)
	}
}

func TestVerify_LastPlaceCanSucceed(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	s.forget()
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	if err != nil {
		t.Fatal(err)
	}
	r := s.currentOf(t, subject)
	wantFact(t, got, r.ID, now)
	if r.State != totp.Enabled || r.Failures != 0 {
		t.Errorf("the record is in state %d with %d failures, want enabled with none", r.State, r.Failures)
	}
	s.wantEvents(t, "a right code in the last place", audit.TOTPVerified{Subject: subject})
}

func TestDisabledSecretRefusesCorrectCode(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.disable(t, subject)
	before := s.currentOf(t, subject)
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantRefused(t, "a right code of a disabled secret", err, totp.ErrLocked)
	wantZero(t, "a right code of a disabled secret", got)
	if trace := s.st.trace(); trace != "Current" {
		t.Errorf("store calls %q, want the read alone", trace)
	}
	if r := s.currentOf(t, subject); r.Failures != before.Failures || r.LastStep != before.LastStep || r.State != totp.Disabled {
		t.Errorf("the record changed to %+v", r)
	}
}

// The attack: wait for an operator to raise the cap, and go on guessing at a
// secret that was disabled under the old one (CWE-307).
func TestDisabledSecretStaysLockedUnderARaisedCap(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.disable(t, subject)
	raised := s.cfg
	raised.MaxFailures = 100
	got, err := newManager(t, raised).Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantRefused(t, "a right code of a disabled secret under a raised cap", err, totp.ErrLocked)
	wantZero(t, "a right code of a disabled secret under a raised cap", got)
	if trace := s.st.trace(); trace != "Current" {
		t.Errorf("store calls %q, want the read alone", trace)
	}
}

// The attack: disable the second factor by guessing, then sign in with the
// password alone (CWE-308).
func TestDisabledSecretKeepsFloor(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.enrolled(t, subject, now)
	s.disable(t, subject)
	in := totp.FingerprintInputs(s.currentOf(t, subject))
	if !in.Any() {
		t.Fatal("a disabled record is not held")
	}
	floor := stateWith(in).Floor()
	if floor != amr.MultiFactor {
		t.Errorf("floor = %d, want MultiFactor", floor)
	}
	if amr.Standard().Satisfies([]amr.Method{amr.PWD}, floor) {
		t.Error("a password alone reaches the floor")
	}
}

// The attack: sign the owner out by guessing at the code (CWE-645). Failed
// guesses do not show that the secret is known.
func TestDisabledTOTPSessionStillVerifies(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	fact, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	if err != nil {
		t.Fatal(err)
	}
	s.disable(t, subject)
	in := totp.FingerprintInputs(s.currentOf(t, subject))
	if !in.Contains(fact.Proof.ID) {
		t.Error("the disabled record's id is no longer held")
	}
	proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, fact.Proof}
	if !amr.Standard().Backed([]amr.Method{amr.PWD, fact.Method}, proofs, stateWith(in)) {
		t.Error("the session made before is no longer backed")
	}
}

func TestLoweredMaxFailuresLocks(t *testing.T) {
	t.Parallel()
	s := newScene(t, func(c *totp.Config) { c.MaxFailures = 10 })
	secret := s.enrolled(t, subject, now)
	s.guess(t, secret, 7, totp.ErrInvalidCode)
	s.forget()
	lower := s.cfg
	lower.MaxFailures = 5
	_, err := newManager(t, lower).Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantRefused(t, "seven failures under a cap of 5", err, totp.ErrLocked)
	if trace := s.st.trace(); trace != "Current" {
		t.Errorf("store calls %q, want the read alone", trace)
	}
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now); err != nil {
		t.Errorf("seven failures under a cap of 10: %v", err)
	}
}

// The attack: disable the secret with a replayed code sent last, so that nobody
// hears of it (CWE-778).
func TestReplayAsLastAttemptReportsDisabled(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	code := codeAt(t, secret, now)
	if _, err := s.m.Verify(t.Context(), s.st, subject, code, now); err != nil {
		t.Fatal(err)
	}
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	s.forget()
	_, err := s.m.Verify(t.Context(), s.st, subject, code, now)
	wantRefused(t, "a replayed code in the last place", err, totp.ErrInvalidCode)
	s.wantEvents(t, "a replayed code in the last place", refusedAs(audit.ReasonReplayed), disabledEvent)
	if r := s.currentOf(t, subject); r.State != totp.Disabled {
		t.Errorf("the record is in state %d, want Disabled", r.State)
	}
}

// CWE-778: an outage after the count must not hide that the count disabled.
func TestVerify_AdvanceErrorAtTheCapReportsDisabled(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.guess(t, secret, maxFailures-1, totp.ErrInvalidCode)
	s.forget()
	s.st.fails = failAt("AdvanceStep")
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantPlain(t, "a failing AdvanceStep in the last place", err)
	wantZero(t, "a failing AdvanceStep in the last place", got)
	if !errors.Is(err, errStore) {
		t.Errorf("error = %v, want the store's", err)
	}
	s.wantEvents(t, "a failing AdvanceStep in the last place", disabledEvent)
}

// overtake lets another Confirm promote the pending record e after the next one
// has read it, and leaves one place on the record that is then current.
func (s *scene) overtake(tb testing.TB, e *totp.Enrolment) {
	tb.Helper()
	wrong := wrongCode(tb, e.Secret, now)
	s.st.before = func(_ int, method string) {
		if method != "CountAttempt" {
			return
		}
		if _, err := s.m.Confirm(tb.Context(), s.st.MemoryStore, subject, codeAt(tb, e.Secret, now), now); err != nil {
			tb.Error(err)
		}
		s.guessPast(tb, wrong, maxFailures-1)
		s.log.forget()
	}
}

// guessPast sends n wrong codes past the probe.
func (s *scene) guessPast(tb testing.TB, wrong string, n int) {
	tb.Helper()
	for range n {
		_, err := s.m.Verify(tb.Context(), s.st.MemoryStore, subject, wrong, now)
		if !errors.Is(err, totp.ErrInvalidCode) {
			tb.Errorf("a wrong code: %v", err)
		}
	}
}

// The attack: disable the secret with a late confirmation, so that nobody hears
// of it (CWE-778). A Confirm that another one overtakes counts on the record that
// is current by then.
func TestConfirm_DisablingThePromotedRecordIsLogged(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		right bool
		fails func(int, string) error
		want  error
		wants []audit.Event
	}{
		"a wrong code":              {false, nil, totp.ErrLocked, []audit.Event{refusedAs(audit.ReasonUnknown), disabledEvent}},
		"a right code":              {true, nil, totp.ErrInvalidCode, []audit.Event{refusedAs(audit.ReasonUnknown), disabledEvent}},
		"a right code, Enable down": {true, failAt("Enable"), errStore, []audit.Event{disabledEvent}},
	} {
		s := newScene(t)
		e := s.enroll(t, subject, now)
		s.overtake(t, &e)
		s.st.fails = tc.fails
		code := wrongCode(t, e.Secret, now)
		if tc.right {
			code = codeAt(t, e.Secret, now)
		}
		got, err := s.m.Confirm(t.Context(), s.st, subject, code, now)
		if !errors.Is(err, tc.want) || errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("%s: error = %v, want %v", name, err, tc.want)
		}
		wantZero(t, name, got)
		if r := s.currentOf(t, subject); r.ID != e.ID || r.State != totp.Disabled {
			t.Fatalf("%s: the record is in state %d, want the promoted one disabled", name, r.State)
		}
		s.wantEvents(t, name, tc.wants...)
	}
}

// A pending record out of places disables nothing, whatever is current.
func TestConfirm_LastPlaceOfAPendingRecordLogsNoDisabling(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(s *scene, e *totp.Enrolment){
		"beside a disabled record": func(*scene, *totp.Enrolment) {},
		"promoted after the count": func(s *scene, e *totp.Enrolment) {
			s.st.after = func(_ int, method string) {
				if method != "CountAttempt" {
					return
				}
				r := s.pendingOf(t, subject)
				if ok, err := s.st.MemoryStore.Enable(t.Context(), subject, e.ID, r.Secret, 1, now); !ok || err != nil {
					t.Errorf("Enable = (%v, %v)", ok, err)
				}
			}
		},
	} {
		s := newScene(t)
		s.enrolled(t, subject, now)
		s.disable(t, subject)
		e := s.enroll(t, subject, now)
		s.failed(t, subject, true, maxFailures-1)
		s.forget()
		prepare(s, &e)
		_, err := s.m.Confirm(t.Context(), s.st, subject, wrongCode(t, e.Secret, now), now)
		wantRefused(t, name, err, totp.ErrLocked)
		s.wantEvents(t, name, refusedAs(audit.ReasonUnknown))
	}
}

// CWE-778: whether a late confirmation disabled the secret is read back. When
// that read fails, the answer says that an event may be missing.
func TestConfirm_UnknownDisablingIsNotRecorded(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	s.overtake(t, &e)
	s.st.fails = func(_ int, method string) error {
		if method == "Current" {
			return errors.Join(errStore, totp.ErrInvalidCode)
		}
		return nil
	}
	got, err := s.m.Confirm(t.Context(), s.st, subject, wrongCode(t, e.Secret, now), now)
	if !errors.Is(err, totp.ErrLocked) || !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, errStore) {
		t.Errorf("error = %v, want totp.ErrLocked and audit.ErrNotRecorded alone", err)
	}
	wantZero(t, "a wrong code", got)
	s.wantEvents(t, "a wrong code", refusedAs(audit.ReasonUnknown))
}

// The attack: the same, with a right code that Enable then fails to store
// (CWE-778). The answer keeps the store's error and says an event may be missing.
func TestConfirm_EnableFaultWithUnknownDisablingIsNotRecorded(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	s.overtake(t, &e)
	s.st.fails = func(_ int, method string) error {
		if method == "Enable" || method == "Current" {
			return errStore
		}
		return nil
	}
	got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
	if !errors.Is(err, errStore) || !errors.Is(err, audit.ErrNotRecorded) ||
		errors.Is(err, totp.ErrInvalidCode) || errors.Is(err, totp.ErrLocked) {
		t.Errorf("error = %v, want the store's and audit.ErrNotRecorded alone", err)
	}
	wantZero(t, "a right code", got)
}

// hangUp ends the request once its attempt is counted, and answers a read of a
// request that ended with the error of its context.
type hangUp struct {
	*probeStore
	cancel context.CancelFunc
}

func (s hangUp) CountAttempt(ctx context.Context, subject, id string, limit int, at time.Time) (failures int, counted bool, err error) {
	defer s.cancel()
	return s.probeStore.CountAttempt(ctx, subject, id, limit, at)
}

func (s hangUp) Current(ctx context.Context, subject string) (totp.Record, error) {
	if err := ctx.Err(); err != nil {
		return totp.Record{}, err
	}
	return s.probeStore.Current(ctx, subject)
}

// The attack: send the late confirmation and hang up (CWE-778).
func TestConfirm_HangingUpHidesNoDisabling(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	s.overtake(t, &e)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := s.m.Confirm(ctx, hangUp{s.st, cancel}, subject, wrongCode(t, e.Secret, now), now)
	wantRefused(t, "a wrong code", err, totp.ErrLocked)
	s.wantEvents(t, "a wrong code", refusedAs(audit.ReasonUnknown), disabledEvent)
}

// The attack: many guesses at once, compared before they are counted (CWE-307).
// An attempt that found no place is refused although its code is right.
func TestVerify_UncountedAttemptIsRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	s.st.count = func(int, bool) (int, bool) { return 0, false }
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantRefused(t, "a right code that was not counted", err, totp.ErrInvalidCode)
	wantZero(t, "a right code that was not counted", got)
	if trace := s.st.trace(); trace != "Current CountAttempt" {
		t.Errorf("store calls %q, want no AdvanceStep", trace)
	}
}

// A typing slip that cannot be a guess costs the owner no place.
func TestVerify_MalformedCodeIsNotCounted(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.enrolled(t, subject, now)
	for range 100 {
		_, err := s.m.Verify(t.Context(), s.st, subject, "12345", now)
		wantRefused(t, "five digits", err, totp.ErrInvalidCode)
	}
	if trace := s.st.trace(); trace != "" {
		t.Errorf("store calls %q, want none", trace)
	}
	if r := s.currentOf(t, subject); r.State != totp.Enabled || r.Failures != 0 {
		t.Errorf("the record is in state %d with %d failures", r.State, r.Failures)
	}
}
