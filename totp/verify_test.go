package totp_test

import (
	"bytes"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/totp"
)

// wantFact checks a fact field for field.
func wantFact(tb testing.TB, got totp.Verified, id string, at time.Time) {
	tb.Helper()
	if got.Subject != subject || got.Method != amr.OTP || got.Proof.Kind != amr.TOTPInput || string(got.Proof.ID) != id || !got.At.Equal(at.Truncate(time.Microsecond)) {
		tb.Fatalf("fact = %+v, want %s by otp with record %q at %v", got, subject, id, at)
	}
}

func refusedAs(why audit.Reason) audit.Event {
	return audit.TOTPRefused{Subject: subject, Reason: why}
}

var disabledEvent audit.Event = audit.TOTPDisabled{Subject: subject, Reason: audit.ReasonTooManyFailures}

func (s *scene) wantEvents(tb testing.TB, what string, want ...audit.Event) {
	tb.Helper()
	if got := s.log.logged(); !slices.Equal(got, want) {
		tb.Fatalf("%s: events %+v, want %+v", what, got, want)
	}
}

// opensAs checks that r holds the secret, sealed for that state and no other.
func (s *scene) opensAs(tb testing.TB, r *totp.Record, state totp.State, secret keyring.Secret) {
	tb.Helper()
	for _, as := range []totp.State{totp.Pending, totp.Enabled} {
		raw, err := s.cfg.Ring.Open("totp.secret", keyring.Frame([]byte(r.Subject), []byte(r.ID), []byte{byte(as)}), r.Secret)
		if opened := err == nil && bytes.Equal(raw, unbase32(secret.Reveal())); opened != (as == state) {
			tb.Fatalf("the record opens as state %d: %v, want %v (%v)", as, opened, as == state, err)
		}
	}
}

// disable spends the places of the subject's current record.
func (s *scene) disable(tb testing.TB, subject string) {
	tb.Helper()
	r := s.currentOf(tb, subject)
	for range maxFailures {
		if _, _, err := s.st.MemoryStore.CountAttempt(tb.Context(), subject, r.ID, maxFailures, now); err != nil {
			tb.Fatal(err)
		}
	}
	if r = s.currentOf(tb, subject); r.State != totp.Disabled {
		tb.Fatalf("the record is in state %d, want Disabled", r.State)
	}
}

// outcome is one answer of Verify or Confirm at now, with the store calls and
// the events that belong to it.
type outcome struct {
	name    string
	confirm bool
	prepare func(tb testing.TB, s *scene) (code string)
	want    error // nil for a fact, errStore for the store's own error
	calls   string
	events  []audit.Event
}

func (o *outcome) run(tb testing.TB, s *scene, code string) (totp.Verified, error) {
	tb.Helper()
	if o.confirm {
		return s.m.Confirm(tb.Context(), s.st, subject, code, now)
	}
	return s.m.Verify(tb.Context(), s.st, subject, code, now)
}

type storeError struct{}

func (storeError) Error() string { return "the store is down" }

var errStore error = storeError{}

// failAt makes every call of one store method fail.
func failAt(method string) func(int, string) error {
	return func(_ int, m string) error {
		if m == method {
			return errStore
		}
		return nil
	}
}

func outcomes() []outcome {
	enrolled := func(edit func(tb testing.TB, s *scene)) func(testing.TB, *scene) string {
		return func(tb testing.TB, s *scene) string {
			tb.Helper()
			secret := s.enrolled(tb, subject, now)
			edit(tb, s)
			return codeAt(tb, secret, now)
		}
	}
	pending := func(edit func(tb testing.TB, s *scene)) func(testing.TB, *scene) string {
		return func(tb testing.TB, s *scene) string {
			tb.Helper()
			e := s.enroll(tb, subject, now)
			s.forget()
			edit(tb, s)
			return codeAt(tb, e.Secret, now)
		}
	}
	wrong := func(failures int, isPending bool) func(testing.TB, *scene) string {
		return func(tb testing.TB, s *scene) string {
			tb.Helper()
			var secret keyring.Secret
			if isPending {
				secret = s.enroll(tb, subject, now).Secret
				s.forget()
			} else {
				secret = s.enrolled(tb, subject, now)
			}
			s.failed(tb, subject, isPending, failures)
			return wrongCode(tb, secret, now)
		}
	}
	replayed := func(failures int) func(testing.TB, *scene) string {
		return func(tb testing.TB, s *scene) string {
			tb.Helper()
			code := codeAt(tb, s.enrolled(tb, subject, now), now)
			if _, err := s.m.Verify(tb.Context(), s.st, subject, code, now); err != nil {
				tb.Fatal(err)
			}
			s.forget()
			s.failed(tb, subject, false, failures)
			return code
		}
	}
	nothing := func(testing.TB, *scene) {}
	uncounted := func(_ testing.TB, s *scene) { s.st.count = func(int, bool) (int, bool) { return 0, false } }
	malformed := func(testing.TB, *scene) string { return "12345" }
	bare := func(testing.TB, *scene) string { return "123456" }
	one := func(e audit.Event) []audit.Event { return []audit.Event{e} }
	const lastPlace = maxFailures - 1
	return []outcome{
		{"Verify: malformed", false, malformed, totp.ErrInvalidCode, "", one(refusedAs(audit.ReasonMalformed))},
		{"Verify: no record", false, bare, totp.ErrInvalidCode, "Current", one(refusedAs(audit.ReasonUnknown))},
		{"Verify: a pending record only", false, pending(nothing), totp.ErrInvalidCode, "Current", one(refusedAs(audit.ReasonUnknown))},
		{"Verify: disabled", false, enrolled(func(tb testing.TB, s *scene) { s.disable(tb, subject) }), totp.ErrLocked, "Current", one(refusedAs(audit.ReasonLocked))},
		{"Verify: at the cap", false, enrolled(func(tb testing.TB, s *scene) { s.failed(tb, subject, false, maxFailures) }), totp.ErrLocked, "Current", one(refusedAs(audit.ReasonLocked))},
		{"Verify: not counted", false, enrolled(uncounted), totp.ErrInvalidCode, "Current CountAttempt", one(refusedAs(audit.ReasonUnknown))},
		{"Verify: wrong", false, wrong(0, false), totp.ErrInvalidCode, "Current CountAttempt", one(refusedAs(audit.ReasonUnknown))},
		{"Verify: wrong, the last place", false, wrong(lastPlace, false), totp.ErrLocked, "Current CountAttempt", []audit.Event{refusedAs(audit.ReasonUnknown), disabledEvent}},
		{"Verify: replayed", false, replayed(0), totp.ErrInvalidCode, "Current CountAttempt AdvanceStep", one(refusedAs(audit.ReasonReplayed))},
		{"Verify: replayed, the last place", false, replayed(lastPlace), totp.ErrInvalidCode, "Current CountAttempt AdvanceStep", []audit.Event{refusedAs(audit.ReasonReplayed), disabledEvent}},
		{"Verify: AdvanceStep fails", false, enrolled(func(_ testing.TB, s *scene) { s.st.fails = failAt("AdvanceStep") }), errStore, "Current CountAttempt AdvanceStep", nil},
		{"Verify: AdvanceStep fails, the last place", false, enrolled(func(tb testing.TB, s *scene) {
			s.failed(tb, subject, false, lastPlace)
			s.st.fails = failAt("AdvanceStep")
		}), errStore, "Current CountAttempt AdvanceStep", one(disabledEvent)},
		{"Verify: accepted", false, enrolled(nothing), nil, "Current CountAttempt AdvanceStep", one(audit.TOTPVerified{Subject: subject})},
		{"Verify: accepted, the last place", false, enrolled(func(tb testing.TB, s *scene) { s.failed(tb, subject, false, lastPlace) }), nil, "Current CountAttempt AdvanceStep", one(audit.TOTPVerified{Subject: subject})},

		{"Confirm: malformed", true, malformed, totp.ErrInvalidCode, "", one(refusedAs(audit.ReasonMalformed))},
		{"Confirm: no record", true, bare, totp.ErrInvalidCode, "Pending", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: an enabled record only", true, enrolled(nothing), totp.ErrInvalidCode, "Pending", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: expired", true, func(tb testing.TB, s *scene) string {
			tb.Helper()
			e := s.enroll(tb, subject, now.Add(-ttl))
			s.forget()
			return codeAt(tb, e.Secret, now)
		}, totp.ErrInvalidCode, "Pending", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: at the cap", true, pending(func(tb testing.TB, s *scene) { s.failed(tb, subject, true, maxFailures) }), totp.ErrLocked, "Pending", one(refusedAs(audit.ReasonLocked))},
		{"Confirm: not counted", true, pending(uncounted), totp.ErrInvalidCode, "Pending CountAttempt", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: wrong", true, wrong(0, true), totp.ErrInvalidCode, "Pending CountAttempt", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: wrong, the last place", true, wrong(lastPlace, true), totp.ErrLocked, "Pending CountAttempt Current", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: Enable answers false", true, pending(func(_ testing.TB, s *scene) {
			s.st.accept = func(string, bool) bool { return false }
		}), totp.ErrInvalidCode, "Pending CountAttempt Enable", one(refusedAs(audit.ReasonUnknown))},
		{"Confirm: Enable fails, the last place", true, pending(func(tb testing.TB, s *scene) {
			s.failed(tb, subject, true, lastPlace)
			s.st.fails = failAt("Enable")
		}), errStore, "Pending CountAttempt Enable Current", nil},
		{"Confirm: accepted", true, pending(nothing), nil, "Pending CountAttempt Enable", one(audit.TOTPConfirmed{Subject: subject})},
	}
}

func TestVerify_FactIsExact(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	if err != nil {
		t.Fatal(err)
	}
	r := s.currentOf(t, subject)
	wantFact(t, got, r.ID, now)
	proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, got.Proof}
	if !amr.Standard().Backed([]amr.Method{amr.PWD, got.Method}, proofs, stateWith(totp.FingerprintInputs(r))) {
		t.Error("the fact does not back a session of the state its record answers")
	}
}

// The order is the contract: a count that comes after the comparison is a free
// guess for whoever aborts the request, and a malformed code is no guess.
func TestVerify_CallOrder(t *testing.T) {
	t.Parallel()
	for _, o := range outcomes() {
		s := newScene(t)
		code := o.prepare(t, s)
		if _, err := o.run(t, s, code); (err == nil) != (o.want == nil) {
			t.Errorf("%s: error = %v, want %v", o.name, err, o.want)
		}
		if got := s.st.trace(); got != o.calls {
			t.Errorf("%s: store calls %q, want %q", o.name, got, o.calls)
		}
	}
}

func TestVerify_Window(t *testing.T) {
	t.Parallel()
	for offset, ok := range map[int]bool{-3: false, -2: false, -1: true, 0: true, 1: true, 2: false, 3: false} {
		s := newScene(t)
		secret := s.enrolled(t, subject, now.Add(-3*period))
		shown := now.Add(time.Duration(offset) * period)
		got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, shown), now)
		if ok {
			if err != nil {
				t.Errorf("the code %d steps away: %v", offset, err)
			} else if last := s.currentOf(t, subject).LastStep; last != stepOf(shown) {
				t.Errorf("the code %d steps away stored step %d, want %d", offset, last, stepOf(shown))
			}
			continue
		}
		wantRefused(t, "a code outside the window", err, totp.ErrInvalidCode)
		wantZero(t, "a code outside the window", got)
		s.wantEvents(t, "a code outside the window", refusedAs(audit.ReasonUnknown))
	}
}

// The attack (F-08): use a code again while its window is open (CWE-294).
func TestCodeAcceptedOnce(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	code := codeAt(t, s.enrolled(t, subject, now), now)
	if _, err := s.m.Verify(t.Context(), s.st, subject, code, now); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now, now.Add(period)} {
		s.forget()
		got, err := s.m.Verify(t.Context(), s.st, subject, code, at)
		wantRefused(t, "the code again", err, totp.ErrInvalidCode)
		wantZero(t, "the code again", got)
		s.wantEvents(t, "the code again", refusedAs(audit.ReasonReplayed))
	}
	s.forget()
	_, err := s.m.Verify(t.Context(), s.st, subject, code, now.Add(2*period))
	wantRefused(t, "the code two steps later", err, totp.ErrInvalidCode)
	s.wantEvents(t, "the code two steps later", refusedAs(audit.ReasonUnknown))
}

// The attack (F-31): send the accepted code again with a space in it, past a
// guard that remembers strings.
func TestRespacedCodeIsAReplay(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	code := codeAt(t, s.enrolled(t, subject, now), now)
	if _, err := s.m.Verify(t.Context(), s.st, subject, code, now); err != nil {
		t.Fatal(err)
	}
	for _, space := range []string{" ", "\u00a0", "\u200b"} {
		s.forget()
		_, err := s.m.Verify(t.Context(), s.st, subject, code[:3]+space+code[3:], now)
		wantRefused(t, "the respaced code", err, totp.ErrInvalidCode)
		s.wantEvents(t, "the respaced code", refusedAs(audit.ReasonReplayed))
	}
}

func TestVerify_OlderStepIsRefused(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	secret := s.enrolled(t, subject, now)
	if _, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now.Add(period)), now); err != nil {
		t.Fatal(err)
	}
	s.forget()
	_, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	wantRefused(t, "the code of the step before the accepted one", err, totp.ErrInvalidCode)
	s.wantEvents(t, "the code of the step before the accepted one", refusedAs(audit.ReasonReplayed))
}

// Two steps of one window can share a code. A guard that retires the lower one
// accepts the same digits again (CWE-294).
func TestEpochAndHighestStep(t *testing.T) {
	t.Parallel()
	key := labelKey("totp test secret")
	step := func(n uint64) time.Time { return time.Unix(int64(n)*30+7, 0) }
	for _, pair := range []struct{ now, lower, higher uint64 }{
		{231848, 231848, 231849},
		{370029, 370028, 370030},
	} {
		code := totp.HOTP(key, pair.lower, 6)
		if other := totp.HOTP(key, pair.higher, 6); code != other {
			t.Fatalf("steps %d and %d have the codes %s and %s; the label proves nothing", pair.lower, pair.higher, code, other)
		}
		s := newScene(t)
		s.install(t, subject, key, 0)
		if _, err := s.m.Verify(t.Context(), s.st, subject, code, step(pair.now)); err != nil {
			t.Fatal(err)
		}
		if last := s.currentOf(t, subject).LastStep; last != pair.higher {
			t.Errorf("the record holds step %d, want the higher one, %d", last, pair.higher)
		}
		s.forget()
		_, err := s.m.Verify(t.Context(), s.st, subject, code, step(pair.higher))
		wantRefused(t, "the same digits in the higher step", err, totp.ErrInvalidCode)
		s.wantEvents(t, "the same digits in the higher step", refusedAs(audit.ReasonReplayed))
	}

	// Around the epoch no step wraps: the one before step 0 is not 2^64-1.
	epoch := time.Unix(0, 0)
	codes := map[string]string{"0": totp.HOTP(key, 0, 6), "1": totp.HOTP(key, 1, 6), "2^64-1": totp.HOTP(key, math.MaxUint64, 6)}
	if codes["0"] == codes["1"] || codes["0"] == codes["2^64-1"] || codes["1"] == codes["2^64-1"] {
		t.Fatal("two of the codes are the same; the label proves nothing")
	}
	for _, tc := range []struct {
		at      time.Time
		reasons map[string]audit.Reason // NoReason is accepted
	}{
		{epoch, map[string]audit.Reason{"0": audit.ReasonReplayed, "1": audit.NoReason, "2^64-1": audit.ReasonUnknown}},
		{epoch.Add(10 * time.Second), map[string]audit.Reason{"0": audit.ReasonReplayed, "1": audit.NoReason, "2^64-1": audit.ReasonUnknown}},
		{epoch.Add(30*time.Second - time.Microsecond), map[string]audit.Reason{"0": audit.ReasonReplayed, "1": audit.NoReason, "2^64-1": audit.ReasonUnknown}},
		{epoch.Add(-time.Microsecond), map[string]audit.Reason{"0": audit.ReasonUnknown, "1": audit.ReasonUnknown, "2^64-1": audit.ReasonUnknown}},
		{time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), map[string]audit.Reason{"0": audit.ReasonUnknown, "1": audit.ReasonUnknown, "2^64-1": audit.ReasonUnknown}},
	} {
		if seconds := tc.at.Unix(); seconds < 0 { // what the seconds are when they wrap
			codes["wrapped"], tc.reasons["wrapped"] = totp.HOTP(key, uint64(seconds)/30, 6), audit.ReasonUnknown
		}
		for name, reason := range tc.reasons {
			s := newScene(t)
			s.install(t, subject, key, 0)
			got, err := s.m.Verify(t.Context(), s.st, subject, codes[name], tc.at)
			if reason == audit.NoReason {
				if err != nil || s.currentOf(t, subject).LastStep != 1 {
					t.Errorf("the code of step %s at %v: %v", name, tc.at, err)
				}
				continue
			}
			wantRefused(t, "the code of step "+name+" at "+tc.at.String(), err, totp.ErrInvalidCode)
			wantZero(t, "the code of step "+name, got)
			s.wantEvents(t, "the code of step "+name+" at "+tc.at.String(), refusedAs(reason))
		}
	}
}

// wantFault checks that a record nobody's code can judge is a fault: nothing
// was counted and nothing logged.
func (s *scene) wantFault(tb testing.TB, what string, got totp.Verified, err error) {
	tb.Helper()
	wantPlain(tb, what, err)
	wantZero(tb, what, got)
	s.wantEvents(tb, what)
	if trace := s.st.trace(); trace != "Current" && trace != "Pending" {
		tb.Fatalf("%s: store calls %q, want the read alone", what, trace)
	}
}

// The attack (F-33): with write access to the table, copy a row whose secret
// you know to another account, or to another record (CWE-345).
func TestSecretCopiedToAnotherSubjectDoesNotOpen(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	mine := s.enrolled(t, "attacker", now)
	stolen := s.currentOf(t, "attacker")

	copied := stolen
	copied.Subject = subject
	s.replace(t, copied)
	got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, mine, now), now)
	s.wantFault(t, "a row copied to another subject", got, err)

	s.enrolled(t, subject, now)
	mixed := s.currentOf(t, subject)
	mixed.Secret = stolen.Secret
	s.replace(t, mixed)
	got, err = s.m.Verify(t.Context(), s.st, subject, codeAt(t, mine, now), now)
	s.wantFault(t, "a secret copied under another record's id", got, err)

	first := s.enrolled(t, subject, now)
	older := s.currentOf(t, subject)
	s.enrolled(t, subject, now)
	newer := s.currentOf(t, subject)
	newer.Secret = older.Secret
	s.replace(t, newer)
	got, err = s.m.Verify(t.Context(), s.st, subject, codeAt(t, first, now), now)
	s.wantFault(t, "an older secret of the same subject", got, err)
}

// The attack (F-33): turn a pending secret into an enabled one by editing the
// state, which is outside the sealed value.
func TestPendingSealDoesNotOpenAsEnabled(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	e := s.enroll(t, subject, now)
	r := s.pendingOf(t, subject)
	for _, state := range []totp.State{totp.Enabled, totp.Disabled} {
		s.forget()
		promoted := r
		promoted.State, promoted.ConfirmedAt, promoted.ExpiresAt = state, now, time.Time{}
		s.replace(t, promoted)
		got, err := s.m.Verify(t.Context(), s.st, subject, codeAt(t, e.Secret, now), now)
		if state == totp.Disabled { // refused before it is opened
			wantRefused(t, "a pending secret as a disabled one", err, totp.ErrLocked)
			continue
		}
		s.wantFault(t, "a pending secret as an enabled one", got, err)
	}

	secret := s.enrolled(t, subject, now)
	back := s.currentOf(t, subject)
	back.State, back.ConfirmedAt, back.ExpiresAt = totp.Pending, time.Time{}, now.Add(ttl)
	s.replace(t, back)
	got, err := s.m.Confirm(t.Context(), s.st, subject, codeAt(t, secret, now), now)
	s.wantFault(t, "an enabled secret as a pending one", got, err)
}
