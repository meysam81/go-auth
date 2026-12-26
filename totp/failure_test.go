package totp_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

// ceremony is a call of a Manager that succeeds on a store that works.
type ceremony struct {
	name    string
	prepare func(tb testing.TB, s *scene) (run func() (any, error))
	calls   string
}

func ceremonies() []ceremony {
	return []ceremony{
		{"Enrol", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			return func() (any, error) { return s.m.Enrol(tb.Context(), s.st, subject, account, now) }
		}, "PutPending"},
		{"Confirm", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			code := codeAt(tb, s.enroll(tb, subject, now).Secret, now)
			return func() (any, error) { return s.m.Confirm(tb.Context(), s.st, subject, code, now) }
		}, "Pending CountAttempt Enable"},
		{"Verify", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			code := codeAt(tb, s.enrolled(tb, subject, now), now)
			return func() (any, error) { return s.m.Verify(tb.Context(), s.st, subject, code, now) }
		}, "Current CountAttempt AdvanceStep"},
		{"Remove", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			s.enrolled(tb, subject, now)
			return func() (any, error) { return nil, s.m.Remove(tb.Context(), s.st, subject, now) }
		}, "Delete"},
		{"Reseal", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			s.enrolled(tb, subject, now)
			s.enroll(tb, subject, now)
			return func() (any, error) { return nil, s.m.Reseal(tb.Context(), s.st, subject, now) }
		}, "Pending Reseal Current Reseal"},
		{"Import", func(tb testing.TB, s *scene) func() (any, error) {
			tb.Helper()
			input := keyring.NewSecret(inBase32(random(tb, 20)))
			return func() (any, error) { return s.m.Import(tb.Context(), s.st, subject, input, 0, now) }
		}, "Insert"},
	}
}

// eachStoreCall runs every ceremony once for each store call it makes, on a
// fresh scene whose store answers that call with fault, before or after it
// wrote.
func eachStoreCall(t *testing.T, fault error, check func(method, what string, s *scene, got any, err error)) {
	t.Helper()
	for _, c := range ceremonies() {
		s := newScene(t)
		run := c.prepare(t, s)
		s.forget()
		if _, err := run(); err != nil || s.st.trace() != c.calls {
			t.Fatalf("%s without a fault: store calls %q, want %q (%v)", c.name, s.st.trace(), c.calls, err)
		}
		for i, method := range strings.Fields(c.calls) {
			for _, wrote := range []bool{false, true} {
				s := newScene(t)
				run := c.prepare(t, s)
				s.forget()
				answer := func(n int, _ string) error {
					if n == i {
						return fault
					}
					return nil
				}
				if wrote {
					s.st.loses = answer
				} else {
					s.st.fails = answer
				}
				got, err := run()
				check(method, fmt.Sprintf("%s: %s fails, after it wrote: %v", c.name, method, wrote), s, got, err)
			}
		}
	}
}

// The attack: overload the database and be let in, or handed a secret, by the
// error path (CWE-636).
func TestStoreFailure_GrantsNothing(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, errStore, func(_, what string, s *scene, got any, err error) {
		t.Helper()
		wantPlain(t, what, err)
		wantZero(t, what, got)
		if !errors.Is(err, errStore) {
			t.Errorf("%s: error = %v, want one that wraps the store's", what, err)
		}
		s.wantEvents(t, what)
	})
}

// The attack: an outage read as "this account has no authenticator" lets a
// password alone sign in (CWE-636).
func TestStoreFailure_IsNeverNotEnrolled(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"Current", "Pending"} {
		for _, beside := range []bool{false, true} { // a good record beside the error
			s := newScene(t)
			var secret keyring.Secret
			if method == "Pending" {
				secret = s.enroll(t, subject, now).Secret
			} else {
				secret = s.enrolled(t, subject, now)
			}
			s.forget()
			if beside {
				s.st.loses = failAt(method)
			} else {
				s.st.fails = failAt(method)
			}
			call := s.m.Verify
			if method == "Pending" {
				call = s.m.Confirm
			}
			got, err := call(t.Context(), s.st, subject, codeAt(t, secret, now), now)
			what := fmt.Sprintf("an outage of %s, a record beside it: %v", method, beside)
			s.wantFault(t, what, got, err)
			if !errors.Is(err, errStore) {
				t.Errorf("%s: error = %v, want the store's", what, err)
			}
		}
	}
}

func TestStoreFailure_NotFoundOutOfPlace(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, store.ErrNotFound, func(method, what string, s *scene, got any, err error) {
		t.Helper()
		if method == "Current" || method == "Pending" {
			return // there it means that there is no record
		}
		wantPlain(t, what, err)
		wantZero(t, what, got)
		s.wantEvents(t, what)
	})
	for _, sentinel := range []error{totp.ErrInvalidCode, totp.ErrLocked, store.ErrDuplicate, keyring.ErrOpen} {
		for _, fault := range []error{sentinel, fmt.Errorf("a store built on another store: %w", sentinel)} {
			eachStoreCall(t, fault, func(method, what string, s *scene, got any, err error) {
				t.Helper()
				if method == "Insert" && errors.Is(sentinel, store.ErrDuplicate) {
					return // there it means that the subject has a current record
				}
				wantPlain(t, what, err)
				if errors.Is(err, sentinel) || !strings.Contains(err.Error(), fault.Error()) {
					t.Errorf("%s: error = %v, want one that says %q and does not match it", what, err, fault)
				}
				wantZero(t, what, got)
				s.wantEvents(t, what)
			})
		}
	}
}

// The attack: commit on audit.ErrNotRecorded, because a removal that matches it
// stands, while the store removed nothing and the secret still signs in
// (CWE-755). A store that keeps a journal of its own may answer with that very
// error, from any of its methods.
func TestStoreFailure_IsNeverAnUnrecordedEvent(t *testing.T) {
	t.Parallel()
	eachStoreCall(t, fmt.Errorf("the journal: %w", audit.ErrNotRecorded), func(_, what string, s *scene, got any, err error) {
		t.Helper()
		wantPlain(t, what, err)
		if !strings.Contains(err.Error(), "the journal") {
			t.Errorf("%s: error = %v, want one that says what the store said", what, err)
		}
		wantZero(t, what, got)
		s.wantEvents(t, what)
	})
}

// Each rule for a stored record, broken alone. A store that answers with such a
// record is broken, and no code can be judged against it.
func TestStoreFault_MalformedRecord(t *testing.T) {
	t.Parallel()
	both := []string{"Current", "Pending"}
	// resealed changes a record and seals its secret for what it then is, as the
	// genuine record of another subject would be.
	resealed := func(edit func(r *totp.Record)) func(*scene, *totp.Record) {
		return func(s *scene, r *totp.Record) {
			state := min(r.State, totp.Enabled)
			raw, err := s.cfg.Ring.Open("totp.secret", keyring.Frame([]byte(r.Subject), []byte(r.ID), []byte{byte(state)}), r.Secret)
			if err != nil {
				t.Fatal(err)
			}
			edit(r)
			r.Secret = sealFor(t, s.cfg.Ring, r, state, raw)
		}
	}
	for _, tc := range []struct {
		name  string
		slots []string
		edit  func(s *scene, r *totp.Record)
	}{
		{"another subject", both, func(_ *scene, r *totp.Record) { r.Subject = "account-2" }},
		{"another subject, and its own secret", both, resealed(func(r *totp.Record) { r.Subject = "account-2" })},
		{"no id, and a secret sealed for none", both, resealed(func(r *totp.Record) { r.ID = "" })},
		{"no subject", both, func(_ *scene, r *totp.Record) { r.Subject = "" }},
		{"no id", both, func(_ *scene, r *totp.Record) { r.ID = "" }},
		{"another id", both, func(_ *scene, r *totp.Record) { r.ID += "x" }},
		{"no secret", both, func(_ *scene, r *totp.Record) { r.Secret = nil }},
		{"no secret in a disabled record", both[:1], func(_ *scene, r *totp.Record) { r.Secret, r.State, r.Failures = nil, totp.Disabled, maxFailures }},
		{"no secret and no attempt left", both, func(_ *scene, r *totp.Record) { r.Secret, r.Failures = nil, maxFailures }},
		{"a truncated secret", both, func(_ *scene, r *totp.Record) { r.Secret = r.Secret[:len(r.Secret)-1] }},
		{"an unset state", both, func(_ *scene, r *totp.Record) { r.State = totp.StateUnset }},
		{"state 9", both, func(_ *scene, r *totp.Record) { r.State = 9 }},
		{"a pending record as the current one", both[:1], func(_ *scene, r *totp.Record) { r.State = totp.Pending }},
		{"an enabled record as the pending one", both[1:], func(_ *scene, r *totp.Record) { r.State = totp.Enabled }},
		{"a disabled record as the pending one", both[1:], func(_ *scene, r *totp.Record) { r.State = totp.Disabled }},
		{"negative failures", both, func(_ *scene, r *totp.Record) { r.Failures = -1 }},
		{"no enrolment time", both, func(_ *scene, r *totp.Record) { r.CreatedAt = time.Time{} }},
		{"no confirmation time", both[:1], func(_ *scene, r *totp.Record) { r.ConfirmedAt = time.Time{} }},
		{"no expiry", both[1:], func(_ *scene, r *totp.Record) { r.ExpiresAt = time.Time{} }},
		{"an expiry that is now", both[1:], func(_ *scene, r *totp.Record) { r.ExpiresAt = now.Truncate(time.Microsecond) }},
		{"a secret of 15 bytes", both, func(s *scene, r *totp.Record) { r.Secret = sealFor(t, s.cfg.Ring, r, r.State, make([]byte, 15)) }},
		{"a secret of 65 bytes", both, func(s *scene, r *totp.Record) { r.Secret = sealFor(t, s.cfg.Ring, r, r.State, make([]byte, 65)) }},
	} {
		for _, slot := range tc.slots {
			s := newScene(t)
			call, prepare := s.m.Verify, func() keyring.Secret { return s.enrolled(t, subject, now) }
			if slot == "Pending" {
				call, prepare = s.m.Confirm, func() keyring.Secret { return s.enroll(t, subject, now).Secret }
			}
			code := codeAt(t, prepare(), now)
			s.forget()
			s.st.record = func(_ string, r *totp.Record) { tc.edit(s, r) }
			got, err := call(t.Context(), s.st, subject, code, now)
			s.wantFault(t, tc.name+" from "+slot, got, err)
			if err := s.m.Reseal(t.Context(), onlySlot{s.st, slot}, subject, now); err == nil {
				t.Errorf("Reseal of a record with %s from %s answered nil", tc.name, slot)
			}
		}
	}
	for _, failures := range []int{0, -1, maxFailures + 1} {
		for _, c := range ceremonies()[1:3] {
			s := newScene(t)
			run := c.prepare(t, s)
			s.forget()
			s.st.count = func(int, bool) (int, bool) { return failures, true }
			got, err := run()
			what := fmt.Sprintf("%s with an attempt counted as number %d", c.name, failures)
			wantPlain(t, what, err)
			wantZero(t, what, got)
			s.wantEvents(t, what)
		}
	}
	for _, failures := range []int{1, maxFailures} {
		s := newScene(t)
		run := ceremonies()[2].prepare(t, s)
		s.st.count = func(int, bool) (int, bool) { return failures, true }
		if _, err := run(); err != nil {
			t.Errorf("an attempt counted as number %d: %v", failures, err)
		}
	}
}

// onlySlot hides one slot of a store.
type onlySlot struct {
	*probeStore
	slot string
}

func (s onlySlot) Pending(ctx context.Context, who string, at time.Time) (totp.Record, error) {
	if s.slot != "Pending" {
		return totp.Record{}, store.ErrNotFound
	}
	return s.probeStore.Pending(ctx, who, at)
}

func (s onlySlot) Current(ctx context.Context, who string) (totp.Record, error) {
	if s.slot != "Current" {
		return totp.Record{}, store.ErrNotFound
	}
	return s.probeStore.Current(ctx, who)
}
