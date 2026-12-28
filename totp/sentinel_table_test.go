package totp_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	_ "github.com/meysam81/go-auth/v2/hash"
	_ "github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/keyring"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/oidcrp"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	_ "github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
	_ "github.com/meysam81/go-auth/v2/webauthn"
)

// storeAnswers are what some method of a store may say about a record.
var storeAnswers = []error{store.ErrNotFound, store.ErrDuplicate}

// faultsWith are the errors in which a store can carry sentinel: alone, or together
// with an answer that one of its methods may give.
func faultsWith(sentinel error) []error {
	out := []error{sentinel, fmt.Errorf("a store: %w", sentinel)}
	for _, answer := range storeAnswers {
		if answer != sentinel { //nolint:errorlint // the identity of the sentinel
			out = append(out, errors.Join(answer, sentinel), errors.Join(sentinel, answer), fmt.Errorf("a store: %w", errors.Join(answer, sentinel)))
		}
	}
	return out
}

// requireOutage requires what a caller gets for a store that answered with fault: an
// error that says what the store said and that nobody reads as an answer.
func requireOutage(t testing.TB, what string, err, fault error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fault.Error()) {
		t.Fatalf("%s: error = %v, want one that says %q", what, err, fault)
	}
	for _, s := range append(verdicts.All(), store.ErrNotFound) {
		if errors.Is(err, s) {
			t.Fatalf("%s: error %q matches %q", what, err, s)
		}
	}
}

// The attack: a store, or what it is built on, fails with an error that carries a
// sentinel of any package, and the outage reads as an answer (CWE-755). The table is
// made from the list of all sentinels: a new one is in it without an edit.
func TestStoreError_CarryingAnyOtherSentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for _, sentinel := range verdicts.All() {
		for _, fault := range faultsWith(sentinel) {
			eachStoreCall(t, fault, func(method, what string, s *scene, got any, err error) {
				t.Helper()
				if method == "Insert" && sentinel == store.ErrDuplicate { //nolint:errorlint // the identity of the sentinel
					return // there it means that the subject has a current record
				}
				what = fmt.Sprintf("%s with %q", what, fault)
				requireOutage(t, what, err, fault)
				wantZero(t, what, got)
				s.wantEvents(t, what)
			})
		}
	}
}

// Whether a wrong code at the cap disabled the secret is read back. A read that fails so
// is no "there is no such secret": the answer says that an event may be missing
// (CWE-778).
func TestConfirm_UnknownDisablingIsNotRecordedWhateverTheStoreCarries_CWE755(t *testing.T) {
	t.Parallel()
	for _, sentinel := range verdicts.All() {
		for _, fault := range faultsWith(sentinel) {
			what := fmt.Sprintf("the store answers %q", fault)
			s := newScene(t)
			e := s.enroll(t, subject, now)
			s.overtake(t, &e)
			s.st.fails = func(_ int, method string) error {
				if method == "Current" {
					return fault
				}
				return nil
			}
			got, err := s.m.Confirm(t.Context(), s.st, subject, wrongCode(t, e.Secret, now), now)
			wantZero(t, what, got)
			for _, other := range append(verdicts.All(), store.ErrNotFound) {
				want := other == totp.ErrLocked || other == audit.ErrNotRecorded //nolint:errorlint // the identity of the sentinels
				if errors.Is(err, other) != want {
					t.Fatalf("%s: error = %v matches %v: %v, want totp.ErrLocked and audit.ErrNotRecorded alone", what, err, other, !want)
				}
			}
		}
	}
}
