package totp_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/totp"
)

// CWE-754: after an error of a store its transaction may be over, and a write made then
// stays although the transaction does not. So Reseal makes no call after the first one
// that failed, whether or not that one wrote, and says which secret is left.
func TestReseal_StopsAtTheFirstStoreError(t *testing.T) {
	t.Parallel()
	all := []string{"Pending", "Reseal", "Current", "Reseal"}
	for n, method := range all {
		for _, wrote := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d_%s_wrote_%v", n, method, wrote), func(t *testing.T) {
				t.Parallel()
				r := newRotation(t)
				r.enrolled(t, subject, now)
				r.enroll(t, subject, now)
				before := r.currentOf(t, subject)
				r.forget()
				failing := func(i int, _ string) error {
					if i == n {
						return errStore
					}
					return nil
				}
				if r.st.fails = failing; wrote {
					r.st.fails, r.st.loses = nil, failing
				}

				err := r.phase2.Reseal(t.Context(), r.st, subject, now)
				r.st.fails, r.st.loses = nil, nil
				wantPlain(t, "a store that fails", err)
				if !errors.Is(err, errStore) {
					t.Errorf("error %q does not carry the failure of the store", err)
				}
				if want := strings.Join(all[:n+1], " "); r.st.trace() != want {
					t.Errorf("store calls %q, want %q: none after the one that failed", r.st.trace(), want)
				}
				left := "the current secret was not tried"
				if n >= 2 {
					left = "no pending secret needs an older key"
				}
				if !strings.Contains(err.Error(), left) {
					t.Errorf("error %q does not say that %s", err, left)
				}
				if n < 2 && string(r.currentOf(t, subject).Secret) != string(before.Secret) {
					t.Error("the current secret was rewritten after the store had failed")
				}
				if err := r.phase2.Reseal(t.Context(), r.st, subject, now); err != nil {
					t.Errorf("run again on a store that works: %v", err)
				}
				if p, c := keyID(t, r.pendingOf(t, subject)), keyID(t, r.currentOf(t, subject)); p != "k2" || c != "k2" {
					t.Errorf("after the second run the secrets are sealed under %s and %s, want k2", p, c)
				}
			})
		}
	}
}

// A record that breaks the contract is a fault of the store too: what else it holds is
// not rewritten on its word.
func TestReseal_StopsAtARecordThatBreaksTheContract(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	r.enrolled(t, subject, now)
	r.enroll(t, subject, now)
	r.forget()
	r.st.record = func(_ string, got *totp.Record) { got.Subject = "another" }
	err := r.phase2.Reseal(t.Context(), r.st, subject, now)
	wantPlain(t, "a record of another subject", err)
	if r.st.trace() != "Pending" {
		t.Errorf("store calls %q, want the first read alone", r.st.trace())
	}
}

// A secret that changed meanwhile is no failure of the store, so the other one is still
// done, and the error asks for another run.
func TestReseal_AChangedSecretLeavesTheOtherDone(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	r.enrolled(t, subject, now)
	r.enroll(t, subject, now)
	r.forget()
	answers := 0
	r.st.accept = func(_ string, ok bool) bool { answers++; return ok && answers != 1 }
	err := r.phase2.Reseal(t.Context(), r.st, subject, now)
	wantPlain(t, "a pending secret that changed", err)
	if !strings.Contains(err.Error(), "run Reseal again") {
		t.Errorf("error %q does not ask for another run", err)
	}
	if id := keyID(t, r.currentOf(t, subject)); id != "k2" {
		t.Errorf("the current secret is sealed under %s, want k2", id)
	}
}

// When the pending secret was left for a reason that does not stop Reseal, and the store
// then fails on the current one, the error names both. Whoever read that no pending secret
// needs an older key could take that key out of the ring.
func TestReseal_AStoreErrorKeepsTheReasonThePendingSecretIsLeft(t *testing.T) {
	t.Parallel()
	r := newRotation(t)
	r.enrolled(t, subject, now)
	r.enroll(t, subject, now)
	r.forget()
	r.st.accept = func(string, bool) bool { return false } // the pending secret changed meanwhile
	r.st.fails = func(_ int, method string) error {
		if method == "Current" {
			return errStore
		}
		return nil
	}
	err := r.phase2.Reseal(t.Context(), r.st, subject, now)
	wantPlain(t, "a changed pending secret and a store that then fails", err)
	for _, want := range []string{"the pending secret", "run Reseal again", "the current secret"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "no pending secret needs an older key") {
		t.Errorf("error %q says that no pending secret needs an older key, and one does", err)
	}
}
