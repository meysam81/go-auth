package webauthn_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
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
	_ "github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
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
	for _, tc := range storeFaults() {
		for _, kind := range tc.kinds {
			t.Run(tc.method+"/"+name(kind), func(t *testing.T) {
				t.Parallel()
				for _, sentinel := range verdicts.All() {
					if tc.method == "Insert" && sentinel == store.ErrDuplicate { //nolint:errorlint // the identity of the sentinel
						continue // there it is the answer that the credential id is held
					}
					for _, fault := range faultsWith(sentinel) {
						r, run := tc.ready(t, kind)
						tc.fault(r, fault)
						r.h.log.reset()
						err := run(t)
						requireOutage(t, fmt.Sprintf("the store answers %q", fault), err, fault)
						if _, ok := errors.AsType[*webauthn.CloneSuspectedError](err); ok {
							t.Errorf("%q: the error names a suspicion that nobody had", fault)
						}
						// A registration logs its event before it inserts.
						if tc.method != "Insert" {
							r.h.log.requireEvents(t)
						}
					}
				}
			})
		}
	}
}
