package hash_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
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

// The attack: a blocklist fails with an error that carries a sentinel of any package,
// and the outage reads as a refused password, or worse (CWE-755). A list has no answer
// of its own in an error. The table is made from the list of all sentinels: a new one is
// in it without an edit.
func TestStoreError_CarryingAnyOtherSentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for _, sentinel := range verdicts.All() {
		for _, fault := range faultsWith(sentinel) {
			for _, blocked := range []bool{false, true} {
				p := cheapPolicy(t, func(c *hash.Config) {
					c.Blocklist = listFunc(func(context.Context, []byte, []string) (bool, error) { return blocked, fault })
				})
				np := proposed("a fine password", 8)
				what := fmt.Sprintf("the list answers %v beside %q", blocked, fault)
				encoded, err := p.Hash(t.Context(), np)
				requireOutage(t, what+", Hash", err, fault)
				if encoded != "" {
					t.Errorf("%s: Hash = %q beside the error", what, encoded)
				}
				requireOutage(t, what+", Check", p.Check(t.Context(), np), fault)
			}
		}
	}
}
