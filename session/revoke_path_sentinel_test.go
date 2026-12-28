package session_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/session"
)

// The revoke that follows a failed re-key, and the one that follows a failed second
// reading, are store calls that no successful call makes, so a table built from the
// calls of a successful run never reaches them. Every sentinel goes into their errors.
func TestStoreError_OfTheRevokeAfterAFailureIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for _, sentinel := range verdicts.All() {
		for _, fault := range faultsWith(sentinel) {
			for _, failing := range []struct {
				method string
				call   int
			}{{"Rekey", 1}, {admit, 2}} {
				eachRekey(t, func(w *world, why, family string, run func() (session.Issued, error)) {
					why = fmt.Sprintf("%s: %s fails and Revoke answers %q", why, failing.method, fault)
					w.tape.fail(failing.method, failing.call, before).err = errors.New("lost")
					w.tape.fail("Revoke", 1, before).err = fault
					got, err := run()
					requireZero(w, why, got)
					requireOutage(w, why, err, fault)
				})
			}
		}
	}
}
