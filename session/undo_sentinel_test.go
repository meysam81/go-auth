package session_test

import (
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// The attack: a store whose error carries a sentinel of the package turns its
// own failure into a verdict (CWE-755). The revoke that undoes a new family is a
// store call too.
func TestStoreError_OfAFailedUndoIsNoVerdict_CWE755(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{
		session.ErrInvalidSession, session.ErrRefused, session.ErrRetry,
		session.ErrConflict, session.ErrPurged, audit.ErrNotRecorded,
		store.ErrDuplicate, keyring.ErrOpen,
	} {
		w := newWorld(t)
		w.admit.answer = refusedAt(2, session.Admission{})
		w.tape.err = fmt.Errorf("a store built on another one: %w", cause)
		w.tape.fail("Revoke", 1, before)
		got, err := w.tryMint(w.signIn(), base)
		requireZero(t, cause.Error(), got)
		requireInfra(t, cause.Error(), err)
	}
}
