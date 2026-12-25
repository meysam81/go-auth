package session_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

func TestRefusedError_MatchesOnlyErrRefused(t *testing.T) {
	t.Parallel()
	err := fmt.Errorf("sign in: %w", &session.RefusedError{Code: "blocked", Reason: audit.ReasonNotAdmitted})
	requireOnly(t, "a refusal", err, session.ErrRefused)
	for _, other := range []error{store.ErrNotFound, keyring.ErrOpen, context.Canceled, errors.New("session: refused")} {
		if errors.Is(err, other) {
			t.Errorf("a refusal matches %v", other)
		}
	}
	var refused *session.RefusedError
	if !errors.As(err, &refused) || refused.Code != "blocked" || refused.Reason != audit.ReasonNotAdmitted {
		t.Errorf("errors.As = %+v", refused)
	}
	if got, want := refused.Error(), `session: refused: not_admitted (code "blocked")`; got != want {
		t.Errorf("text %q, want %q", got, want)
	}
	if got, want := (&session.RefusedError{Reason: audit.ReasonUnknown}).Error(), "session: refused: unknown"; got != want {
		t.Errorf("text %q, want %q", got, want)
	}
}

// The attack: a store or a callback fails with an error that carries a sentinel
// of this package, and the caller signs the user out, or worse, for an outage
// (CWE-755).
func TestInfra_CauseNeverMatchesASentinel(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.mint()
	fail := func(cause error) error {
		w.tape.reset()
		w.tape.err = cause
		w.tape.fail(read, 1, before)
		_, err := w.verify(i.Token, base)
		return err
	}
	for _, cause := range []error{
		session.ErrInvalidSession, session.ErrRefused, session.ErrRetry, session.ErrConflict, session.ErrPurged, audit.ErrNotRecorded,
		&session.RefusedError{Reason: audit.ReasonNotAdmitted},
	} {
		err := fail(fmt.Errorf("reader: %w", cause))
		requireInfra(t, cause.Error(), err)
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, store.ErrNotFound, errInjected} {
		err := fail(fmt.Errorf("reader: %w", cause))
		requireInfra(t, cause.Error(), err)
		if !errors.Is(err, cause) {
			t.Errorf("%v is no longer reachable in %q", cause, err)
		}
	}
	if n := len(w.log.take()); n != 0 {
		t.Errorf("%d events recorded for failures of the reader", n)
	}
}
