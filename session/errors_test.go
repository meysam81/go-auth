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
		store.ErrDuplicate, keyring.ErrOpen,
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

// The same for each method of a store, from every method of the Manager that is
// no ceremony; those are failed call by call in the tests of a fault.
func TestStoreError_CarryingASentinelIsNoVerdict_CWE755(t *testing.T) {
	t.Parallel()
	for method, run := range map[string]func(w *world, i session.Issued) error{
		"List": func(w *world, _ session.Issued) error {
			got, err := w.m.List(w.ctx, w.st, w.subject, base)
			if err != nil && got != nil {
				w.Errorf("%d sessions beside the error", len(got))
			}
			return err
		},
		"EraseSuccessors": func(w *world, _ session.Issued) error { _, err := w.m.Sweep(w.ctx, w.st, base); return err },
		"SetAttrs": func(w *world, i session.Issued) error {
			return w.m.SetAttrs(w.ctx, w.st, i.Session, session.Attrs{Data: []byte("x"), Rev: i.Session.Attrs.Rev}, base)
		},
		"Touch":  func(w *world, i session.Issued) error { _, err := w.verify(i.Token, exact.Add(visit)); return err },
		"Lookup": func(w *world, i session.Issued) error { return w.end(i.Token, base) },
		"Get":    func(w *world, i session.Issued) error { _, err := w.verifyFamily(i.Session.Family, base); return err },
		"Revoke": func(w *world, i session.Issued) error {
			return w.m.Revoke(w.ctx, w.st, w.subject, i.Session.Family, base)
		},
		"RevokeSubject": func(w *world, _ session.Issued) error {
			_, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base)
			return err
		},
		"Purge": func(w *world, _ session.Issued) error { return w.m.Purge(w.ctx, w.st, w.subject, base) },
	} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			for _, cause := range []error{
				session.ErrInvalidSession, session.ErrRefused, session.ErrRetry, session.ErrConflict, session.ErrPurged, audit.ErrNotRecorded,
				store.ErrDuplicate, keyring.ErrOpen,
				&session.RefusedError{Reason: audit.ReasonNotAdmitted},
			} {
				for _, carried := range []error{cause, fmt.Errorf("store: %w", cause)} {
					w := newWorld(t)
					i := w.mint()
					w.forget()
					w.tape.err = carried
					f := w.tape.fail(method, 1, before)
					err := run(w, i)
					if !f.fired {
						t.Fatalf("%s was not called", method)
					}
					requireInfra(t, carried.Error(), err)
					if n := len(w.log.take()); n != 0 {
						t.Errorf("%q: %d events", carried, n)
					}
				}
			}
		})
	}
}
