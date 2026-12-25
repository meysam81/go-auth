package webauthn_test

import (
	"errors"
	"testing"

	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// inTx runs fn as a transaction over alice's credentials would: when fn returns an
// error, they are again what they were.
func (h *harness) inTx(t *testing.T, fn func() error) error {
	t.Helper()
	before := h.list(t, alice)
	err := fn()
	if err == nil {
		return nil
	}
	after := h.list(t, alice)
	for i := range after {
		h.creds.Delete(alice.ID, after[i].ID)
	}
	for i := range before {
		if insertErr := h.creds.Insert(t.Context(), before[i]); insertErr != nil {
			t.Fatal(insertErr)
		}
	}
	return err
}

// A Finish that finds a clone has written the mark and returns an error. A
// transaction that rolls back on that error forgets the clone, which then signs in
// again. It commits, or writes the mark again; the flow stays spent in any case.
func TestFinishInRolledBackTx_CloneMarkPersists(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		commits bool // the transaction commits on ErrCloneSuspected
		again   bool // it rolls back, and the mark is written again after it
	}{
		{name: "committed", commits: true},
		{name: "rolled back and marked again", again: true},
		{name: "rolled back"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := regressing(t, webauthn.KindPasskey)
			// finishInTx is what an application does with every sign-in.
			finishInTx := func(counter uint32) error {
				t.Helper()
				r.a.SetSignCount(counter)
				r.begin(t)
				r.answer(t)
				taken := store.TakeFirst(t.Context(), r.h.flows, r.begun.FlowID, webauthn.KindPasskey, r.h.clock.Now())
				var clone error
				err := r.h.inTx(t, func() error {
					_, err := r.h.rp.FinishPasskey(t.Context(), taken, r.h.creds, r.h.creds, r.expect, r.response)
					if tc.commits && errors.Is(err, webauthn.ErrCloneSuspected) {
						clone = err
						return nil
					}
					return err
				})
				return errors.Join(err, clone)
			}

			err := finishInTx(5)
			requireCloneSuspected(t, err, alice, r.a.CredentialID(), true)
			var suspected *webauthn.CloneSuspectedError
			if tc.again && errors.As(err, &suspected) && suspected.New {
				if err = r.h.creds.MarkCloneSuspected(t.Context(), suspected.Subject, suspected.CredentialID, r.h.clock.Now()); err != nil {
					t.Fatal(err)
				}
			}
			requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials) // the flow is spent

			err = finishInTx(50) // the clone comes back, with a higher counter
			if !tc.commits && !tc.again {
				if err != nil {
					t.Fatalf("err = %v; want a sign-in, which is why the mark must outlive the transaction", err)
				}
				return
			}
			requireCloneSuspected(t, err, alice, r.a.CredentialID(), false)
			if r.h.only(t, alice).CloneSuspectedAt.IsZero() {
				t.Error("the mark is gone")
			}
		})
	}
}
