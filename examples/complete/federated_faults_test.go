package main

import (
	"errors"
	"net/http"
	"testing"
)

// Whether a name is known could not be read: the command fails with that error. Only the one
// statement that reads it fails, so no later statement answers in its place.
func TestStandIn_FailedNameReadIsNoSuccess(t *testing.T) {
	t.Parallel()
	w, _ := federated(t)
	defer w.fail("+ (SELECT count(*) FROM links", errInjected)()
	if err := w.standIn("former", "off"); !errors.Is(err, errInjected) {
		t.Errorf("a failed read answers %v", err)
	}
}

// The mailed proof is spent in the transaction that writes the opening. A fault in that write
// leaves the proof good, and no opening.
func TestLink_ProofKeptWhenTheOpeningIsNotWritten(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
	mailed, action := w.mailed("factor")
	in := mailboxBody{Link: mailed, Action: action}
	undo := w.fail("INSERT INTO opened", errInjected)
	b.post("/account/mailbox", in).refused(http.StatusInternalServerError, "fault")
	undo()
	b.post("/account/mailbox", in).want(http.StatusOK)
}
