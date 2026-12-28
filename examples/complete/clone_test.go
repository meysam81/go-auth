package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
)

// cloned makes the next signature of a passkey carry a counter that the store has seen.
func (k *key) cloned() { k.auth.SetSignCount(0) }

func TestCloneMark_RaisesEpochOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	k := a.keys[0]
	b := w.browser()
	a.signInWithKey(b, k).want(http.StatusOK)
	before := a.user().Epoch
	for i := range 2 {
		k.cloned()
		a.signInWithKey(w.browser(), k).refused(http.StatusUnauthorized, "passkey")
		if got := a.user().Epoch; got != before+1 {
			t.Fatalf("after answer %d of the copy the epoch rose by %d, want 1", i+1, got-before)
		}
	}
	if sent := titles(w.mails()); len(sent) != 1 || sent[0] != noticeClone.Title {
		t.Errorf("the owner was sent %q, want one message", sent)
	}
	if b.signedIn() {
		t.Error("a session goes on after its passkey was taken for a copy")
	}
	if !a.holdings().secondFactor() || a.holdings().usableKey() {
		t.Error("the marked passkey proves, or lowers what a sign-in needs")
	}
}

func TestFinishInRolledBackTx_CloneMarkPersists(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, w *world, a *account, epoch uint64) {
		t.Helper()
		h := a.holdings()
		if h.keys[0].CloneSuspectedAt.IsZero() {
			t.Fatal("the mark is lost: the copy signs in next time")
		}
		if h.user.Epoch != epoch+1 {
			t.Errorf("the epoch rose by %d, want 1", h.user.Epoch-epoch)
		}
		if sent := titles(w.mails()); len(sent) != 1 || sent[0] != noticeClone.Title {
			t.Errorf("the owner was sent %q, want one message", sent)
		}
	}
	t.Run("the commit fails", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account(withPasskey)
		a.keys[0].cloned()
		epoch := a.user().Epoch
		marked, failed := false, false
		w.w.on(func(s *step) error {
			switch {
			case s.phase == ended && s.inTx && s.text == "UPDATE goauth_webauthn_credentials SET clone_suspected_at = ? WHERE subject = ? AND credential_id = ?":
				marked = true
			case s.phase == starting && s.text == "COMMIT" && marked && !failed:
				failed = true
				return errInjected
			}
			return nil
		})
		a.signInWithKey(w.browser(), a.keys[0]).refused(http.StatusUnauthorized, "passkey")
		if !failed {
			t.Fatal("no commit failed")
		}
		check(t, w, a, epoch)
	})
	t.Run("the client hangs up", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account(withPasskey)
		a.keys[0].cloned()
		epoch := a.user().Epoch
		b := w.browser()
		g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
		signed := a.keys[0].assert(t, g.Options)
		ctx, hangUp := context.WithCancel(t.Context())
		b.dead = ctx
		w.before("UPDATE goauth_flows SET used_at", hangUp)
		b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: signed})
		check(t, w, a, epoch)
		if n := w.events(audit.KindPasskeyCloneSuspected); n != 1 {
			t.Errorf("%d events of a copy, want 1", n)
		}
	})
}
