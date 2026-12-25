package session_test

import (
	"bytes"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

// linkedWithTOTP is a subject who may sign in through a provider and holds a
// second factor.
func linkedWithTOTP(t *testing.T, edits ...func(*session.Config)) *world {
	t.Helper()
	w := newWorld(t, edits...)
	w.creds.change(w.subject, func(s *amr.CredentialState) { holdLink(s); holdTOTP(s) })
	return w
}

func TestMint_WaiverNeedsFederatedMethod(t *testing.T) {
	t.Parallel()
	w := linkedWithTOTP(t)
	w.admit.answer = admitWith(waiver)
	w.refusedMint("a waiver beside a password", w.signIn(), audit.ReasonFactorRequired)
	i := w.mint(twoFactor)
	if i.Session.FederatedStandIn {
		t.Error("a waiver without a Federated method is on the record")
	}
}

func TestMint_FederatedMethodAloneDoesNotWaive(t *testing.T) {
	t.Parallel()
	w := linkedWithTOTP(t)
	w.refusedMint("a Federated method without the waiver", w.signIn(federated), audit.ReasonFactorRequired)
	w.admit.answer = admitWith(waiver)
	got, err := w.tryMint(w.signIn(federated), base)
	if err != nil {
		t.Fatalf("with the waiver: %v", err)
	}
	infos, err := w.m.List(w.ctx, w.st, w.subject, base)
	if err != nil || len(infos) != 1 {
		t.Fatalf("List = %d families, %v", len(infos), err)
	}
	if !got.Session.FederatedStandIn || !w.record(got.Session.Family).FederatedStandIn || !infos[0].FederatedStandIn {
		t.Error("the waiver is not on the record, the session and the list")
	}
}

// standIn mints a session under the waiver and leaves the account check to say
// it still holds.
func (w *world) standIn() session.Issued {
	w.Helper()
	w.admit.answer = admitWith(waiver)
	return w.mint(federated)
}

// The attack: the owner of a connection turns the stand-in off and revokes the
// sessions; a hand-off decided at the callback is redeemed a moment later
// (CWE-367).
func TestFederated_StandInWithdrawnBetweenCallbackAndRedeem(t *testing.T) {
	t.Parallel()
	// setting is the provider's; the application turns it off, then revokes.
	type app struct{ allowed bool }
	withdraw := func(w *world, a *app) {
		a.allowed = false
		if _, err := w.st.mem.RevokeSubject(w.ctx, w.subject, "", exact); err != nil {
			t.Error(err)
		}
	}
	honest := func(a *app) func(int, session.AdmitRequest) (session.Admission, error) {
		return func(int, session.AdmitRequest) (session.Admission, error) {
			return session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: a.allowed}, nil
		}
	}
	active := func(w *world) int {
		infos, err := w.quiet().List(w.ctx, w.st.mem, w.subject, base)
		if err != nil {
			t.Fatal(err)
		}
		return len(infos)
	}
	t.Run("BeforeTheMint", func(t *testing.T) {
		t.Parallel()
		w, a := linkedWithTOTP(t), &app{allowed: true}
		w.admit.answer = honest(a)
		req := w.signIn(federated)
		withdraw(w, a)
		_, err := w.tryMint(req, base)
		w.requireRefusal("a hand-off redeemed after the withdrawal", err, session.ErrRefused, audit.ReasonFactorRequired, "")
		if active(w) != 0 {
			t.Error("a family became active")
		}
	})
	t.Run("BetweenTheTwoAsks", func(t *testing.T) {
		t.Parallel()
		w, a := linkedWithTOTP(t), &app{allowed: true}
		w.admit.answer = honest(a)
		w.tape.then("Create", 1, func() { withdraw(w, a) })
		got, err := w.tryMint(w.signIn(federated), base)
		family := w.revokedMint("withdrawn between the asks", got)
		w.requireRefusal("withdrawn between the asks", err, session.ErrRefused, audit.ReasonFactorRequired, family)
	})
	t.Run("GivenFirstWithheldSecond", func(t *testing.T) {
		t.Parallel()
		w := linkedWithTOTP(t)
		w.admit.answer = func(n int, _ session.AdmitRequest) (session.Admission, error) {
			return session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: n == 1}, nil
		}
		got, err := w.tryMint(w.signIn(federated), base)
		family := w.revokedMint("withheld at the second ask", got)
		w.requireRefusal("withheld at the second ask", err, session.ErrRefused, audit.ReasonFactorRequired, family)
	})
	t.Run("AnAnswerFromTheHandOffAloneFails", func(t *testing.T) {
		t.Parallel()
		// The control: an account check that asks the hand-off and not the setting
		// lets the session through, so the tests above would notice.
		w, a := linkedWithTOTP(t), &app{allowed: true}
		w.admit.answer = admitWith(waiver)
		req := w.signIn(federated)
		withdraw(w, a)
		if _, err := w.tryMint(req, base); err != nil || active(w) != 1 {
			t.Errorf("the control did not mint: %v", err)
		}
	})
}

// The record is what a later step knows of the sign-in. Without it a stand-in
// session would end at its first refresh.
func TestRefresh_StandInSessionSurvives(t *testing.T) {
	t.Parallel()
	w := linkedWithTOTP(t)
	i := w.standIn()
	w.admit.answer = func(_ int, r session.AdmitRequest) (session.Admission, error) {
		return session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: r.FederatedStandIn}, nil
	}
	next := w.refresh(i.Token, base)
	if !next.Session.FederatedStandIn || !w.record(i.Session.Family).FederatedStandIn {
		t.Error("the refresh lost the stand-in")
	}
	w.admit.answer = nil // the setting is off
	_, err := w.tryRefresh(next.Token, base)
	w.requireRefusal("a stand-in that is no longer allowed", err, session.ErrInvalidSession, audit.ReasonFactorRequired, i.Session.Family)
	w.requireState("a stand-in that is no longer allowed", i.Session.Family, session.StateRevoked)
}

// The attack: an account check that answers from the method set grants the
// waiver to a session that was never allowed to skip its factor (CWE-863).
func TestRefresh_WaiverNotGrantedAfterMint(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdLink)
	i := w.mint(federated) // the floor is AnyFactor: no waiver was needed or given
	w.creds.change(w.subject, holdTOTP)
	stamp := w.since()
	w.st.doctor = func(r *session.Record, _ *session.TokenRow) { r.Fingerprint = stamp }
	w.admit.answer = admitWith(waiver)
	_, err := w.tryRefresh(i.Token, base)
	w.requireRefusal("a waiver first given at a refresh", err, session.ErrInvalidSession, audit.ReasonFactorRequired, i.Session.Family)
}

// Two providers are linked and one of them loses the stand-in. The proofs tell
// the account check which session rests on which.
func TestRefresh_StandInWithdrawnForOneProvider(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	other := amr.Proof{Kind: amr.FederatedInput, ID: []byte("link-2")}
	w.creds.change(w.subject, func(s *amr.CredentialState) {
		s.Federated = amr.Held(linkID, other.ID)
		holdTOTP(s)
	})
	kept := w.standIn()
	withdrawn := w.mint(func(r *session.MintRequest) { r.Methods, r.Proofs = []amr.Method{amr.FED}, []amr.Proof{other} })
	w.admit.answer = func(_ int, r session.AdmitRequest) (session.Admission, error) {
		allowed := bytes.Equal(r.Proofs[0].ID, linkID)
		return session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: allowed}, nil
	}
	_, err := w.tryRefresh(withdrawn.Token, base)
	w.requireRefusal("the provider that lost it", err, session.ErrInvalidSession, audit.ReasonFactorRequired, withdrawn.Session.Family)
	w.requireState("the provider that lost it", withdrawn.Session.Family, session.StateRevoked)
	if _, err = w.tryRefresh(kept.Token, base); err != nil {
		t.Errorf("the provider that kept it: %v", err)
	}
}

// Without rotation nothing asks the account check again, so a withdrawal ends
// the sessions only through the revoke.
func TestFederated_StandInWithdrawalRevokes(t *testing.T) {
	t.Parallel()
	w := linkedWithTOTP(t, noRotation)
	i := w.standIn()
	w.admit.answer = nil // the setting is off
	if _, err := w.verify(i.Token, base); err != nil {
		t.Fatalf("before the revoke: %v", err)
	}
	if n, err := w.m.RevokeSubject(w.ctx, w.st, w.subject, "", base); n != 1 || err != nil {
		t.Fatalf("RevokeSubject = %d, %v", n, err)
	}
	w.forget()
	_, err := w.verify(i.Token, base)
	w.requireRefusal("after the revoke", err, session.ErrInvalidSession, audit.ReasonNotActive, i.Session.Family)
}

func TestReauth_WaiverNotGrantedAfterMint(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdLink)
	i := w.mint(federated)
	w.creds.change(w.subject, holdTOTP)
	w.admit.answer = admitWith(waiver)
	_, err := w.reauth(w.stepUp(i.Session, base), base)
	w.requireRefusal("a waiver first given at a step-up", err, session.ErrRefused, audit.ReasonFactorRequired, i.Session.Family)
	w.requireNoWrite("a waiver first given at a step-up")
}
