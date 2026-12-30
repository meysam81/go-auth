package session_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/session"
)

var (
	totpID   = []byte("totp-secret-1")
	linkID   = []byte("link-1")
	keyID    = []byte("passkey-1")
	linkedBy = amr.Proof{Kind: amr.FederatedInput, ID: linkID}
)

// holdTOTP is an enrolment, and holdLink a linked identity.
func holdTOTP(s *amr.CredentialState) { s.TOTP = amr.Held(totpID) }
func holdLink(s *amr.CredentialState) { s.Federated = amr.Held(linkID) }

// twoFactor makes a password sign-in one with a one-time code as well.
func twoFactor(r *session.MintRequest) {
	r.Methods = append(r.Methods, amr.OTP)
	r.Proofs = append(r.Proofs, amr.Proof{Kind: amr.TOTPInput, ID: totpID})
}

// federated makes a sign-in one through the linked identity provider.
func federated(r *session.MintRequest) {
	r.Methods, r.Proofs = []amr.Method{amr.FED}, []amr.Proof{linkedBy}
}

func admitWith(a session.Admission) func(int, session.AdmitRequest) (session.Admission, error) {
	return func(int, session.AdmitRequest) (session.Admission, error) { return a, nil }
}

// waiver admits and lets the provider stand in for a held factor.
var waiver = session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: true}

func TestAdmitAll_AdmitsWithoutWaiver(t *testing.T) {
	t.Parallel()
	phases := []session.Phase{
		session.PhaseUnset, session.PhaseSignIn, session.PhaseSecondFactor, session.PhaseRefresh, session.PhaseRecovery, session.PhaseReauthentication,
	}
	for _, phase := range phases {
		for _, methods := range [][]amr.Method{{amr.PWD}, {amr.FED}} {
			for _, standIn := range []bool{true, false} {
				got, err := session.AdmitAll().Admit(t.Context(), session.AdmitRequest{Phase: phase, Methods: methods, FederatedStandIn: standIn})
				if want := (session.Admission{Verdict: session.VerdictAdmit}); err != nil || got != want {
					t.Errorf("phase %d, %v, stand-in %v: %+v, %v, want %+v", phase, methods, standIn, got, err, want)
				}
			}
		}
	}
}

// The attack: an application without account states passes AdmitAll, and with it
// loses the second factor (CWE-308).
func TestMint_AdmitAllKeepsTheFloor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.creds.change(w.subject, holdTOTP)
	w.creds.change(w.subject, holdLink)
	mint := func(edit func(*session.MintRequest)) (session.Issued, error) {
		return w.m.Mint(w.ctx, w.st, w.creds, session.AdmitAll(), w.signIn(edit), base)
	}
	for name, edit := range map[string]func(*session.MintRequest){"password": func(*session.MintRequest) {}, "federated": federated} {
		w.forget()
		got, err := mint(edit)
		requireZero(t, name, got)
		w.requireRefusal(name+" alone against a held TOTP secret", err, session.ErrRefused, audit.ReasonFactorRequired, "")
		w.requireNoWrite(name)
	}
	got, err := mint(twoFactor)
	if err != nil {
		t.Fatalf("both factors: %v", err)
	}
	if got.Session.FederatedStandIn || w.record(got.Session.Family).FederatedStandIn {
		t.Error("the record carries a waiver nobody gave")
	}
}

// Each step asks the account check with exactly what it knows, and as often as
// it reads the credentials. The second reading offers one more kind with nothing
// held, which leaves the fingerprint as it was and shows which reading the
// request came from.
func TestAdmit_RequestPerStep(t *testing.T) {
	t.Parallel()
	type step struct {
		name  string
		calls int
		// run makes the call and returns what the request must be, State aside.
		run func(w *world, i session.Issued) session.AdmitRequest
	}
	fromRecord := func(w *world, i session.Issued, phase session.Phase) session.AdmitRequest {
		r := w.record(i.Session.Family)
		return session.AdmitRequest{Subject: r.Subject, Methods: r.Methods, Proofs: r.Proofs, Phase: phase, FederatedStandIn: r.FederatedStandIn}
	}
	ok := func(w *world, _ session.Issued, err error) {
		w.Helper()
		if err != nil {
			w.Fatal(err)
		}
	}
	steps := []step{
		{"Refresh", 2, func(w *world, i session.Issued) session.AdmitRequest {
			want := fromRecord(w, i, session.PhaseRefresh)
			got, err := w.tryRefresh(i.Token, base)
			ok(w, got, err)
			return want
		}},
		{"Replay", 1, func(w *world, i session.Issued) session.AdmitRequest {
			w.refresh(i.Token, base)
			want := fromRecord(w, i, session.PhaseRefresh)
			got, err := w.tryRefresh(i.Token, base)
			ok(w, got, err)
			return want
		}},
		{"Reauthenticate", 2, func(w *world, i session.Issued) session.AdmitRequest {
			want := fromRecord(w, i, session.PhaseReauthentication)
			want.Methods = []amr.Method{amr.PWD, amr.FED}
			want.Proofs = []amr.Proof{{Kind: amr.PasswordInput, ID: w.pwd}, linkedBy}
			req := w.stepUp(i.Session, base)
			req.Methods, req.Proofs = want.Methods, want.Proofs
			got, err := w.reauth(req, base)
			ok(w, got, err)
			return want
		}},
		{"ReauthenticateByToken", 2, func(w *world, i session.Issued) session.AdmitRequest {
			want := fromRecord(w, i, session.PhaseReauthentication)
			ticket := w.firstPasskey(i)
			w.forget()
			w.creds.answer = offerOnSecond
			want.Methods = append(want.Methods, amr.HWK, amr.MFA)
			want.Proofs = append(want.Proofs, amr.Proof{Kind: amr.PasskeyInput, ID: keyID})
			got, err := w.reauth(w.confirm(i, ticket), base)
			ok(w, got, err)
			return want
		}},
		{"Restamp", 2, func(w *world, i session.Issued) session.AdmitRequest {
			want := fromRecord(w, i, session.PhaseReauthentication)
			before := w.creds.of(w.subject)
			w.creds.change(w.subject, func(s *amr.CredentialState) { s.Recovery = amr.Held([]byte("sheet")) })
			got, err := w.restamp(session.RestampRequest{
				Family: i.Session.Family, Subject: w.subject, Before: before, Added: []amr.Proof{{Kind: amr.RecoveryInput, ID: []byte("sheet")}},
			}, base)
			ok(w, got, err)
			return want
		}},
	}
	judge := func(t *testing.T, w *world, want session.AdmitRequest, calls int) {
		t.Helper()
		if len(w.admit.asked) != calls {
			t.Fatalf("Admit was asked %d times, want %d", len(w.admit.asked), calls)
		}
		for n, got := range w.admit.asked {
			want.State = w.creds.of(w.subject)
			if n == 1 {
				want.State.Other = amr.NoneHeld()
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("call %d:\n got %+v\nwant %+v", n+1, got, want)
			}
		}
	}
	open := func(t *testing.T, answer session.Admission) *world {
		w := newWorld(t)
		w.creds.change(w.subject, holdLink)
		w.admit.answer = admitWith(answer)
		w.creds.answer = offerOnSecond
		return w
	}
	for _, phase := range []session.Phase{session.PhaseSignIn, session.PhaseSecondFactor, session.PhaseRecovery} {
		for _, fresh := range []bool{true, false} {
			t.Run("Mint", func(t *testing.T) {
				t.Parallel()
				w := open(t, waiver)
				req := w.signIn(federated, func(r *session.MintRequest) { r.Phase, r.Fresh = phase, fresh })
				if _, err := w.tryMint(req, base); err != nil {
					t.Fatal(err)
				}
				judge(t, w, session.AdmitRequest{Subject: w.subject, Methods: req.Methods, Proofs: req.Proofs, Phase: phase, Fresh: fresh}, 2)
			})
		}
	}
	for _, s := range steps {
		for _, standIn := range []bool{true, false} {
			t.Run(s.name, func(t *testing.T) {
				t.Parallel()
				w := open(t, session.Admission{Verdict: session.VerdictAdmit, FederatedStandsIn: standIn})
				i := w.mint(federated)
				w.admit.answer = admitWith(waiver)
				w.creds.answer = offerOnSecond
				want := s.run(w, i)
				if want.FederatedStandIn != standIn {
					t.Fatalf("the record says stand-in %v, want %v", want.FederatedStandIn, standIn)
				}
				judge(t, w, want, s.calls)
			})
		}
	}
}

// offerOnSecond answers from the second reading on that a kind is offered which
// was not, with nothing held.
func offerOnSecond(n int, s amr.CredentialState) (amr.CredentialState, error) {
	if n > 1 {
		s.Other = amr.NoneHeld()
	}
	return s, nil
}

// firstPasskey is the registration request of a subject's first passkey: the
// credential is added and the session gets a ticket for the confirming request.
func (w *world) firstPasskey(i session.Issued) []byte {
	w.Helper()
	held := w.creds.of(w.subject)
	w.creds.change(w.subject, func(s *amr.CredentialState) { s.Passkeys = amr.Held(keyID) })
	ticket, err := w.m.ConfirmTicket(w.ctx, w.st, w.creds, session.RestampRequest{
		Family: i.Session.Family, Subject: w.subject, Before: held, Added: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
	}, base)
	if err != nil {
		w.Fatalf("ConfirmTicket: %v", err)
	}
	return ticket
}

// confirm is the request that asserts the new passkey.
func (w *world) confirm(i session.Issued, ticket []byte) session.ReauthRequest {
	return session.ReauthRequest{
		Family: i.Session.Family, Subject: w.subject, Token: i.Token, Ticket: slices.Clone(ticket),
		Methods: []amr.Method{amr.HWK, amr.MFA}, Proofs: []amr.Proof{{Kind: amr.PasskeyInput, ID: keyID}},
		UserVerified: amr.Proof{Kind: amr.PasskeyInput, ID: keyID},
	}
}

func TestAdmit_EveryCheckHasTheCallersValuesAndADeadline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.tryMint(w.signIn(), base); err != nil {
		t.Fatal(err)
	}
	for _, method := range w.tape.methods() {
		for _, c := range w.tape.of(method) {
			bounded := c.deadline > 0 && c.deadline <= deadline
			if c.value != "caller" || bounded == (method == log) || c.ctxErr != nil {
				t.Errorf("%s: value %v, deadline %v, %v", method, c.value, c.deadline, c.ctxErr)
			}
		}
	}
}
