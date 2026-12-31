package main

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/session"
)

func (w *world) standIn(provider, to string) error {
	w.t.Helper()
	return w.app.operate(w.t.Context(), []string{commandStandIn, provider, to}, http.NoBody)
}

func (w *world) mustStandIn(provider, to string) {
	w.t.Helper()
	if err := w.standIn(provider, to); err != nil {
		w.t.Fatal(err)
	}
}

func (l *link) asked(phase session.Phase, recorded bool) session.AdmitRequest {
	return session.AdmitRequest{Subject: l.Subject, Methods: []amr.Method{amr.FED}, Proofs: []amr.Proof{l.proof()}, Phase: phase, FederatedStandIn: recorded}
}

// stands asks the account check of a sign-in that carries the decision of the callback.
func (w *world) stands(check session.Admitter, r session.AdmitRequest) bool {
	w.t.Helper()
	got, err := check.Admit(w.t.Context(), r)
	if err != nil || got.Verdict != session.VerdictAdmit {
		w.t.Fatalf("the account check answers %+v, %v", got, err)
	}
	return got.FederatedStandsIn
}

// The same methods and the same setting: what lets a provider stand in for a held factor is
// the decision of the callback, and never the method set.
func TestFederated_WaiverFromCallbackDecision(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withCode)
	l := a.linked(providerID, "alice")
	// Off, as it is unless an operator says otherwise.
	a.second(w.browser(), m, "alice")

	// Decided at the callback while it is off: turning it on before the code is redeemed grants
	// nothing.
	b := w.browser()
	code := b.codeFrom(providerID)
	w.mustStandIn(providerID, "on")
	if got := into[signedIn](b.redeem(code).want(http.StatusOK)); got.SignedIn || got.Challenge == "" {
		t.Fatalf("a hand-off from before the setting answers %+v", got)
	}
	if a.sessionsLeft() != 0 {
		t.Fatal("a session exists")
	}
	if w.stands(fromCallback{w.app, false}, l.asked(session.PhaseSignIn, false)) || w.stands(w.app, l.asked(session.PhaseSignIn, false)) {
		t.Error("the method set and the setting are enough to stand in")
	}

	c := a.byProvider(m, "alice")
	if got := c.me().Methods; !slices.Equal(got, []amr.Method{amr.FED}) {
		t.Errorf("the session proves %q", got)
	}
	infos, err := w.app.sessions.List(t.Context(), w.app.sessionStore, a.id, w.now())
	if err != nil || len(infos) != 1 || !infos[0].FederatedStandIn {
		t.Errorf("the session does not say that the provider stood in: %+v, %v", infos, err)
	}
	// The password never stands in, whatever is linked.
	a.challenged(w.browser())
	// And the session changes nothing without both proofs.
	c.post("/account/totp/remove", stepUpBody{Proofs: proofs{Typed: a.typed}}).refused(http.StatusUnauthorized, "step_up")
}

func TestFederated_StandInWithdrawalRevokes(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t, opts...)
			w.mustStandIn(providerID, "on")
			a, b, bystander := w.account(withCode), w.account(withCode), w.account()
			a.linked(providerID, "alice")
			b.linked(providerID, "bob")
			x, y, z := a.byProvider(m, "alice"), b.byProvider(m, "bob"), bystander.signedIn()
			withCodeToo := a.signedIn()
			w.mustStandIn(providerID, "off")
			if x.signedIn() || y.signedIn() || withCodeToo.signedIn() {
				t.Error("a session of a linked account outlives the withdrawal")
			}
			if !z.signedIn() {
				t.Error("a session of an account without a link ended")
			}
			a.second(w.browser(), m, "alice")
			w.mustStandIn(providerID, "off") // again, and nothing happens
		})
	}
}

// The callback decides, the setting goes and the subjects are revoked, and then the code is
// redeemed.
func TestFederated_StandInWithdrawnBetweenCallbackAndRedeem(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	w.mustStandIn(providerID, "on")
	a := w.account(withCode)
	l := a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	b := w.browser()
	code := b.codeFrom(providerID)
	decided := fromCallback{w.app, true}
	if !w.stands(decided, l.asked(session.PhaseSignIn, false)) {
		t.Fatal("the provider does not stand in while it may: this test shows nothing")
	}
	w.mustStandIn(providerID, "off")
	if w.stands(decided, l.asked(session.PhaseSignIn, false)) {
		t.Error("the account check answers from the hand-off alone")
	}
	if got := into[signedIn](b.redeem(code).want(http.StatusOK)); got.SignedIn || got.Challenge == "" {
		t.Fatalf("the redeemed code answers %+v", got)
	}
	if a.sessionsLeft() != 0 || w.count("goauth_families") != 0 {
		t.Fatal("a session exists")
	}
}

// The withdrawal lands while the code is redeemed. Before the last question of the library that
// question refuses; after it the revoke ends the session that is about to become active.
func TestFederated_StandInWithdrawnDuringTheMint(t *testing.T) {
	t.Parallel()
	const question = "SELECT count(*) FROM links JOIN stand_ins"
	after := func(nth int64) func(w *world, do func()) {
		return func(w *world, do func()) {
			var seen atomic.Int64
			w.w.on(func(s *step) error {
				if s.phase == ended && strings.HasPrefix(s.text, question) && seen.Add(1) == nth {
					do()
				}
				return nil
			})
			w.t.Cleanup(func() {
				if seen.Load() < nth {
					w.t.Errorf("the setting was read %d times", seen.Load())
				}
			})
		}
	}
	for name, at := range map[string]func(w *world, do func()){
		"after the application's own question": after(1),
		"after the first question":             after(2),
		"once it is written":                   func(w *world, do func()) { w.after("INSERT INTO goauth_families", do) },
		"after the second question":            after(3),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			w.mustStandIn(providerID, "on")
			a, rival := w.account(withCode), w.another()
			a.linked(providerID, "alice")
			m.SignIn(someone("alice", a.address))
			b := w.browser()
			code := b.codeFrom(providerID)
			at(w, func() { rival.mustStandIn(providerID, "off") })
			b.redeem(code).refused(http.StatusUnauthorized, "federated")
			if a.sessionsLeft() != 0 || b.signedIn() {
				t.Fatal("somebody is signed in without the second factor")
			}
		})
	}
}

// The setting goes first and the revoke comes after it. In the other order a sign-in that runs
// while the command does gets the waiver and a session that nothing ends (CWE-362, CWE-613).
// Here one runs on another instance, before and after the statement that ends the setting.
func TestFederated_StandInSettingGoesBeforeTheRevoke(t *testing.T) {
	t.Parallel()
	for name, at := range map[string]phase{"before the setting goes": starting, "after the setting went": ended} {
		for database, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
			t.Run(name+"/"+database, func(t *testing.T) {
				t.Parallel()
				w, m := federated(t, opts...)
				w.mustStandIn(providerID, "on")
				a := w.account(withCode)
				a.linked(providerID, "alice")
				m.SignIn(someone("alice", a.address))
				b := w.browser().on(w.another())
				code := b.codeFrom(providerID)
				var ran atomic.Bool
				var got answer
				stop := w.w.on(func(s *step) error {
					if s.phase == at && strings.Contains(s.text, "DELETE FROM stand_ins") && ran.CompareAndSwap(false, true) {
						got = b.redeem(code)
					}
					return nil
				})
				defer stop()
				w.mustStandIn(providerID, "off")
				if !ran.Load() {
					t.Fatalf("%s: no sign-in ran", noOverlap)
				}
				if left := a.sessionsLeft(); left != 0 || b.signedIn() {
					t.Errorf("%d sessions outlive the withdrawal, and the sign-in answered %d %s", left, got.status, got.body)
				}
			})
		}
	}
}

// A sign-in that the provider stands in for is redeemed while each statement fails in turn.
// Every one ends as a fault. An outage is never read as "it does not stand in", which asks for
// a second step or refuses, and never as "it does", which signs in after a withdrawal.
func TestFederated_StandInEveryStatementInTurn(t *testing.T) {
	t.Parallel()
	arrive := func(t *testing.T) (*world, *browser, string) {
		t.Helper()
		w, m := federated(t)
		w.mustStandIn(providerID, "on")
		a := w.account(withCode)
		a.linked(providerID, "alice")
		m.SignIn(someone("alice", a.address))
		b := w.browser()
		code := b.codeFrom(providerID)
		return w, b, code
	}
	w, b, code := arrive(t)
	ran := w.statements(func() { b.redeem(code).want(http.StatusOK) })
	for i, text := range ran {
		if text == "ROLLBACK" {
			continue // of a transaction that read
		}
		t.Run(fmt.Sprintf("%02d %.40s", i, text), func(t *testing.T) {
			t.Parallel()
			w, b, code := arrive(t)
			failed, stop := w.failNth(i)
			got := b.redeem(code)
			stop()
			if !failed() {
				t.Fatal("no statement failed")
			}
			got.want(http.StatusInternalServerError)
		})
	}
}

// Each family rests on one link, and the setting of its provider alone speaks for it.
func TestRefresh_StandInWithdrawnForOneProvider(t *testing.T) {
	t.Parallel()
	w, one, two := twoProviders(t)
	w.mustStandIn(providerID, "on")
	w.mustStandIn(otherProvider, "on")
	a, b := w.account(withCode), w.account(withCode)
	x, y := a.linked(providerID, "same"), b.linked(otherProvider, "same")
	one.SignIn(someone("same", a.address))
	two.SignIn(someone("same", b.address))
	in := func(provider string) *browser {
		c := w.browser()
		c.redeem(c.codeFrom(provider)).want(http.StatusOK)
		return c
	}
	first, second := in(providerID), in(otherProvider)
	w.mustStandIn(providerID, "off")
	for _, phase := range []session.Phase{session.PhaseRefresh, session.PhaseReauthentication} {
		if w.stands(w.app, x.asked(phase, true)) {
			t.Errorf("phase %d: a withdrawn provider still stands in", phase)
		}
		if !w.stands(w.app, y.asked(phase, true)) {
			t.Errorf("phase %d: the other provider does not stand in any more", phase)
		}
		if w.stands(w.app, y.asked(phase, false)) {
			t.Errorf("phase %d: a session that was not minted so is waived now", phase)
		}
	}
	// A proof of another subject, and a proof of both providers.
	stolen := y.asked(session.PhaseRefresh, true)
	stolen.Subject = a.id
	both := y.asked(session.PhaseRefresh, true)
	both.Proofs = append(both.Proofs, x.proof())
	none := y.asked(session.PhaseRefresh, true)
	none.Proofs = nil
	for name, r := range map[string]session.AdmitRequest{"another subject": stolen, "a withdrawn one beside it": both, "no proof": none} {
		if w.stands(w.app, r) {
			t.Errorf("%s: the provider stands in", name)
		}
	}
	if first.signedIn() || !second.signedIn() {
		t.Fatalf("signed in through the withdrawn provider: %t, through the other: %t", first.signedIn(), second.signedIn())
	}
	// The session of the other one can be kept across a change.
	out := into[outcome](second.post("/account/recovery/generate", stepUpBody{Proofs: b.prove(second, actionNewSheet, "")}).want(http.StatusOK))
	if out.SignInAgain || !second.signedIn() {
		t.Error("a session that the other provider stands for could not go on")
	}
}

// A revoke that fails makes the command fail. The setting is off by then, the other subjects
// are revoked, and the command can be run again.
func TestStandIn_WithdrawalFailsLoudAndRepeats(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	w.mustStandIn(providerID, "on")
	a, b := w.account(withCode), w.account(withCode)
	a.linked(providerID, "alice")
	b.linked(providerID, "bob")
	x, y := a.byProvider(m, "alice"), b.byProvider(m, "bob")
	failed := 0
	stop := w.w.on(func(s *step) error {
		if s.phase == starting && s.text == revokeAll+" AND state IN (1, 2)" && failed == 0 {
			failed++
			return errInjected
		}
		return nil
	})
	if err := w.standIn(providerID, "off"); err == nil {
		t.Fatal("a withdrawal that revoked not everybody reports success")
	}
	stop()
	if failed != 1 || w.count("stand_ins") != 0 || x.signedIn() == y.signedIn() {
		t.Fatalf("%d revokes failed, %d settings are on, signed in: %t and %t", failed, w.count("stand_ins"), x.signedIn(), y.signedIn())
	}
	w.mustStandIn(providerID, "off")
	if x.signedIn() || y.signedIn() {
		t.Error("a session outlives the second run")
	}
}

func TestStandIn_CommandRefusals(t *testing.T) {
	t.Parallel()
	w, _ := federated(t)
	for _, args := range [][]string{{commandStandIn, "unknown", "on"}, {commandStandIn, providerID, ""}, {commandStandIn, providerID, "yes"}, {commandStandIn, providerID}, {commandStandIn}, {"convert", "a", "on"}} {
		if err := w.app.operate(t.Context(), args, http.NoBody); err == nil {
			t.Errorf("%q ran", args)
		}
	}
	if w.count("stand_ins") != 0 {
		t.Error("a refused command turned it on")
	}
	// One that was taken out of the configuration can still be ended: while its setting is
	// there, and while an account is linked to it.
	const former = "former"
	if err := one(changed(t.Context(), w.app.db, `INSERT INTO stand_ins (provider) VALUES ($1)`, former)); err != nil {
		t.Fatal(err)
	}
	w.mustStandIn(former, "off")
	a := w.account(withLink)
	if err := one(changed(t.Context(), w.app.db, `UPDATE links SET provider = $1 WHERE subject = $2`, former, a.id)); err != nil {
		t.Fatal(err)
	}
	w.mustStandIn(former, "off")
}

// An operator who mistypes the name is told so. A command that answers success while the
// provider still stands in would fail open.
func TestStandIn_UnknownNameRefused(t *testing.T) {
	t.Parallel()
	w, _ := federated(t)
	w.mustStandIn(providerID, "on")
	for _, typed := range []string{"Example", "exampel", "example ", ""} {
		for _, to := range []string{"on", "off"} {
			if err := w.standIn(typed, to); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", typed)) {
				t.Errorf("%q %s answers %v", typed, to, err)
			}
		}
	}
	if on, err := w.app.standInAllowed(t.Context(), providerID); err != nil || !on || w.count("stand_ins") != 1 {
		t.Fatalf("the setting of the real provider: %t, %v", on, err)
	}
	// Whether the name is known could not be read: that is no success either.
	defer w.fail("FROM links WHERE provider", errInjected)()
	if err := w.standIn("former", "off"); !errors.Is(err, errInjected) {
		t.Errorf("a failed read answers %v", err)
	}
}

// An account that another system left with a factor nothing can check gets in through a
// provider that stands in. It changes nothing by itself. The operator's order gives it back a
// factor of its own.
func TestMigration_StandInAccountCanReplaceTheUnconvertedFactor(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	w.mustStandIn(providerID, "on")
	a := w.account(carriedFactor)
	a.linked(providerID, "alice")
	b := a.byProvider(m, "alice")
	b.post("/account/totp/begin", stepUpBody{Proofs: proofs{Typed: a.typed}}).refused(http.StatusForbidden, "ask_operator")
	if !b.me().Unverifiable {
		t.Error("the settings do not say that a factor cannot be checked")
	}
	if err := w.app.operate(t.Context(), []string{"recover", a.address}, http.NoBody); err != nil {
		t.Fatal(err)
	}
	if b.signedIn() {
		t.Error("a session outlives the recovery")
	}
	c := w.browser()
	w.mails()
	c.post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	a.signInTo(c)
	w.mails()
	a.enrolCode(c)
	if h := a.holdings(); !h.enabledCode() || h.marker != nil {
		t.Fatal("the account has no factor of its own")
	}
	d := w.browser()
	d.post("/signin/totp", codeBody{Challenge: a.challenged(d), Code: a.code()}).want(http.StatusOK)
}

// unavailable is the answer to somebody who has nothing that a step-up can begin with.
const unavailable = "set_password_first"

// A sign-in at a provider a moment ago changes no credential by itself, with a password on
// the account or without one, and with a provider that stands in for a factor.
func TestCredentialChange_RecentFederatedSignInIsNoProof(t *testing.T) {
	t.Parallel()
	for _, r := range everyStepUp() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			ways := map[string][]credential{"proof_needed": r.has}
			if !r.about { // a passkey would prove
				ways[unavailable] = []credential{withCode, noPassword}
			}
			for want, has := range ways {
				w, m := federated(t)
				w.mustStandIn(providerID, "on")
				a := w.account(has...)
				a.linked(providerID, "alice")
				b := a.byProvider(m, "alice")
				before, version := a.holdings(), a.user()
				ran := w.statements(func() { r.send(b, a, proofs{}).refused(http.StatusForbidden, want) })
				if s := spends(ran); len(s) != 0 {
					t.Errorf("a request without a proof ran %q", s)
				}
				if after := a.holdings(); a.user() != version || after.state.Epoch != before.state.Epoch || len(after.links) != len(before.links) {
					t.Fatal("the account changed")
				}
			}
		})
	}
}

func TestStepUp_ProviderOnlyWithoutFactorIsUnavailable(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a, b := w.joined(m, "alice", "alice@example.test")
	p := proofs{Typed: "anything", Code: "000000", Recovery: "0000-0000-0000-0000"}
	for _, r := range everyStepUp() {
		if r.about {
			continue
		}
		ran := w.statements(func() { r.send(b, a, p).refused(http.StatusForbidden, unavailable) })
		if s := spends(ran); len(s) != 0 {
			t.Errorf("%s: ran %q", r.name, s)
		}
	}
	// The way out: the mailed link sets the first password, and then the account can.
	w.mails()
	b.post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	a.signInTo(b)
	a.enrolCode(b)
}
