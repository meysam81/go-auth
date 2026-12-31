package main

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/totp"
)

// needsFreshProof sends a change without any proof, with a wrong password and with the
// password alone, and asserts that nothing came of it.
func needsFreshProof(t *testing.T, a *account, send func(b *browser, p proofs) answer) {
	t.Helper()
	b := a.signedIn()
	before := a.holdings()
	send(b, proofs{}).refused(http.StatusForbidden, "proof_needed")
	send(b, proofs{Typed: "wrong"}).refused(http.StatusUnauthorized, "step_up")
	if before.secondFactor() {
		send(b, proofs{Typed: a.typed}).refused(http.StatusUnauthorized, "step_up")
	}
	after := a.holdings()
	if after.user != before.user || (after.code == nil) != (before.code == nil) || (after.sheet == nil) != (before.sheet == nil) {
		t.Error("the account changed")
	}
	if n := a.w.count("goauth_totp WHERE slot = 1") + a.w.count("mail_queue WHERE kind = 'factor'"); n != 0 {
		t.Error("an enrolment began")
	}
}

func TestTOTPChange_NeedsAFreshProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	send := func(path string) func(b *browser, p proofs) answer {
		return func(b *browser, p proofs) answer { return b.post(path, stepUpBody{Proofs: p}) }
	}
	needsFreshProof(t, w.account(), send("/account/totp/begin"))         // enroll
	needsFreshProof(t, w.account(withCode), send("/account/totp/begin")) // replace
	needsFreshProof(t, w.account(withCode), send("/account/totp/remove"))
}

func TestEnrol_ResponseIsNotCached(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	b.post("/account/totp/begin", stepUpBody{Proofs: a.prove(b, actionAddCode, "")}).want(http.StatusAccepted)
	link, action := w.mailed("factor")
	got := b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK)
	if h := got.header.Get("Cache-Control"); h != "no-store" {
		t.Errorf("Cache-Control is %q", h)
	}
	shown := into[enrolled](got).Authenticator
	a.secret = shown.Shown
	confirmed := b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).want(http.StatusOK)
	if h := confirmed.header.Get("Cache-Control"); h != "no-store" {
		t.Errorf("Cache-Control of the recovery codes is %q", h)
	}
	log := w.shared.log.String()
	for _, hidden := range append([]string{shown.Shown, shown.URI, link}, into[outcome](confirmed).Codes...) {
		if hidden == "" || strings.Contains(log, hidden) {
			t.Error("the log holds a secret, a link or a code")
		}
	}
}

func TestMailboxProof_AnotherSessionOrActionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, other := a.signedIn(), a.signedIn()
	ask := func() (string, string) {
		b.post("/account/totp/begin", stepUpBody{Proofs: a.prove(b, actionAddCode, "")}).want(http.StatusAccepted)
		if n := w.count("goauth_totp") + w.count("opened"); n != 0 {
			t.Fatal("the enrolment began before the mailbox was proved")
		}
		return w.mailed("factor")
	}
	link, action := ask()
	unspent := func(name string, got answer) {
		t.Helper()
		got.refused(http.StatusUnauthorized, "link")
		if n := w.count("goauth_tokens WHERE used_at IS NULL"); n != 1 {
			t.Errorf("%s spends the link", name)
		}
	}
	unspent("another session", other.post("/account/mailbox", mailboxBody{Link: link, Action: action}))
	unspent("another account", w.account().signedIn().post("/account/mailbox", mailboxBody{Link: link, Action: action}))
	unspent("another action", b.post("/account/mailbox", mailboxBody{Link: link, Action: actionNewSheet}))
	if n := w.count("goauth_totp") + w.count("goauth_recovery_sheets") + w.count("opened"); n != 0 {
		t.Fatal("a refused proof began something")
	}
	b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK)
	b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).refused(http.StatusUnauthorized, "link") // twice

	link, action = ask2(t, a, b)
	a.bump(w) // the credentials are not those it was asked on
	c := a.grafted()
	c.post("/account/mailbox", mailboxBody{Link: link, Action: action}).refused(http.StatusUnauthorized, "link")

	// The same session, and an epoch that moved: only the epoch is left to refuse it.
	d := w.account()
	e := d.signedIn()
	link, action = ask2(t, d, e)
	d.bump(w)
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE goauth_families SET fingerprint = $1 WHERE subject = $2`, string(d.stamp()), d.id); err != nil {
		t.Fatal(err)
	}
	e.post("/account/mailbox", mailboxBody{Link: link, Action: action}).refused(http.StatusUnauthorized, "link")
}

func ask2(t *testing.T, a *account, b *browser) (link, action string) {
	t.Helper()
	b.post("/account/totp/begin", stepUpBody{Proofs: a.prove(b, actionAddCode, "")}).want(http.StatusAccepted)
	return a.w.mailed("factor")
}

func (a *account) stamp() amr.Fingerprint {
	a.w.t.Helper()
	f, err := a.w.app.sessions.Fingerprint(a.w.t.Context(), a.w.app, a.id)
	if err != nil {
		a.w.t.Fatal(err)
	}
	return f
}

// CWE-640: the epoch stays when the address changes, so the address is compared by itself.
func TestMailboxProof_AddressChangedSinceIssueRefused(t *testing.T) {
	t.Parallel()
	asks := map[string]func(b *browser, a *account) answer{
		"an authenticator": func(b *browser, a *account) answer {
			return b.post("/account/totp/begin", stepUpBody{Proofs: proofs{Typed: a.typed}})
		},
		"a passkey": func(b *browser, a *account) answer {
			return b.post("/account/passkeys/begin", addKeyBody{Proofs: proofs{Typed: a.typed}})
		},
		"a sheet": func(b *browser, a *account) answer {
			return b.post("/account/recovery/generate", stepUpBody{Proofs: proofs{Typed: a.typed}})
		},
		"a linked identity": func(b *browser, a *account) answer {
			return b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: proofs{Typed: a.typed}})
		},
	}
	for what, ask := range asks {
		for when, late := range map[string]bool{"before the click": false, "before the token is consumed": true} {
			t.Run(what+", "+when, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				a, rival := w.account(), w.another()
				b := a.signedIn()
				ask(b, a).want(http.StatusAccepted)
				link, action := w.mailed("factor")
				moved := func() {
					if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET address = 'moved@example.test' WHERE id = $1`, a.id); err != nil {
						t.Error(err)
					}
				}
				if late {
					// The check has read the account, and the transaction has not begun.
					w.after("used_at IS NULL AND expires_at > ?", func() { w.after("FROM users WHERE id", moved) })
				} else {
					moved()
				}
				b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).refused(http.StatusUnauthorized, "link")
				if n := w.count("goauth_tokens WHERE used_at IS NOT NULL"); n != 0 {
					t.Error("the link is spent")
				}
				for _, table := range []string{"goauth_totp", "goauth_flows", "opened", "goauth_recovery_sheets"} {
					if n := w.count(table); n != 0 {
						t.Errorf("%d rows in %s", n, table)
					}
				}
				if e := a.user().Epoch; e != 1 {
					t.Errorf("the epoch is %d", e)
				}
			})
		}
	}
}

func TestTOTPConfirm_WrongCodeCountsAndChangesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, other := a.signedIn(), a.signedIn()
	a.beginCode(b)
	failures := func() (n int) {
		if err := w.app.db.QueryRowContext(t.Context(), `SELECT failures FROM goauth_totp WHERE subject = $1 AND slot = 1`, a.id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	b.post("/account/totp/confirm", confirmCodeBody{Code: a.wrongCode()}).refused(http.StatusUnauthorized, "code")
	if failures() != 1 {
		t.Fatalf("%d failures are counted, want 1: a guess that rolls back is free", failures())
	}
	if a.user().Epoch != 1 || !b.signedIn() || !other.signedIn() || a.holdings().sheet != nil {
		t.Fatal("a wrong code changed the account or a session")
	}
	for range w.app.cfg.Limits.CodeFailures {
		b.post("/account/totp/confirm", confirmCodeBody{Code: a.wrongCode()}).refused(http.StatusUnauthorized, "code")
	}
	b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).refused(http.StatusUnauthorized, "code")
	if a.holdings().secondFactor() {
		t.Fatal("an enrolment goes on past its last attempt")
	}
}

func TestTOTPChange_EndsOtherSessions(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, other := a.signedIn(), a.signedIn()
	a.enrolCode(b)
	if a.user().Epoch != 2 || !b.signedIn() || other.signedIn() || a.sessionsLeft() != 1 {
		t.Fatalf("after an enrolment the epoch is %d and %d sessions are left", a.user().Epoch, a.sessionsLeft())
	}
	if m := b.me().Methods; !slices.Contains(m, amr.OTP) {
		t.Errorf("the session proves %q", m)
	}
	other = a.signedIn()
	b.post("/account/totp/remove", stepUpBody{Proofs: a.prove(b, actionRemoveCode, "")}).want(http.StatusOK)
	if a.user().Epoch != 3 || !b.signedIn() || other.signedIn() || a.sessionsLeft() != 1 {
		t.Fatalf("after a removal the epoch is %d and %d sessions are left", a.user().Epoch, a.sessionsLeft())
	}
	if sent := titles(w.mails()); !slices.Contains(sent, noticeCodeRemoved.Title) {
		t.Errorf("the owner was sent %q", sent)
	}
}

// The change that completes later is conditional on the epoch at which it was opened, and
// not on one it reads itself.
func TestChange_LaterRequestRefusedAfterReset(t *testing.T) {
	t.Parallel()
	reset := func(a *account) {
		c := a.w.browser()
		c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		link, _ := a.w.mailed("reset")
		c.post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
		a.typed = nextInput
	}
	t.Run("an authenticator", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account()
		b := a.signedIn()
		a.beginCode(b)
		reset(a)
		// The session is over. That alone must not be what refuses: the same session, alive.
		b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).refused(http.StatusUnauthorized, "signed_out")
		w.revive(a)
		b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).refused(http.StatusConflict, "moved")
		if a.holdings().secondFactor() {
			t.Fatal("somebody who knew the old password planted an authenticator")
		}
	})
	t.Run("a passkey", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account(withCode)
		b := a.signedIn()
		started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK))
		reset(a)
		w.revive(a)
		k := newKey(t, passkeyConfig)
		b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(t, started.Passkey.Options)}).refused(http.StatusConflict, "moved")
		if len(a.holdings().keys) != 0 {
			t.Fatal("somebody who knew the old password planted a passkey")
		}
	})
}

// revive brings the ended sessions of an account back to life under its present stamp, for a
// test of what must refuse a request besides the session.
func (w *world) revive(a *account) {
	w.t.Helper()
	version := base64.RawURLEncoding.EncodeToString(amr.PasswordVersion(a.user().Version))
	res, err := w.app.db.ExecContext(w.t.Context(), `UPDATE goauth_families SET state = 2, revoked_at = NULL, fingerprint = $1, proofs = $2, methods = $3 WHERE subject = $4`,
		string(a.stamp()), `[{"k":1,"id":"`+version+`"}]`, `["pwd"]`, a.id)
	if err != nil {
		w.t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n == 0 { //nolint:errcheck // the drivers of the tests know it
		w.t.Fatal("no session to bring back")
	}
}

func TestEnrolmentLeavesASheet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, k := w.account(), w.account()
	if out := a.enrolCode(a.signedIn()); len(out.Codes) != 10 || a.holdings().sheet == nil {
		t.Errorf("a first authenticator leaves %d codes", len(out.Codes))
	}
	if out, _ := k.firstKeyFinish(k.signedIn()); len(out.Codes) != 10 || k.holdings().sheet == nil {
		t.Errorf("a first passkey leaves %d codes", len(out.Codes))
	}
	// A sheet that is there stays: its owner has it written down.
	b := a.signedIn()
	sheet := a.holdings().sheet.SheetID
	if out := a.nextKey(b); len(out.Codes) != 0 || a.holdings().sheet.SheetID != sheet {
		t.Error("another factor replaced the sheet")
	}
}

func TestTOTPRemove_DropsTheSheetAndTheMethod(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	b := a.signedIn()
	b.post("/account/totp/remove", stepUpBody{Proofs: a.prove(b, actionRemoveCode, "")}).want(http.StatusOK)
	if h := a.holdings(); h.code != nil || h.sheet != nil {
		t.Error("the recovery sheet outlives the last second factor")
	}
	if m := b.me().Methods; !slices.Equal(m, []amr.Method{amr.PWD}) {
		t.Errorf("the session still proves %q", m)
	}
	k := w.account(withCode, withSheet, withPasskey)
	c := k.signedIn()
	c.post("/account/totp/remove", stepUpBody{Proofs: k.prove(c, actionRemoveCode, "")}).want(http.StatusOK)
	if h := k.holdings(); h.code != nil || h.sheet == nil {
		t.Error("with a passkey left the sheet must stay")
	}
}

func TestSettings_ShowsADisabledAuthenticator(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.CodeFailures = 5 }))
	off := func(a *account) {
		b := w.browser()
		first := a.challenged(b)
		for range 5 {
			b.post("/signin/totp", codeBody{Challenge: first, Code: a.wrongCode()}).refused(http.StatusUnauthorized, "second_step")
		}
		if s := a.holdings().code.State; s != totp.Disabled {
			t.Fatalf("the authenticator is %d after five wrong codes", s)
		}
	}
	a := w.account(withCode)
	b := a.signedIn()
	off(a)
	if sent := titles(w.mails()); !slices.Equal(sent, []string{noticeCodeDisabled.Title}) {
		t.Errorf("the owner was sent %q", sent)
	}
	if got := b.me().Authenticator; got != "disabled" {
		t.Errorf("the settings show %q", got)
	}
	w.wantLog(t, audit.KindTOTPDisabled, "")

	lost := w.account(withCode)
	c := lost.signedIn()
	undo := w.fail("INSERT INTO mail_queue", errInjected)
	off(lost)
	undo()
	if sent := w.mails(); len(sent) != 0 {
		t.Fatalf("%q was sent", titles(sent))
	}
	if got := c.me().Authenticator; got != "disabled" {
		t.Errorf("with the message lost the settings show %q", got)
	}
}

// Another session of the same account cannot confirm an enrolment it did not begin, although
// it has the right code. Fails without the comparison of the family.
func TestTOTPConfirm_FromAnotherSessionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	owner, other := w.browser(), w.browser()
	a.signInWithKey(owner, a.keys[0]).want(http.StatusOK)
	a.signInWithKey(other, a.keys[0]).want(http.StatusOK)
	got := into[enrolled](owner.post("/account/totp/begin", stepUpBody{Proofs: a.prove(owner, actionAddCode, "")}).want(http.StatusOK))
	code := codeAt(t, got.Authenticator.Shown, w.now())
	if ans := other.post("/account/totp/confirm", confirmCodeBody{Code: code}); ans.status != http.StatusUnauthorized {
		t.Errorf("another session confirms the enrolment: %d %s", ans.status, ans.body)
	}
	owner.post("/account/totp/confirm", confirmCodeBody{Code: code}).want(http.StatusOK)
}
