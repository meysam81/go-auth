package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
)

// challenged types the password in b and returns the challenge of the second step.
func (a *account) challenged(b *browser) string {
	a.w.t.Helper()
	got := into[signedIn](a.password(b).want(http.StatusOK))
	if got.Challenge == "" || got.SignedIn {
		a.w.t.Fatalf("a password answers %+v, want a challenge", got)
	}
	return got.Challenge
}

func TestSignIn_PasswordAloneAfterTOTPStartsAChallenge(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, a := range map[string]*account{"authenticator": w.account(withCode), "passkey": w.account(withPasskey), "security key": w.account(withSecurityKey)} {
		b := w.browser()
		got := a.password(b).want(http.StatusOK)
		if in := into[signedIn](got); in.SignedIn || in.Challenge == "" || len(got.cookies) != 0 || a.sessionsLeft() != 0 {
			t.Errorf("%s: the password alone answers %+v with cookies %q", name, in, cookieShapes(got))
		}
	}
}

// tight allows one attempt at a second step, and none after it.
func tight(l *limits) {
	l.Challenge = challenge.Budget{PerChallenge: 1, PerSubject: 1, Window: time.Hour}
	l.Recovery = challenge.Budget{PerChallenge: 1, PerSubject: 1, Window: time.Hour}
}

func TestSecondStep_SpendsAnAttemptBeforeTheCode(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(tight))
	a := w.account(withCode)
	b := w.browser()
	b.post("/signin/totp", codeBody{Challenge: a.challenged(b), Code: a.wrongCode()}).refused(http.StatusUnauthorized, "second_step")
	next := a.challenged(b)
	right := a.code()
	ran := w.statements(func() {
		b.post("/signin/totp", codeBody{Challenge: next, Code: right}).refused(http.StatusTooManyRequests, "too_many")
	})
	for _, text := range ran {
		if strings.Contains(text, "goauth_totp") {
			t.Errorf("over the budget the code is looked at: %q", text)
		}
	}
	if f := a.holdings().code.Failures; f != 1 {
		t.Errorf("%d failures, want the one of the first attempt", f)
	}
}

func TestRecoveryCode_SpendsAnAttemptFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(tight))
	a := w.account(withCode, withSheet)
	b := w.browser()
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: "0000-0000-0000-0000"}).refused(http.StatusUnauthorized, "second_step")
	next := a.challenged(b)
	ran := w.statements(func() {
		b.post("/signin/recovery", codeBody{Challenge: next, Code: a.recoveryCode()}).refused(http.StatusTooManyRequests, "too_many")
	})
	for _, text := range ran {
		if strings.Contains(text, "goauth_recovery") {
			t.Errorf("over the budget the code is looked at: %q", text)
		}
	}
	if left := a.holdings().sheet.Remaining; left != 10 {
		t.Errorf("%d codes are left, want 10", left)
	}
}

// Whoever holds the password from before a reset must not turn the owner's authenticator
// off, or burn their codes.
func TestSecondStep_OldPasswordCountsNoFailure(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	b, c := w.browser(), w.browser()
	first := a.challenged(b)
	stale := func() {
		a.set("password_version", a.user().Version+1) // a reset, without the rest that goes with it
	}
	stale()
	b.post("/signin/totp", codeBody{Challenge: first, Code: a.wrongCode()}).refused(http.StatusUnauthorized, "second_step")
	if f := a.holdings().code.Failures; f != 0 {
		t.Errorf("a holder of the old password counted %d failures", f)
	}
	second := a.challenged(c)
	stale()
	c.post("/signin/recovery", codeBody{Challenge: second, Code: a.recoveryCode()}).refused(http.StatusUnauthorized, "second_step")
	if left := a.holdings().sheet.Remaining; left != 10 {
		t.Errorf("a holder of the old password burned %d codes", 10-left)
	}
}

func TestSecondStepVerifiesTheChallengeSubject(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	victim, attacker := w.account(withCode, withSheet, withPasskey), w.account(withCode, withSheet, withPasskey)
	b := w.browser()
	b.post("/signin/totp", codeBody{Challenge: victim.challenged(b), Code: attacker.code()}).refused(http.StatusUnauthorized, "second_step")
	b.post("/signin/recovery", codeBody{Challenge: victim.challenged(b), Code: attacker.recoveryCode()}).refused(http.StatusUnauthorized, "second_step")
	victim.keyAfterPassword(b, victim.challenged(b), attacker.keys[0]).refused(http.StatusUnauthorized, "second_step")
	if victim.sessionsLeft()+attacker.sessionsLeft() != 0 {
		t.Fatal("somebody is signed in")
	}
	if left := attacker.holdings().sheet.Remaining; left != 10 {
		t.Error("the code of the other account is spent")
	}
}

// secondProof is one way to finish a second step, and what takes its credential away.
type secondProof struct {
	give   credential
	finish func(a *account, b *browser, challenge string) answer
	// recorded is a part of the statement that records the proof.
	recorded string
	remove   func(t *testing.T, w *world, a *account)
}

func secondProofs() map[string]secondProof {
	return map[string]secondProof{
		"code": {
			withCode,
			func(a *account, b *browser, challenge string) answer {
				return b.post("/signin/totp", codeBody{Challenge: challenge, Code: a.code()})
			},
			"UPDATE goauth_totp SET last_step",
			func(t *testing.T, w *world, a *account) {
				t.Helper()
				if err := w.app.totps.Remove(t.Context(), w.app.unbound.totp, a.id, w.now()); err != nil {
					t.Error(err)
				}
			},
		},
		"recovery code": {
			func(a *account) { withCode(a); withSheet(a) },
			func(a *account, b *browser, challenge string) answer {
				return b.post("/signin/recovery", codeBody{Challenge: challenge, Code: a.recoveryCode()})
			},
			"UPDATE goauth_recovery_codes SET used_at",
			func(t *testing.T, w *world, a *account) {
				t.Helper()
				if _, err := w.app.codes.Generate(t.Context(), w.app.unbound.recovery, a.id, w.now()); err != nil {
					t.Error(err)
				}
			},
		},
		"passkey": {
			withPasskey,
			func(a *account, b *browser, challenge string) answer {
				return a.keyAfterPassword(b, challenge, a.keys[0])
			},
			"UPDATE goauth_webauthn_credentials SET sign_count",
			func(t *testing.T, w *world, a *account) {
				t.Helper()
				if err := w.app.unbound.passkeys.Delete(t.Context(), a.id, a.keys[0].auth.CredentialID()); err != nil {
					t.Error(err)
				}
			},
		},
	}
}

// The state is read again after the proof. Read before it, Complete would accept and consume
// the challenge, and only the mint would refuse.
func TestSecondStep_ChangeBetweenVerifyAndCompleteRefused(t *testing.T) {
	t.Parallel()
	for name, p := range secondProofs() {
		for change, make := range map[string]func(t *testing.T, w *world, a *account){
			"a new password": func(t *testing.T, w *world, a *account) {
				t.Helper()
				if _, err := w.app.db.ExecContext(t.Context(), `UPDATE users SET password_version = password_version + 1 WHERE id = $1`, a.id); err != nil {
					t.Error(err)
				}
			},
			"the credential goes": p.remove,
		} {
			t.Run(name+", "+change, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				a, rival := w.account(p.give), w.another()
				b := w.browser()
				first := a.challenged(b)
				w.after(p.recorded, func() {
					make(t, rival, a) // without the discard that follows a change: this order must hold alone
					a.bump(rival)
				})
				var got answer
				ran := w.statements(func() { got = p.finish(a, b, first) })
				got.refused(http.StatusUnauthorized, "second_step")
				w.wantLog(t, audit.KindChallengeRefused, "reason=factor_required")
				if w.events(audit.KindChallengeCompleted) != 0 {
					t.Error("the challenge completed")
				}
				for _, text := range ran {
					if strings.HasPrefix(text, "DELETE FROM goauth_challenges") || strings.Contains(text, "INTO goauth_families") {
						t.Errorf("a refused step ran %q", text)
					}
				}
				if a.sessionsLeft() != 0 {
					t.Error("a session was minted")
				}
			})
		}
	}
}

func TestSecondStep_ReplacesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	for name, p := range secondProofs() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(p.give)
			replaces(t, w, a, func(b *browser) { p.finish(a, b, a.challenged(b)).want(http.StatusOK) })
		})
	}
}

// RFC 6238, section 5.2.
func TestSecondStep_ReplayedCodeRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b, thief := w.browser(), w.browser()
	first := a.challenged(b)
	seen := a.code()
	b.post("/signin/totp", codeBody{Challenge: first, Code: seen}).want(http.StatusOK)
	thief.post("/signin/totp", codeBody{Challenge: a.challenged(thief), Code: seen}).refused(http.StatusUnauthorized, "second_step")
	w.wantLog(t, audit.KindTOTPRefused, "reason=replayed")
}

func TestSecondStep_PurposeBindsTheAssertion(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	b := w.browser()
	first := a.challenged(b)
	g := into[begun](b.post("/signin/factor/begin", factorBeginBody{Challenge: first}).want(http.StatusOK))
	signed := a.keys[0].assert(t, g.Options)
	next := a.challenged(b)
	b.post("/signin/factor/finish", factorFinishBody{Challenge: next, FlowID: g.FlowID, Response: signed}).refused(http.StatusUnauthorized, "second_step")
	a.keyAfterPassword(b, next, a.keys[0]).want(http.StatusOK)
}

func TestRecoveryCode_MessageQueuedBeforeTheSpend(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	b := w.browser()
	first, code := a.challenged(b), a.recoveryCode()
	undo := w.fail("INSERT INTO mail_queue", errInjected)
	b.post("/signin/recovery", codeBody{Challenge: first, Code: code}).refused(http.StatusInternalServerError, "fault")
	undo()
	if left := a.holdings().sheet.Remaining; left != 10 {
		t.Fatal("a code was burned that the owner is not told of")
	}
	b.post("/signin/recovery", codeBody{Challenge: first, Code: code}).want(http.StatusOK)
}

func TestRecoveryCode_OwnerIsTold(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	b := w.browser()
	got := into[signedIn](b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}).want(http.StatusOK))
	if !got.NewSheet || got.CodesLeft == nil || *got.CodesLeft != 9 {
		t.Errorf("a used code answers %+v, want the advice to make a new sheet and 9 left", got)
	}
	if sent := titles(w.mails()); len(sent) != 1 || sent[0] != noticeCodeUsed.Title {
		t.Errorf("a used code mails %q", sent)
	}
	b.post("/account/recovery/generate", stepUpBody{Proofs: a.prove(b, actionNewSheet, "")}).want(http.StatusOK)
	if sent := titles(w.mails()); len(sent) != 1 || sent[0] != noticeSheetAdded.Title {
		t.Errorf("a new sheet mails %q", sent)
	}
}

// closedPasswords uses up every budget of the password sign-in for an account and a client.
func closedPasswords(a *account, b *browser) {
	a.w.t.Helper()
	a.w.climb(a.address, a.w.app.cfg.Limits.Identifier.Stop+1)
	for range a.w.app.cfg.Limits.SourceNarrow.Max {
		b.post("/signin", signInBody{Address: strings.ToLower(codeAt(a.w.t, newTOTPSecret(), a.w.now())) + "@example.test", Typed: "wrong"})
	}
	b.post("/signin", signInBody{Address: "nobody@example.test", Typed: "wrong"}).refused(http.StatusTooManyRequests, "too_many")
}

func smallBudgets(l *limits) {
	l.Identifier = attempt.Thresholds{Friction: 1, Ceiling: 2, Stop: 3, Window: time.Hour}
	l.SourceNarrow = attempt.Limit{Max: 2, Window: time.Hour}
}

func TestRecovery_NotClosedByAPasswordBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(smallBudgets))
	a := w.account(withCode, withSheet)
	b := w.browser()
	first := a.challenged(b)
	closedPasswords(a, b)
	b.post("/signin/recovery", codeBody{Challenge: first, Code: a.recoveryCode()}).want(http.StatusOK)
	// And the way back from a lost password.
	c := w.browser()
	c.client = b.client
	c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("reset")
	c.post("/reset", resetBody{Link: link, Next: "another long passphrase"}).want(http.StatusOK)
}

func TestPasskeySignIn_NotClosedByAPasswordBudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(smallBudgets))
	a := w.account(withPasskey)
	b := w.browser()
	closedPasswords(a, b)
	a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	if !b.signedIn() {
		t.Fatal("no session")
	}
}

func TestSignIn_ConditionalKeyDoesNotCompletePassword(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSavedKey)
	b := w.browser()
	a.keyAfterPassword(b, a.challenged(b), a.keys[0]).refused(http.StatusUnauthorized, "second_step")
	a.signInWithKey(b, a.keys[0]).refused(http.StatusUnauthorized, "password_first")
	if a.sessionsLeft() != 0 {
		t.Fatal("a passkey nobody confirmed signs in")
	}
	b.post("/signin/totp", codeBody{Challenge: a.challenged(b), Code: a.code()}).want(http.StatusOK)
}
