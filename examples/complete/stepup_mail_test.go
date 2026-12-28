package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

// mailedStepUp signs in past the ceiling in b with the right password and returns the token
// of the link that is mailed.
func (a *account) mailedStepUp(b *browser) string {
	a.w.t.Helper()
	a.w.climb(a.address, a.w.app.cfg.Limits.Identifier.Ceiling)
	return a.stepUpAgain(b)
}

func (a *account) stepUpAgain(b *browser) string {
	a.w.t.Helper()
	b.client = someClient(a.w.t).String() + ":1"
	if got := into[signedIn](a.password(b).want(http.StatusOK)); got.CheckMail == "" || got.SignedIn {
		a.w.t.Fatalf("past the ceiling a sign-in answers %+v", got)
	}
	link, _ := a.w.mailed("step-up")
	return link
}

// marked reports whether the next sign-in with the password is still answered past the
// ceiling.
func (a *account) marked() bool {
	a.w.t.Helper()
	b := a.w.browser()
	b.client = someClient(a.w.t).String() + ":1"
	return into[signedIn](b.post("/signin", signInBody{Address: a.address, Typed: "wrong"})).CheckMail != ""
}

func TestStepUpWorker_UnflaggedRowSendsNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	w.climb(a.address, 2)
	w.browser().post("/signin", signInBody{Address: a.address, Typed: "wrong"}).want(http.StatusOK)
	if n := w.count("mail_queue"); n != 1 {
		t.Fatalf("%d rows are queued, want 1", n)
	}
	if sent := w.mails(); len(sent) != 0 {
		t.Fatalf("a wrong password mails %q", titles(sent))
	}
	if w.count("mail_queue") != 0 || w.count("goauth_tokens") != 0 {
		t.Fatal("the row of a wrong password stays, or made a token")
	}
}

func TestStepUpWorker_OverBudgetKeepsEarlierToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling), withLimits(func(l *limits) { l.StepUpMail = attempt.Limit{Max: 1, Window: time.Hour} }))
	a := w.account()
	b := w.browser()
	link := a.mailedStepUp(b)
	other := w.browser()
	other.client = "192.0.2.77:1"
	a.password(other).want(http.StatusOK)
	if sent := w.mails(); len(sent) != 0 {
		t.Fatalf("over its budget the worker sent %q", titles(sent))
	}
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
	if !b.signedIn() {
		t.Fatal("the link mailed before the budget was full does not sign in")
	}
}

// CWE-352: a link that worked in any browser would sign the owner in for whoever typed the
// password.
func TestStepUp_AnotherBrowserRefusedAndTokenKept(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a, someone := w.account(), w.account()
	b := w.browser()
	link := a.mailedStepUp(b)
	w.browser().post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "link")
	stranger := w.browser()
	someone.mailedStepUp(stranger) // this browser has a cookie of its own
	stranger.post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "link")
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
	if got := b.me().Address; got != a.address {
		t.Fatalf("signed in as %s", got)
	}
}

func TestStepUp_ReplayRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	b := w.browser()
	link := a.mailedStepUp(b)
	again := b.copied()
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
	if b.jar[browserCookie] != "" {
		t.Error("the cookie of the browser outlives its link")
	}
	again.post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "link")
}

func TestStepUp_ExpiredRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	// The clock stands, so that the last microsecond is one.
	at := time.Now().UTC().Truncate(time.Microsecond)
	w.app.now = func() time.Time { return at }
	a := w.account()
	b := w.browser()
	link := a.mailedStepUp(b)
	end := at.Add(ttlStepUp)
	at = end
	b.copied().post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "link")
	at = end.Add(-time.Microsecond)
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
}

func TestStepUp_LiftsEveryIdentifier(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	b := w.browser()
	link := a.mailedStepUp(b)
	if n := w.count("goauth_attempt_marks"); n != 1 {
		t.Fatalf("%d marks, want 1", n)
	}
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
	if n := w.count("goauth_attempt_marks"); n != 0 {
		t.Fatalf("%d identifiers of the account are still marked", n)
	}
}

func TestLift_AfterStepUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	b := w.browser()
	b.post("/signin/step-up", linkBody{Link: a.mailedStepUp(b)}).want(http.StatusOK)
	next := w.browser()
	next.client = b.client
	if got := into[signedIn](a.password(next).want(http.StatusOK)); !got.SignedIn {
		t.Fatalf("after the step-up a plain sign-in answers %+v", got)
	}
}

func TestStepUp_RefusedOrChangedSinceLiftsNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(a *account)
		status int
		code   string
	}{
		"a disabled account":      {disabled, http.StatusForbidden, codeDisabled},
		"a new password version":  {func(a *account) { a.set("password_version", 2) }, http.StatusUnauthorized, "link"},
		"an invalidated password": {func(a *account) { a.set("password_invalidated", 1) }, http.StatusUnauthorized, "link"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, withLimits(lowCeiling))
			a := w.account()
			b := w.browser()
			link := a.mailedStepUp(b)
			tc.change(a)
			b.post("/signin/step-up", linkBody{Link: link}).refused(tc.status, tc.code)
			if n := w.events(audit.KindTokenConsumed); n != 1 {
				t.Fatalf("the link was consumed %d times: the test does not reach the checks after it", n)
			}
			if !a.marked() || w.events(audit.KindStepUpLifted) != 0 {
				t.Error("a refused step-up lifts the mark")
			}
			if a.sessionsLeft() != 0 {
				t.Error("a session was minted")
			}
		})
	}
}

// CWE-640: a link that outlived a change of the address acts for whoever holds the mailbox
// the account has left.
func TestStepUp_AddressChangedSinceIssueRefused(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]string{"before the click": "", "before the token is consumed": "FROM users WHERE id"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, withLimits(lowCeiling))
			a, rival := w.account(withCode), w.another()
			b := w.browser()
			link := a.mailedStepUp(b)
			moved := func() {
				// The links of the account are left alone: this check must hold alone.
				if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET address = 'moved@example.test' WHERE id = $1`, a.id); err != nil {
					t.Error(err)
				}
			}
			spent := 0
			if before == "" {
				moved()
			} else {
				spent = 1
				w.after(before, moved) // the read of the check, and before the consume
			}
			got := b.post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "link")
			if len(got.cookies) != 0 {
				t.Errorf("a refusal sets %q", cookieShapes(got))
			}
			if n := w.count("goauth_tokens WHERE used_at IS NOT NULL"); n != spent {
				t.Errorf("%d links are spent, want %d", n, spent)
			}
			if w.count("goauth_challenges") != 0 || w.count("goauth_attempt_marks") != 1 {
				t.Error("a challenge began, or the mark was lifted")
			}
		})
	}
}

// The fingerprint of the session is the one read before the password was compared. One read
// at the click would sign in someone whose first factor was right on another account state.
func TestStepUp_SinceIsTheCompare(t *testing.T) {
	t.Parallel()
	t.Run("the authenticator went", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, withLimits(lowCeiling))
		a := w.account(withCode)
		b := w.browser()
		link := a.mailedStepUp(b)
		if err := w.app.totps.Remove(t.Context(), w.app.unbound.totp, a.id, w.now()); err != nil {
			t.Fatal(err)
		}
		a.bump(w)
		b.post("/signin/step-up", linkBody{Link: link}).refused(http.StatusUnauthorized, "wrong")
		w.wantLog(t, audit.KindTokenConsumed, "reason=credential_changed")
		if a.sessionsLeft() != 0 {
			t.Fatal("a session was minted")
		}
	})
	t.Run("an authenticator came", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, withLimits(lowCeiling))
		a := w.account()
		b := w.browser()
		link := a.mailedStepUp(b)
		withCode(a)
		a.bump(w)
		first := into[signedIn](b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK))
		if first.Challenge == "" {
			t.Fatal("no challenge began")
		}
		b.post("/signin/totp", codeBody{Challenge: first.Challenge, Code: a.code()}).refused(http.StatusUnauthorized, "second_step")
		w.wantLog(t, audit.KindTokenConsumed, "reason=credential_changed")
		w.wantLog(t, audit.KindChallengeCompleted, "")
		if a.sessionsLeft() != 0 {
			t.Fatal("a session was minted")
		}
	})
}

func TestStepUp_ReplacesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	replaces(t, w, a, func(b *browser) {
		b.post("/signin/step-up", linkBody{Link: a.mailedStepUp(b)}).want(http.StatusOK)
	})
}

func TestStepUp_AuthTimeIsTheCompare(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	b := w.browser()
	from := w.now()
	link := a.mailedStepUp(b)
	to := w.now()
	w.shared.clock.advance(9 * time.Minute)
	b.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)
	if at := b.me().AuthTime; at.Before(from.Truncate(time.Microsecond)) || at.After(to) {
		t.Fatalf("AuthTime is %v, and the password was typed between %v and %v", at, from, to)
	}
}

func TestStepUp_SecondFactorStillAsked(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account(withCode)
	b := w.browser()
	got := b.post("/signin/step-up", linkBody{Link: a.mailedStepUp(b)}).want(http.StatusOK)
	first := into[signedIn](got)
	if first.SignedIn || first.Challenge == "" || got.session() != "" {
		t.Fatalf("the mailed link stands in for the second factor: %+v", first)
	}
	b.post("/signin/totp", codeBody{Challenge: first.Challenge, Code: a.code()}).want(http.StatusOK)
	if !b.signedIn() {
		t.Fatal("the second step signs nobody in")
	}
}

// A closed account is mailed no link.
func TestStepUpWorker_ClosedAccountGetsNoLink(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(disabled)
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	if sent := w.mails(); len(sent) != 0 {
		t.Fatalf("a closed account was mailed %q", titles(sent))
	}
}
