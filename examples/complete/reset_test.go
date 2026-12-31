package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
)

// resetLink asks for a reset link and returns its token.
func (a *account) resetLink() string {
	a.w.t.Helper()
	a.w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := a.w.mailed("reset")
	return link
}

// The statements by which the order of a reset is read from the log.
var resetSteps = []struct{ name, text string }{
	{"check", "FROM goauth_tokens WHERE digest IN"},
	{"hash", "-- hash"},
	{"begin", "BEGIN"},
	{"user row", "UPDATE users SET credential_epoch = credential_epoch WHERE"},
	{"consume", "UPDATE goauth_tokens SET used_at = ? WHERE digest IN"},
	{"invalidate", "UPDATE goauth_tokens SET used_at = ? WHERE purpose"},
	{"write", "UPDATE users SET password = ?, password_version"},
	{"owed", "INSERT INTO owed_revokes"},
	{"commit", "COMMIT"},
	{"revoke", revokeAll},
}

// resetOrder is the steps of a reset, each named once in a row.
func resetOrder(ran []string) []string {
	var out []string
	for _, text := range ran {
		if strings.HasPrefix(text, "INSERT INTO goauth_subjects") {
			continue // the lock of the library, which names the table of what it is for
		}
		for _, s := range resetSteps {
			if (text == s.text || s.name != "begin" && strings.Contains(text, s.text)) && (len(out) == 0 || out[len(out)-1] != s.name) {
				out = append(out, s.name)
			}
		}
	}
	// What follows the commit of the change is the lift, in calls of its own.
	for i := range out {
		if out[i] == "commit" && !slices.Contains(out[i+1:], "revoke") && !slices.Contains(out[i+1:], "write") {
			return out[:i+1]
		}
	}
	return out
}

// noted writes the key derivation into the log of the statements, to see its place.
type noted struct {
	hashing
	w *wrapper
}

func TestExample_PasswordReset(t *testing.T) {
	t.Parallel()
	t.Run("one database", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.app.hashing = noted{quickPolicy{}, w.w}
		a := w.account(withCode, withSheet)
		b := a.signedIn()
		link := a.resetLink()
		first := a.challenged(w.browser())
		w.climb(a.address, w.app.cfg.Limits.Identifier.Ceiling+1) // marked: the reset must lift it
		if n := w.count("goauth_challenges"); n != 1 || w.count("goauth_attempt_marks") != 1 {
			t.Fatal("the set-up of this test did not come about")
		}
		var got answer
		c := w.browser()
		ran := w.statements(func() { got = c.post("/reset", resetBody{Link: link, Next: nextInput}) })
		got.want(http.StatusOK)
		if order := resetOrder(ran); !slices.Equal(order, []string{"check", "hash", "begin", "user row", "consume", "invalidate", "write", "revoke", "commit"}) {
			t.Errorf("the order is %q", order)
		}
		if len(got.cookies) != 0 || a.sessionsLeft() != 0 || b.signedIn() {
			t.Error("a reset signs somebody in, or leaves a session")
		}
		if n := w.count("goauth_challenges") + w.count("goauth_attempt_marks"); n != 0 {
			t.Errorf("%d challenges and marks are left", n)
		}
		w.browser().post("/signin/totp", codeBody{Challenge: first, Code: a.code()}).refused(http.StatusUnauthorized, "second_step")
		if !a.user().Review {
			t.Error("the review flag is not set")
		}
		if h := a.holdings(); h.code == nil || h.sheet == nil {
			t.Error("a reset removed a second factor")
		}
		c.post("/reset", resetBody{Link: link, Next: "once more, with the same link"}).refused(http.StatusUnauthorized, "link")
		a.typed = nextInput
		d := a.signedIn()
		if !d.me().Review {
			t.Error("the first session after a reset does not ask for a review")
		}
		d.post("/account/review", struct{}{}).want(http.StatusOK)
		if d.me().Review {
			t.Error("the review does not end")
		}
	})
	t.Run("two databases", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, splitSessions)
		w.app.hashing = noted{quickPolicy{}, w.w}
		a := w.account()
		a.signedIn()
		link := a.resetLink()
		undo := w.fail("UPDATE users SET password = ?, password_version", errInjected)
		w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusInternalServerError, "fault")
		undo()
		w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusUnauthorized, "link")
		if u := a.user(); u.Version != 1 {
			t.Fatal("the write that failed changed the password")
		}
		a.signedIn()

		link = a.resetLink()
		ran := w.statements(func() { w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK) })
		order := resetOrder(ran)
		if want := []string{"check", "hash", "begin", "consume", "commit", "begin", "user row", "invalidate", "write", "owed", "commit", "begin", "revoke", "commit"}; !slices.Equal(order, want) {
			t.Errorf("the order is %q, want %q", order, want)
		}
		if a.sessionsLeft() != 0 || w.count("owed_revokes") != 0 {
			t.Error("a session is left, or its revoke is owed")
		}
	})
}

func TestReset_BadTokenRunsNoKDF(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account()
	link := a.resetLink()
	pol.take()
	asked := pol.list.count()
	for _, bad := range []string{"", "garbage", strings.Repeat("A", 43), link + "A", link[:len(link)-1]} {
		w.browser().post("/reset", resetBody{Link: bad, Next: nextInput}).refused(http.StatusUnauthorized, "link")
	}
	if ran := pol.take(); len(ran) != 0 || pol.list.count() != asked {
		t.Fatalf("a bad token runs %q and asks the blocklist %d times", ran, pol.list.count()-asked)
	}
}

func TestReset_RefusedPasswordKeepsTheLink(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account()
	link := a.resetLink()
	b := w.browser()
	for _, bad := range []string{"short", commonInput, "a NUL inside \x00 the passphrase", strings.Repeat("long", 400)} {
		b.post("/reset", resetBody{Link: link, Next: bad}).refused(http.StatusUnprocessableEntity, "password")
	}
	b.post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
}

func TestReset_AddressChangedSinceIssueRefused(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]bool{"before the click": false, "before the transaction": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a, rival := w.account(), w.another()
			link := a.resetLink()
			moved := func() {
				if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET address = 'moved@example.test' WHERE id = $1`, a.id); err != nil {
					t.Error(err)
				}
			}
			if late {
				w.after("FROM users WHERE id", moved)
			} else {
				moved()
			}
			w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusUnauthorized, "link")
			if a.user().Version != 1 {
				t.Fatal("the holder of the former mailbox set a password")
			}
			if n := w.count("goauth_tokens WHERE used_at IS NOT NULL"); n != 0 {
				t.Error("the link is spent")
			}
		})
	}
}

func TestReset_LosesToConcurrentChange(t *testing.T) {
	t.Parallel()
	t.Run("a change before the transaction", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		link := a.resetLink()
		var changed string
		w.after("FROM users WHERE id", func() {
			// Without ending the link: the version is what must refuse here.
			u := rival.user(a.id)
			if ok, err := writePassword(t.Context(), rival.app.db, u.ID, u.Address, u.Version, "changed"); err != nil || !ok {
				t.Errorf("write a password: %t, %v", ok, err)
			}
			a.bump(rival)
			changed = rival.user(a.id).Encoded
		})
		w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusConflict, "moved")
		if a.user().Encoded != changed {
			t.Fatal("the reset overwrote a change that landed first")
		}
		if n := w.count("goauth_tokens WHERE used_at IS NOT NULL"); n != 0 {
			t.Error("the link of a reset that failed is spent")
		}
	})
	t.Run("a change after the consume waits and is refused", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		link := a.resetLink()
		h := w.hold("UPDATE goauth_tokens SET used_at = ? WHERE digest IN")
		reset := started(func() answer { return w.browser().post("/reset", resetBody{Link: link, Next: nextInput}) })
		h.wait(t)
		// It has read the account as it was, and stands at its first write.
		change := w.blocked(h, rival, func() answer {
			u := rival.user(a.id)
			return answered(rival.app.operatorSet(t.Context(), &u, "the passphrase of another change"))
		})
		h.release()
		reset.join(t).want(http.StatusOK)
		if got := change.join(t); got.status == http.StatusOK || string(got.body) != errMoved.Error() {
			t.Fatalf("the change answers %d %s", got.status, got.body)
		}
		a.typed = nextInput
		a.signedIn()
	})
}

// SQLite has one writer, so only a server can end this in a deadlock. The reverted form
// spends the link before it takes the row of the user.
func TestReset_AndChangeNeverDeadlock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(), w.another()
	link := a.resetLink()
	// Were it not the user's row that a reset takes first, the change would have that row now
	// and wait for the one the reset has.
	h := w.holdFirst()
	reset := started(func() answer { return w.browser().post("/reset", resetBody{Link: link, Next: nextInput}) })
	h.wait(t)
	change := w.blocked(h, rival, func() answer {
		u := rival.user(a.id)
		return answered(rival.app.operatorSet(t.Context(), &u, "the passphrase of another change"))
	})
	h.release()
	reset.join(t).want(http.StatusOK)
	if got := change.join(t); got.status == http.StatusOK || string(got.body) != errMoved.Error() {
		t.Fatalf("the change answers %d %s, want that the account moved", got.status, got.body)
	}
}

func TestReset_SplitStoreErrorsFailTheRequest(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"invalidation": "UPDATE goauth_tokens SET used_at = ? WHERE purpose",
		"write":        "UPDATE users SET password = ?, password_version",
		"revoke":       revokeAll,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, splitSessions)
			a := w.account()
			b := a.signedIn()
			link := a.resetLink()
			undo := w.fail(text, errInjected)
			w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusInternalServerError, "fault")
			undo()
			if name != "revoke" {
				if a.user().Version != 1 || !b.signedIn() {
					t.Error("half of the reset happened")
				}
				return
			}
			if b.signedIn() || w.count("owed_revokes") != 1 {
				t.Error("the session goes on, or nobody will end it")
			}
			if err := w.app.work(t.Context()); err != nil || a.sessionsLeft() != 0 {
				t.Errorf("the owed revoke: %v, and %d sessions left", err, a.sessionsLeft())
			}
		})
	}
}

// Whoever knows only the password plants nothing that outlives a reset.
func TestReset_FactorPlantedOnPasswordOnlyAccount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	thief := a.signedIn()
	p := proofs{Typed: a.typed}
	thief.post("/account/totp/begin", stepUpBody{Proofs: p}).want(http.StatusAccepted)
	thief.post("/account/totp/confirm", confirmCodeBody{Code: "000000"}).refused(http.StatusUnauthorized, "code")
	thief.post("/account/passkeys/begin", addKeyBody{Proofs: p}).want(http.StatusAccepted)
	thief.post("/account/passkeys/begin", addKeyBody{SecurityKey: true, Proofs: p}).want(http.StatusAccepted)
	thief.post("/account/recovery/generate", stepUpBody{Proofs: p}).want(http.StatusAccepted)
	thief.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: p}).want(http.StatusAccepted)
	thief.post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")
	if h := a.holdings(); h.secondFactor() || h.sheet != nil || len(h.links) != 0 || h.user.Epoch != 1 || w.count("goauth_totp")+w.count("opened") != 0 {
		t.Fatal("the password alone planted a factor")
	}
	w.mails()
	w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	if got := into[signedIn](a.password(w.browser()).want(http.StatusOK)); !got.SignedIn {
		t.Fatal("the owner cannot sign in with the new password alone")
	}
	if thief.signedIn() {
		t.Fatal("the thief is still signed in")
	}
}

func TestReset_PlantedPasskeyShownAndRemovable(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withSheet) // it was planted
	w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	b := w.browser()
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}).want(http.StatusOK)
	shown := b.me()
	if !shown.Review || len(shown.Passkeys) != 1 || shown.Passkeys[0].ID != a.keys[0].id {
		t.Fatalf("the settings show %+v", shown)
	}
	b.post("/account/passkeys/remove", keyBody{Key: shown.Passkeys[0].ID, Proofs: proofs{Typed: a.typed, Recovery: a.recoveryCode()}}).want(http.StatusOK)
	a.signInWithKey(w.browser(), a.keys[0]).refused(http.StatusUnauthorized, "passkey")
}

func TestPasswordReset_LiftsEveryIdentifier(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account()
	link := a.resetLink()
	w.climb(a.address, 3)
	b := w.browser()
	b.post("/reset", resetBody{Link: link, Next: "short"}).refused(http.StatusUnprocessableEntity, "password")
	undo := w.fail("UPDATE users SET password = ?, password_version", errInjected)
	b.post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusInternalServerError, "fault")
	undo()
	if n := w.count("goauth_attempt_marks"); n != 1 || w.events(audit.KindStepUpLifted) != 0 {
		t.Fatal("a reset that did not complete lifts the step-up")
	}
	b.post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
	if n := w.count("goauth_attempt_marks"); n != 0 {
		t.Fatalf("%d identifiers are still marked", n)
	}
	a.typed = nextInput
	if got := into[signedIn](a.password(b).want(http.StatusOK)); !got.SignedIn {
		t.Errorf("after the reset a sign-in answers %+v", got)
	}
}

// CWE-287: a passkey planted before the reset signs in by itself until the owner removes it.
// It must not take down the notice that shows it to the owner.
func TestReset_PlantedPasskeyCannotEndTheReview(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withSheet)
	w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	planted := w.browser()
	a.signInWithKey(planted, a.keys[0]).want(http.StatusOK)
	planted.post("/account/review", struct{}{}).refused(http.StatusForbidden, "password_first")
	if !a.user().Review {
		t.Fatal("the planted passkey ended the review")
	}
	owner := w.browser()
	owner.post("/signin/recovery", codeBody{Challenge: a.challenged(owner), Code: a.recoveryCode()}).want(http.StatusOK)
	owner.post("/account/review", struct{}{}).want(http.StatusOK)
	if a.user().Review {
		t.Fatal("the owner cannot end the review")
	}
}
