package main

import (
	"crypto/rand"
	"net/http"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

func TestSetPassword_NeedsFreshProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, noPassword)
	b := a.signedIn() // a second ago, with a passkey that verified the user
	b.post("/account/password", passwordBody{Next: nextInput}).refused(http.StatusForbidden, "proof_needed")
	if a.user().Encoded != "" {
		t.Fatal("a sign-in set a first password")
	}
	out := into[outcome](b.post("/account/password", passwordBody{Next: nextInput, Proofs: a.keyProof(b, actionNewPhrase, "", a.keys[0])}).want(http.StatusOK))
	if out.SignInAgain || !b.signedIn() || slices.Contains(b.me().Methods, amr.PWD) {
		t.Errorf("the session goes on with %q: it never proved the password", b.me().Methods)
	}
	a.typed = nextInput
	a.signedIn()

	// Who proves the old password goes on with the new one.
	b.post("/account/password", passwordBody{Next: "short", Proofs: a.prove(b, actionNewPhrase, "")}).refused(http.StatusUnprocessableEntity, "password")
	c := w.account()
	d := c.signedIn()
	d.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: c.typed}}).want(http.StatusOK)
	if !d.signedIn() || !slices.Equal(d.me().Methods, []amr.Method{amr.PWD}) {
		t.Error("the session did not go on with the new password")
	}
}

func TestSetPassword_FactorHolderProvesTheFactor(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account(withCode)
	b := a.signedIn()
	before := a.user()
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusUnauthorized, "step_up")
	if a.user() != before {
		t.Fatal("whoever holds the password changed it on an account with two factors")
	}
	pol.mu.Lock()
	pol.sets = nil
	pol.mu.Unlock()
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: a.prove(b, actionNewPhrase, "")}).want(http.StatusOK)
	if len(pol.sets) != 1 || pol.sets[0].MinRunes != minOneOfTwo {
		t.Errorf("the policy saw %+v, want the minimum of one factor of two", pol.sets)
	}
}

func TestChange_KillsResetLinks(t *testing.T) {
	t.Parallel()
	for name, write := range passwordWrites() {
		if name == "reset" {
			continue // it spends the only live link itself: TestExample_PasswordReset
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey)
			b, c := a.signedIn(), w.browser()
			c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
			link, _ := w.mailed("reset")
			write(a, b)
			after := a.user()
			c.post("/reset", resetBody{Link: link, Next: "a passphrase from an old link"}).refused(http.StatusUnauthorized, "link")
			if a.user() != after {
				t.Fatal("a link from before the change reset the password after it")
			}
		})
	}
}

func TestChange_NotifiesTheSubject(t *testing.T) {
	t.Parallel()
	want := map[string]notice{
		"set": noticeChanged, "change": noticeChanged, "removal": noticeRemoved, "reset": noticeReset,
		"the operator sets": noticeChanged, "the operator ends": noticeInvalidated, "the operator removes it": noticeRemoved,
	}
	for name, write := range passwordWrites() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey)
			b := a.signedIn()
			w.mails()
			write(a, b)
			sent := w.mails()
			if len(sent) != 1 || sent[0].Title != want[name].Title || sent[0].To != a.address {
				t.Fatalf("the owner was sent %q, want %q", titles(sent), want[name].Title)
			}
		})
	}
}

func TestChange_LosesToConcurrentReset(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(), w.another()
	c := rival.browser()
	c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("reset")
	b := a.signedIn()
	// The proof is made, and the transaction of the change has not begun.
	w.after("UPDATE goauth_challenge_counters SET used = used - 1", func() {
		c.post("/reset", resetBody{Link: link, Next: "the passphrase of the owner"}).want(http.StatusOK)
	})
	b.post("/account/password", passwordBody{Next: "the passphrase of a thief", Proofs: proofs{Typed: a.typed}}).refused(http.StatusConflict, "moved")
	a.typed = "the passphrase of the owner"
	a.signedIn()
	if a.user().Version != 2 {
		t.Fatal("the change overwrote the reset")
	}
}

func TestRemovePassword_RefusesTheOnlyWayIn(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, has := range map[string][]credential{
		"nothing else": nil, "an authenticator": {withCode, withSheet}, "a key that shows presence": {withSecurityKey}, "a passkey nobody confirmed": {withCode, withSavedKey},
	} {
		a := w.account(has...)
		b := a.grafted()
		p := proofs{Typed: a.typed}
		if h := a.holdings(); h.secondFactor() {
			p = a.prove(b, actionDropPhrase, "")
		}
		b.post("/account/password/remove", stepUpBody{Proofs: p}).refused(http.StatusConflict, "only_way_in")
		if a.user().Encoded == "" {
			t.Errorf("%s: the password is gone", name)
		}
	}
	a := w.account(withPasskey)
	b := a.signedIn()
	b.post("/account/password/remove", stepUpBody{Proofs: a.prove(b, actionDropPhrase, "")}).want(http.StatusOK)
	if u := a.user(); u.Encoded != "" || u.Version != 2 {
		t.Fatalf("the password is at version %d", u.Version)
	}
	a.password(w.browser()).refused(http.StatusUnauthorized, "wrong")
	a.signInWithKey(w.browser(), a.keys[0]).want(http.StatusOK)
	b = w.browser()
	a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	b.post("/account/password/remove", stepUpBody{Proofs: a.keyProof(b, actionDropPhrase, "", a.keys[0])}).refused(http.StatusNotFound, "none")
}

// A password that is the only factor has 15 characters at least (NIST SP 800-63B-4,
// section 3.1.1.2), however it is written: by a change, a reset or the operator.
func TestPasswordAlone_EveryWriteAsksFifteenCharacters(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	short := rand.Text()[:minAlone-1]
	a := w.account()
	b := a.signedIn()
	b.post("/account/password", passwordBody{Next: short, Proofs: a.prove(b, actionNewPhrase, "")}).refused(http.StatusUnprocessableEntity, "password")
	b.post("/reset", resetBody{Link: a.resetLink(), Next: short}).refused(http.StatusUnprocessableEntity, "password")
	if err := w.app.operate(t.Context(), []string{"set-password", a.address}, stdin(short)); err == nil {
		t.Error("the operator set a password of 14 characters on an account with no second factor")
	}
	if v := a.user().Version; v != 1 {
		t.Fatalf("the password was written: version %d", v)
	}
}
