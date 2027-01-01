package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/hash"
)

const newInput = "a passphrase that is long enough"

func TestRegister_BudgetBeforeTheKDF(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(func(l *limits) { l.SignUps = attempt.Limit{Max: 1, Window: time.Hour} }))
	b := w.browser()
	b.post("/signup", signUpBody{Address: "one@example.test", Typed: newInput}).want(http.StatusAccepted)
	asked := pol.list.count()
	b.post("/signup", signUpBody{Address: "two@example.test", Typed: newInput}).refused(http.StatusTooManyRequests, "too_many")
	if ran := pol.take(); len(ran) != 1 || pol.list.count() != asked {
		t.Fatalf("over the budget the policy ran: %q in all, and the blocklist was asked %d times", ran, pol.list.count())
	}
}

// CWE-204: a sign-up tells nobody who has an account.
func TestRegister_DecoyHashesLikeANewAddress(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account()
	pol.take()
	b := w.browser()
	var got [2]answer
	var ran [2][]string
	for i, address := range []string{a.address, "new@example.test"} {
		before := pol.list.count()
		ran[i] = w.statements(func() { got[i] = b.post("/signup", signUpBody{Address: address, Typed: newInput}) })
		if policy := pol.take(); !slices.Equal(policy, []string{"hash"}) || pol.list.count() != before+1 {
			t.Errorf("%s: the policy ran %q and the blocklist was asked %d times", address, policy, pol.list.count()-before)
		}
	}
	got[0].want(http.StatusAccepted)
	alike(t, "sign-up", got[0], got[1])
	if !slices.Equal(ran[0], ran[1]) {
		t.Errorf("a taken address runs %q, a new one %q", ran[0], ran[1])
	}
}

func TestRegister_DecoyUsesTheRequestOnly(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	// The second factor would lower the minimum, if anybody looked at the account.
	a := w.account(withCode)
	b := w.browser()
	pol.mu.Lock()
	pol.sets = nil
	pol.mu.Unlock()
	fresh := strings.Repeat("n", len(a.address)-len("@example.test")) + "@example.test"
	for _, address := range []string{a.address, fresh} {
		b.post("/signup", signUpBody{Address: address, Typed: newInput}).want(http.StatusAccepted)
		b.post("/signup", signUpBody{Address: address, Typed: "too short"}).refused(http.StatusUnprocessableEntity, "password")
	}
	want := func(address string) hash.NewPassword {
		return hash.NewPassword{MinRunes: minAlone, Words: []string{address}}
	}
	for i, address := range []string{a.address, a.address, fresh, fresh} {
		if got := pol.sets[i]; got.MinRunes != want(address).MinRunes || !slices.Equal(got.Words, want(address).Words) {
			t.Errorf("%s: the policy saw %+v", address, got)
		}
	}
}

func TestRegister_TakenAddressIsTold(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	before := a.user()
	w.browser().post("/signup", signUpBody{Address: strings.ToUpper(a.address), Typed: newInput}).want(http.StatusAccepted)
	sent := w.mails()
	if len(sent) != 1 || sent[0].To != a.address || sent[0].Title != noticeTaken.Title {
		t.Fatalf("the owner was sent %+v", sent)
	}
	if strings.Contains(sent[0].Text, newInput) || strings.Contains(sent[0].Text, "/#") {
		t.Fatal("the message names a password or holds a link")
	}
	if a.user() != before {
		t.Fatal("a sign-up changed an account that was there")
	}
}

// Account pre-hijacking (CWE-287; Sudhodanan and Paverd, USENIX Security 2022): somebody
// signs up with another person's address first. That person signs up, or asks for a reset,
// and opens every link they are mailed. None may leave the account signing in with a
// password they never chose, and they get the account.
func TestRegister_EarlierSignUpCannotBeVerifiedByTheOwner(t *testing.T) {
	t.Parallel()
	const address = "owner@example.test"
	theirs := newInput + " of the stranger"
	signUp := func(b *browser, typed string) {
		b.post("/signup", signUpBody{Address: address, Typed: typed}).want(http.StatusAccepted)
	}
	ask := func(b *browser, path string) {
		b.post(path, addressBody{Address: address}).want(http.StatusAccepted)
	}
	for name, then := range map[string]func(stranger, owner *browser){
		"the owner signs up":         func(_, owner *browser) { signUp(owner, newInput) },
		"the owner asks for a reset": func(_, owner *browser) { ask(owner, "/reset/request") },
		"the stranger signs up once more": func(stranger, owner *browser) {
			signUp(owner, newInput)
			signUp(stranger, theirs)
		},
		"the stranger has a link sent after it": func(stranger, owner *browser) {
			signUp(owner, newInput)
			ask(stranger, "/verify-address/request")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			stranger, owner := w.browser(), w.browser()
			stranger.client, owner.client = "198.51.100.7:1", "192.0.2.55:1"
			signUp(stranger, theirs)
			then(stranger, owner)
			var reset bool
			for _, m := range w.mails() {
				if m.To != address {
					t.Fatalf("mail went to %s", m.To)
				}
				if strings.Contains(m.Text, "verify=") {
					link, _ := m.link(t, "verify")
					owner.post("/verify-address", verifyBody{Link: link, Typed: newInput}).want(http.StatusUnauthorized)
					owner.post("/verify-address", verifyBody{Link: link}).want(http.StatusUnauthorized)
				}
				if strings.Contains(m.Text, "reset=") {
					link, _ := m.link(t, "reset")
					// Of two such links the later one works.
					reset = owner.post("/reset", resetBody{Link: link, Next: newInput}).status == http.StatusOK || reset
				}
			}
			stranger.post("/signin", signInBody{Address: address, Typed: theirs}).refused(http.StatusUnauthorized, "wrong")
			if !reset {
				t.Fatal("no link gave the owner the account")
			}
			if got := into[signedIn](owner.post("/signin", signInBody{Address: address, Typed: newInput}).want(http.StatusOK)); !got.SignedIn {
				t.Fatalf("the owner's sign-in answers %+v", got)
			}
		})
	}
}

// The password that was compared is the one that the link makes a way in.
// Four spellings that mail systems take to one mailbox make one account at most and cost one
// budget (CWE-178).
func TestSignUp_SpellingsOfOneMailboxShareABudget_CWE178(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.LinkRecipient = attempt.Limit{Max: 1, Window: time.Hour} }))
	b := w.browser()
	for spelling, want := range map[string]int{
		"owner@xn--bcher-kva.test":    http.StatusAccepted,
		"owner@xn--bcher-kva.test.":   http.StatusAccepted,
		"owner@b\u00fccher.test":      http.StatusUnprocessableEntity,
		"owner@\uff42\u00fccher.test": http.StatusUnprocessableEntity,
	} {
		b.post("/signup", signUpBody{Address: spelling, Typed: nextInput}).want(want)
	}
	if sent := w.mails(); len(sent) != 1 || w.count("users") != 1 {
		t.Errorf("one mailbox got %d messages and has %d accounts", len(sent), w.count("users"))
	}
}

func TestVerifyAddress_PasswordChangedMeanwhileRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(unverified), w.another()
	b := w.browser()
	b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("verify")
	w.after("FROM users WHERE id", func() {
		// Without ending the link, which every write of a password does: this half must hold alone.
		if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET password_version = 2 WHERE id = $1`, a.id); err != nil {
			t.Error(err)
		}
	})
	b.post("/verify-address", verifyBody{Link: link, Typed: a.typed}).refused(http.StatusUnauthorized, "link")
	if a.user().Verified {
		t.Fatal("a password that nobody typed became a way in")
	}
}

func TestVerifyAddress_PasswordGuessesAreLimited(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.StepUpFirst = attempt.Limit{Max: 2, Window: time.Hour} }))
	a := w.account(unverified)
	b := w.browser()
	b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("verify")
	for range 2 {
		b.post("/verify-address", verifyBody{Link: link, Typed: "wrong"}).refused(http.StatusUnauthorized, "not_yours")
	}
	b.post("/verify-address", verifyBody{Link: link, Typed: a.typed}).refused(http.StatusTooManyRequests, "too_many")
	if a.user().Verified {
		t.Fatal("a guess over the budget was compared")
	}
}

// An account without a password has none that a stranger chose. It verifies its address
// first, and then sets one through a second link.
func TestVerifyAddress_WithoutAPassword(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, noPassword, unverified)
	b := w.browser()
	b.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("verify")
	b.post("/verify-address", verifyBody{Link: link}).want(http.StatusOK)
	if !a.user().Verified {
		t.Fatal("the address is not verified")
	}
	b.post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
}

// A stranger signs up with an address and a password of their own choosing, and signs in
// with them. The two answers do not say whether the address had an account (CWE-204).
func TestSignUp_ThenSignInDoesNotSayWhetherTheAddressWasTaken_CWE204(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, taken := range map[string]string{
		"verified":   w.account().address,
		"unverified": w.account(unverified).address,
		"disabled":   w.account(disabled).address,
		"passkey":    w.account(noPassword, withPasskey).address,
	} {
		var seen [2]answer
		for i, address := range []string{taken, "nobody-" + name + "@example.test"} {
			b := w.browser()
			b.client = someClient(t).String() + ":1"
			b.post("/signup", signUpBody{Address: address, Typed: newInput}).want(http.StatusAccepted)
			seen[i] = b.post("/signin", signInBody{Address: address, Typed: newInput}).refused(http.StatusUnauthorized, "wrong")
		}
		alike(t, name, seen[0], seen[1])
	}
}

// The stranger of the test above also reads their own mailbox. They have spent the budget of
// their network to the last letter but one, sign in with the address of somebody else, and ask
// for a letter to themselves. It comes whether or not the address had an account (CWE-204).
func TestSignUp_ThenSignInIsNotReadFromTheBudgetOfTheNetwork_CWE204(t *testing.T) {
	t.Parallel()
	for name, taken := range map[string]bool{"taken": true, "free": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, withLimits(func(l *limits) { l.LinkSource.Max = 2 }))
			own, address := w.account(), "somebody@example.test"
			if taken {
				address = w.account().address
			}
			b := w.browser()
			b.post("/signup", signUpBody{Address: address, Typed: newInput}).want(http.StatusAccepted)
			b.post("/reset/request", addressBody{Address: "nobody@example.test"}).want(http.StatusAccepted)
			b.post("/signin", signInBody{Address: address, Typed: newInput}).refused(http.StatusUnauthorized, "wrong")
			w.mails()
			b.post("/reset/request", addressBody{Address: own.address}).want(http.StatusAccepted)
			if sent := w.mails(); len(sent) != 1 || sent[0].To != own.address {
				t.Errorf("%d letters came, want the one to the stranger", len(sent))
			}
		})
	}
}
