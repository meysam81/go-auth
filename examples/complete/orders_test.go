package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Each request is stopped between its reads and its writes while the owner erases the account
// and somebody signs the same address up again. Nothing of the erased account acts afterwards.
func TestErase_NothingOfAnErasedAccountActs(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		has   []credential
		after string
		ready func(a *account, b *browser) func() answer
	}{
		"a reset": {nil, "FROM goauth_tokens WHERE digest IN", func(a *account, b *browser) func() answer {
			in := resetBody{Link: a.resetLink(), Next: nextInput}
			return func() answer { return b.post("/reset", in) }
		}},
		"a reset before its write": {nil, "FROM goauth_recovery", func(a *account, b *browser) func() answer {
			in := resetBody{Link: a.resetLink(), Next: nextInput}
			return func() answer { return b.post("/reset", in) }
		}},
		"a second step before the proof": {[]credential{withCode}, "FROM goauth_recovery", func(a *account, b *browser) func() answer {
			in := codeBody{Challenge: a.challenged(b), Code: a.code()}
			return func() answer { return b.post("/signin/totp", in) }
		}},
		"a passkey finish": {[]credential{withCode, withSheet}, "SELECT family, action, epoch, expires_at FROM opened", func(a *account, b *browser) func() answer {
			a.signIn(b)
			g := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK)).Passkey
			in := keyFinishBody{FlowID: g.FlowID, Response: newKey(a.w.t, passkeyConfig).create(a.w.t, g.Options)}
			return func() answer { return b.post("/account/passkeys/finish", in) }
		}},
		"a federated sign-in": {[]credential{withLink}, "FROM links WHERE provider", func(_ *account, b *browser) func() answer {
			in := redeemBody{Code: b.codeFrom(providerID)}
			return func() answer { return b.post("/federated/redeem", in) }
		}},
		"a second step": {[]credential{withCode}, "FROM goauth_challenges", func(a *account, b *browser) func() answer {
			in := codeBody{Challenge: a.challenged(b), Code: a.code()}
			return func() answer { return b.post("/signin/totp", in) }
		}},
		"a recovery step": {[]credential{withCode, withSheet}, "FROM goauth_challenges", func(a *account, b *browser) func() answer {
			in := codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}
			return func() answer { return b.post("/signin/recovery", in) }
		}},
	}
	for name, c := range cases {
		for where, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
			t.Run(name+", "+where, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, opts...)
				a, rival := w.account(c.has...), w.another()
				owner := a.signedIn().on(rival)
				b := w.browser()
				send := c.ready(a, b)
				p := a.prove(owner, actionDelete, "")
				ran := false
				w.after(c.after, func() {
					ran = true
					owner.post("/account/delete", stepUpBody{Proofs: p}).want(http.StatusOK)
					rival.browser().post("/signup", signUpBody{Address: a.address, Typed: nextInput}).want(http.StatusAccepted)
				})
				got := send()
				if !ran {
					t.Fatal("the request was not held")
				}
				if set := got.session(); set != "" && b.signedIn() {
					t.Errorf("a session of the erased account: %d %s", got.status, got.body)
				}
				if a.sessionsLeft() != 0 {
					t.Error("the erased account has a session")
				}
				if n := w.count("users"); n != 1 {
					t.Errorf("%d users, want the new one alone", n)
				}
				if n := w.count("links") + w.count("goauth_webauthn_credentials"); n != 0 {
					t.Errorf("%d links and passkeys outlive the account", n)
				}
				if n := w.count("users WHERE verified = 1"); n != 0 {
					t.Error("the new account was verified by the old one's request")
				}
				for _, m := range w.mails() {
					if m.Title != noticeDeleted.Title && m.Title != "Verify your address" {
						t.Errorf("after the erasure %q was mailed", m.Title)
					}
				}
			})
		}
	}
}

// A passkey of one factor account is confirmed by cookie and ticket alone, outside the session
// middleware. A reset whose revoke is owed must end that too.
func TestConfirmKey_AfterAResetWithAnOwedRevoke(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions)
	a := w.account()
	b := a.signedIn()
	confirm := a.firstKey(b)
	link := a.resetLink()
	undo := w.fail(revokeAll, errInjected)
	w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusInternalServerError)
	if got := b.copied().post("/account/passkeys/confirm", assertionBody{Response: confirm}); got.status == http.StatusOK {
		t.Errorf("confirmed while the revoke is owed: %s", got.body)
	}
	undo()
	got := b.post("/account/passkeys/confirm", assertionBody{Response: confirm})
	if got.status == http.StatusOK || b.signedIn() {
		t.Errorf("a session from before the reset goes on: %d %s", got.status, got.body)
	}
}

// With nothing but the cookie of a session, no route adds or removes something that signs in.
func TestSession_AloneChangesNoSignInCredential(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet, withPasskey, withLink)
	owner := a.signedIn()
	stolen := owner.copied()
	link := a.firstLink()
	held := func() string {
		h := a.holdings()
		var confirmed int
		for i := range h.keys {
			if usable(&h.keys[i]) {
				confirmed++
			}
		}
		return h.user.Encoded + h.code.ID + h.sheet.SheetID + fmt.Sprint(confirmed, len(h.links))
	}
	before := held()
	for path, body := range map[string]any{
		"/account/totp/begin":                         stepUpBody{},
		"/account/totp/confirm":                       confirmCodeBody{Code: "000000"},
		"/account/totp/remove":                        stepUpBody{},
		"/account/passkeys/begin":                     addKeyBody{},
		"/account/passkeys/remove":                    keyBody{Key: a.keys[0].id},
		"/account/passkeys/clear-mark":                keyBody{Key: a.keys[0].id},
		"/account/passkeys/conditional/confirm/begin": keyBody{Key: a.keys[0].id},
		"/account/identities/begin":                   linkBeginBody{Provider: providerID},
		"/account/identities/remove":                  unlinkBody{Identity: link},
		"/account/recovery/generate":                  stepUpBody{},
		"/account/recovery/remove":                    stepUpBody{},
		"/account/password":                           passwordBody{Next: nextInput},
		"/account/password/remove":                    stepUpBody{},
		"/account/delete":                             stepUpBody{},
		"/account/mailbox":                            mailboxBody{Link: "x", Action: actionAddCode},
		"/account/review":                             struct{}{},
	} {
		if got := stolen.post(path, body); got.status == http.StatusOK && path != "/account/review" {
			t.Errorf("%s answers %d %s", path, got.status, got.body)
		}
	}
	// The one that needs no proof: the browser saves a passkey by itself. It signs nobody in.
	saved := into[enrolled](stolen.post(saveBegin, struct{}{}).want(http.StatusOK)).Passkey
	k := newKey(t, passkeyConfig)
	stolen.post("/account/passkeys/conditional/finish", keyFinishBody{FlowID: saved.FlowID, Response: k.create(t, saved.Options)}).want(http.StatusOK)
	c := w.browser()
	g := into[begun](c.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
	if got := c.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: k.assert(t, g.Options)}); got.status == http.StatusOK {
		t.Error("the planted passkey signs in")
	}
	d := w.browser()
	if got := a.keyAfterPassword(d, a.challenged(d), k); got.status == http.StatusOK {
		t.Error("the planted passkey is a second factor")
	}
	p := a.keyProof(stolen, actionDropPhrase, "", k)
	p.Typed = a.typed
	if got := stolen.post("/account/password/remove", stepUpBody{Proofs: p}); got.status == http.StatusOK {
		t.Error("the planted passkey steps up")
	}
	if after := held(); after != before {
		t.Error("something that signs in changed")
	}
}

// Unlinked between the check of the holdings and the mint: no session.
func TestFederatedSignIn_UnlinkedDuringTheMint(t *testing.T) {
	t.Parallel()
	for _, after := range []string{"FROM links WHERE provider", "INSERT INTO goauth_families"} {
		w := newWorld(t)
		a, rival := w.account(withLink), w.another()
		owner := a.signedIn().on(rival)
		id := a.firstLink()
		p := proofs{Typed: a.typed}
		b := w.browser()
		code := b.codeFrom(providerID)
		ran := false
		w.after(after, func() {
			ran = true
			owner.post("/account/identities/remove", unlinkBody{Identity: id, Proofs: p}).want(http.StatusOK)
		})
		got := b.redeem(code)
		if !ran {
			t.Fatalf("%s: not held", after)
		}
		if got.status == http.StatusOK || b.signedIn() {
			t.Errorf("%s: an unlinked identity signs in: %d %s", after, got.status, got.body)
		}
	}
}

// An address verification that is past its check while the address is proved by a reset, the
// account erased and the address signed up again.
func TestErase_VerificationOfAnErasedAccount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(unverified), w.another()
	rival.browser().post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := rival.mailed("verify")
	ran := false
	w.after("FROM goauth_tokens WHERE digest IN", func() {
		ran = true
		rival.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		reset, _ := rival.mailed("reset")
		rival.browser().post("/reset", resetBody{Link: reset, Next: nextInput}).want(http.StatusOK)
		a.typed = nextInput
		owner := rival.browser()
		owner.post("/signin", signInBody{Address: a.address, Typed: nextInput}).want(http.StatusOK)
		owner.post("/account/delete", stepUpBody{Proofs: proofs{Typed: nextInput}}).want(http.StatusOK)
		rival.browser().post("/signup", signUpBody{Address: a.address, Typed: nextInput}).want(http.StatusAccepted)
	})
	got := w.browser().post("/verify-address", verifyBody{Link: link, Typed: a.typed})
	if !ran {
		t.Fatal("the request was not held")
	}
	if got.status == http.StatusOK || w.count("users WHERE verified = 1") != 0 {
		t.Errorf("an old link acts: %d %s", got.status, got.body)
	}
}

// Unknown, unverified, disabled and erasing addresses are told apart by nothing in the answers
// that need no proof.
func TestExample_ClosedAccountsAnsweredAlike(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	addresses := map[string]string{
		"unknown":    "nobody-here@example.test",
		"unverified": w.account(unverified).address,
		"disabled":   w.account(disabled).address,
		"erasing":    w.account(func(a *account) { a.set("disabled", erasing) }).address,
		"active":     w.account().address,
	}
	for path, body := range map[string]func(string) any{
		"/signin":                 func(at string) any { return signInBody{Address: at, Typed: "not the right one at all"} },
		"/signup":                 func(at string) any { return signUpBody{Address: at, Typed: nextInput} },
		"/reset/request":          func(at string) any { return addressBody{Address: at} },
		"/verify-address/request": func(at string) any { return addressBody{Address: at} },
	} {
		// A sign-up makes an unknown address known, so each path gets one of its own.
		addresses["unknown"] = "nobody" + strings.ReplaceAll(path, "/", "-") + "@example.test"
		var want string
		for name, at := range addresses {
			b := w.browser()
			b.client = someClient(t).String() + ":1"
			got := b.post(path, body(at))
			seen := fmt.Sprintf("%d %s cookies=%d", got.status, got.body, len(got.header.Values("Set-Cookie")))
			if want == "" {
				want = seen
			} else if seen != want {
				t.Errorf("%s %s: %s, another answers %s", path, name, seen, want)
			}
		}
	}
}

// Wrong codes through restarts of both ways in, with recovery codes in between, stay below the
// count that turns the authenticator off.
func TestSecondStep_RestartsAndRecoveryAddNoGuesses(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withCode, withSheet)
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	var counted int
	for i := range 40 {
		b := w.browser()
		b.client = someClient(t).String() + ":1"
		var challenge string
		if i%2 == 0 {
			challenge = into[signedIn](a.password(b).want(http.StatusOK)).Challenge
		} else {
			challenge = into[signedIn](b.signInWithProvider().want(http.StatusOK)).Challenge
		}
		if challenge == "" {
			continue // past the ceiling of the password
		}
		b.post("/signin/recovery", codeBody{Challenge: challenge, Code: "AAAAA-AAAAA"})
		if b.post("/signin/totp", codeBody{Challenge: challenge, Code: a.wrongCode()}).status == http.StatusUnauthorized {
			counted++
		}
	}
	h := a.holdings()
	if !h.enabledCode() {
		t.Errorf("the authenticator is off after %d wrong codes in one window", counted)
	}
	t.Logf("%d wrong codes were looked at, %d failures are counted", counted, h.code.Failures)
}
