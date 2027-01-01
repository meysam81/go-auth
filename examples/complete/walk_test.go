package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
)

// Each walk begins with an empty database and uses the routes alone, as a person does: the
// links come from the messages, the codes from an authenticator app, and the password policy
// is the real one.

// visitor is a person who has no account yet.
func (w *world) visitor() (*account, *browser) {
	w.t.Helper()
	a := &account{w: w, address: "someone@example.test", typed: "the first passphrase of someone"}
	b := w.browser()
	b.post("/signup", signUpBody{Address: a.address, Typed: a.typed}).want(http.StatusAccepted)
	link, _ := w.mailed("verify")
	b.post("/verify-address", verifyBody{Link: link, Typed: a.typed}).want(http.StatusOK)
	return a, b
}

func (a *account) signInTo(b *browser) {
	a.w.t.Helper()
	if got := into[signedIn](a.password(b).want(http.StatusOK)); !got.SignedIn {
		a.w.t.Fatalf("the sign-in answers %+v", got)
	}
}

func walkPassword(t *testing.T, opts ...option) {
	t.Helper()
	w := newWorld(t, append(opts, withHashing(realHashing(t)))...)
	a, b := w.visitor()
	a.signInTo(b)
	if got := b.me(); got.Address != a.address || !got.Password || got.Review || len(got.Passkeys) != 0 {
		t.Fatalf("the settings show %+v", got)
	}
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
	if !b.signedIn() {
		t.Fatal("changing the password signed its owner out")
	}
	b.post("/signout", struct{}{}).want(http.StatusOK)
	if b.signedIn() {
		t.Fatal("still signed in")
	}
	a.password(b).refused(http.StatusUnauthorized, "wrong")
	a.typed = nextInput
	a.signInTo(b)
}

func TestWalk_PasswordAccount(t *testing.T) {
	t.Parallel()
	walkPassword(t)
}

// addCode sets an authenticator up through the mailbox and returns the recovery codes.
func (a *account) addCode(b *browser) {
	a.w.t.Helper()
	b.post("/account/totp/begin", stepUpBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
	link, action := a.w.mailed("factor")
	started := into[enrolled](b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK))
	a.secret = started.Authenticator.Shown
	if !strings.HasPrefix(started.Authenticator.URI, "otpauth://totp/") {
		a.w.t.Fatalf("the URI is %.20s", started.Authenticator.URI)
	}
	a.codes = into[outcome](b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).want(http.StatusOK)).Codes
	if len(a.codes) != 10 {
		a.w.t.Fatalf("%d recovery codes", len(a.codes))
	}
}

func walkAuthenticator(t *testing.T, opts ...option) {
	t.Helper()
	w := newWorld(t, append(opts, withHashing(realHashing(t)))...)
	a, b := w.visitor()
	a.signInTo(b)
	a.addCode(b)
	if got := b.me(); got.Authenticator != "enabled" || got.CodesLeft == nil || *got.CodesLeft != 10 {
		t.Fatalf("the settings show %+v", got)
	}
	b.post("/signout", struct{}{}).want(http.StatusOK)
	b.post("/signin/totp", codeBody{Challenge: a.challenged(b), Code: a.code()}).want(http.StatusOK)
	b.post("/account/totp/remove", stepUpBody{Proofs: proofs{Typed: a.typed, Code: a.code()}}).want(http.StatusOK)
	if got := b.me(); got.Authenticator != "" || got.CodesLeft != nil {
		t.Fatalf("after the removal the settings show %+v", got)
	}
}

func TestWalk_Authenticator(t *testing.T) {
	t.Parallel()
	walkAuthenticator(t)
}

func walkRecovery(t *testing.T, opts ...option) {
	t.Helper()
	w := newWorld(t, append(opts, withHashing(realHashing(t)))...)
	a, b := w.visitor()
	a.signInTo(b)
	a.addCode(b)
	b.post("/signout", struct{}{}).want(http.StatusOK)
	// The phone is gone. A typed code may be lower case and without its hyphens.
	typed := strings.ToLower(strings.ReplaceAll(a.recoveryCode(), "-", ""))
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: typed}).want(http.StatusOK)
	// Another code proves the owner, who sets the app up on the new phone.
	started := into[enrolled](b.post("/account/totp/begin", stepUpBody{Proofs: proofs{Typed: a.typed, Recovery: a.recoveryCode()}}).want(http.StatusOK))
	a.secret = started.Authenticator.Shown
	b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).want(http.StatusOK)
	c := w.browser()
	c.post("/signin/totp", codeBody{Challenge: a.challenged(c), Code: a.code()}).want(http.StatusOK)
	if got := c.me(); *got.CodesLeft != 8 {
		t.Errorf("%d codes are left, want 8", *got.CodesLeft)
	}
}

func TestWalk_RecoveryCode(t *testing.T) {
	t.Parallel()
	walkRecovery(t)
}

func walkPasskey(t *testing.T, opts ...option) {
	t.Helper()
	w := newWorld(t, append(opts, withHashing(realHashing(t)))...)
	a, b := w.visitor()
	a.signInTo(b)
	b.post("/account/passkeys/confirm", assertionBody{Response: a.firstKey(b)}).want(http.StatusOK)
	k := a.keys[0]
	b.post("/signout", struct{}{}).want(http.StatusOK)
	a.signInWithKey(b, k).want(http.StatusOK)
	if got := b.me(); len(got.Passkeys) != 1 || got.Passkeys[0].Second || got.Passkeys[0].Confirm || !slices.Contains(got.Methods, amr.MFA) || got.Passkeys[0].LastUsed == nil {
		t.Fatalf("the settings show %+v", got)
	}
	// With the passkey alone: a second one, then the first goes, then the password.
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.keyProof(b, actionAddKey, "", k)}).want(http.StatusOK))
	second := newKey(t, webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, BackupEligible: true, BackupState: true})
	b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: second.create(t, started.Passkey.Options)}).want(http.StatusOK)
	a.removeKey(b, k, a.keyProof(b, actionRemoveKey, k.id, second)).want(http.StatusOK)
	c := w.browser()
	a.signInWithKey(c, second).want(http.StatusOK)
	c.post("/account/password/remove", stepUpBody{Proofs: a.keyProof(c, actionDropPhrase, "", second)}).want(http.StatusOK)
	if got := c.me(); got.Password || len(got.Passkeys) != 1 || !got.Passkeys[0].Synced {
		t.Fatalf("the settings show %+v", got)
	}
}

func TestWalk_Passkey(t *testing.T) {
	t.Parallel()
	walkPasskey(t)
}

func TestWalk_SecurityKeyAsSecondFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withHashing(realHashing(t)))
	a, b := w.visitor()
	a.signInTo(b)
	b.post("/account/passkeys/begin", addKeyBody{SecurityKey: true, Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
	link, action := w.mailed("factor")
	started := into[enrolled](b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK))
	k := newKey(t, securityConfig)
	out := into[outcome](b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(t, started.Passkey.Options)}).want(http.StatusOK))
	b.post("/account/passkeys/confirm", assertionBody{Response: k.assert(t, out.Confirm.Options)}).want(http.StatusOK)
	if got := b.me(); len(got.Passkeys) != 1 || !got.Passkeys[0].Second {
		t.Fatalf("the settings show %+v", got)
	}
	b.post("/signout", struct{}{}).want(http.StatusOK)
	a.signInWithKey(b, k).refused(http.StatusUnauthorized, "passkey") // without a PIN it asks nobody
	a.keyAfterPassword(b, a.challenged(b), k).want(http.StatusOK)
	if m := b.me().Methods; !slices.Contains(m, amr.PWD) || !slices.Contains(m, amr.HWK) || slices.Contains(m, amr.MFA) {
		t.Errorf("the session proves %q", m)
	}
}

func TestWalk_ResetAndReview(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withHashing(realHashing(t)))
	a, b := w.visitor()
	a.signInTo(b)
	a.addCode(b)
	c := w.browser()
	c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("reset")
	c.post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
	if b.signedIn() || c.signedIn() {
		t.Fatal("somebody is signed in after a reset")
	}
	a.typed = nextInput
	c.post("/signin/totp", codeBody{Challenge: a.challenged(c), Code: a.code()}).want(http.StatusOK)
	if got := c.me(); !got.Review || got.Authenticator != "enabled" {
		t.Fatalf("the settings show %+v", got)
	}
	c.post("/account/review", struct{}{}).want(http.StatusOK)
	if c.me().Review {
		t.Fatal("the review does not end")
	}
}

func TestWalk_AddressVerification(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withHashing(realHashing(t)))
	a := &account{w: w, address: "someone@example.test", typed: newInput}
	b := w.browser()
	b.post("/signup", signUpBody{Address: "no address", Typed: a.typed}).refused(http.StatusUnprocessableEntity, "address")
	b.post("/signup", signUpBody{Address: a.address, Typed: "short"}).refused(http.StatusUnprocessableEntity, "password")
	b.post("/signup", signUpBody{Address: " " + strings.ToUpper(a.address), Typed: a.typed}).want(http.StatusAccepted)
	first, _ := w.mailed("verify")
	a.password(b).refused(http.StatusUnauthorized, "wrong")
	again, _ := w.mailed("verify") // the sign-in does not say why, and mails the link once more
	b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	second, _ := w.mailed("verify")
	b.post("/verify-address", verifyBody{Link: first, Typed: a.typed}).refused(http.StatusUnauthorized, "link")
	b.post("/verify-address", verifyBody{Link: again, Typed: a.typed}).refused(http.StatusUnauthorized, "link")
	b.post("/verify-address", verifyBody{Link: second, Typed: nextInput}).refused(http.StatusUnauthorized, "not_yours")
	b.post("/verify-address", verifyBody{Link: second, Typed: a.typed}).want(http.StatusOK) // a mistake spent nothing
	b.post("/verify-address", verifyBody{Link: second, Typed: a.typed}).refused(http.StatusUnauthorized, "link")
	b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	if sent := w.mails(); len(sent) != 0 {
		t.Errorf("a verified address is sent %q", titles(sent))
	}
	a.signInTo(b)
}

func TestWalk_TwoDatabases(t *testing.T) {
	t.Parallel()
	for name, walk := range map[string]func(t *testing.T, opts ...option){
		"password": walkPassword, "authenticator": walkAuthenticator, "recovery code": walkRecovery, "passkey": walkPasskey,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			walk(t, splitSessions)
		})
	}
}
