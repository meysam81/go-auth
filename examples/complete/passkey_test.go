package main

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

func TestEnrol_FirstPasskeyFromPasswordSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, other := a.signedIn(), a.signedIn()
	family := w.familyOf(b)
	confirm := a.firstKey(b)
	if b.signedIn() || other.signedIn() {
		t.Error("a session of one factor goes on beside a second factor")
	}
	b.post("/account/passkeys/confirm", assertionBody{Response: confirm}).want(http.StatusOK)
	if !b.signedIn() || w.familyOf(b) != family {
		t.Fatal("the session did not go on, or is another one")
	}
	// The new passkey verified the user, and the session has that only because the request named it.
	if m := b.me().Methods; !slices.Contains(m, amr.PWD) || !slices.Contains(m, amr.HWK) || !slices.Contains(m, amr.MFA) {
		t.Errorf("the session proves %q", m)
	}
	b.post("/account/passkeys/confirm", assertionBody{Response: confirm}).refused(http.StatusUnauthorized, "passkey") // once
}

func (w *world) familyOf(b *browser) string {
	w.t.Helper()
	s, ok, err := w.app.presented(w.t.Context(), b.request(http.MethodGet, "/me", nil))
	if err != nil || !ok {
		w.t.Fatalf("no session: %v", err)
	}
	return s.Family
}

func TestEnrol_FirstPasskeyNeverAssertedDoesNotStrandOwner(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	out, _ := a.firstKeyFinish(a.signedIn())
	// The authenticator never kept the key: the passkey was not asserted once.
	b := w.browser()
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: out.Codes[0]}).want(http.StatusOK)
	if !b.signedIn() {
		t.Fatal("the owner is locked out by a passkey that does not exist")
	}
}

func TestEnrol_ConfirmAfterRevokeRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	confirm := a.firstKey(b)
	if _, err := w.app.sessions.RevokeSubject(t.Context(), w.app.sessionStore, a.id, "", w.now()); err != nil {
		t.Fatal(err)
	}
	b.post("/account/passkeys/confirm", assertionBody{Response: confirm}).refused(http.StatusUnauthorized, "passkey")
	if a.sessionsLeft() != 0 {
		t.Fatal("a session that was revoked came back")
	}
}

func TestEnrol_ConfirmWithOtherCookieRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	out, k := a.firstKeyFinish(b)
	confirm := k.assert(t, out.Confirm.Options)
	other := w.browser()
	other.post("/signin/recovery", codeBody{Challenge: a.challenged(other), Code: out.Codes[0]}).want(http.StatusOK)
	other.post("/account/passkeys/confirm", assertionBody{Response: confirm}).refused(http.StatusUnauthorized, "passkey")
	w.browser().post("/account/passkeys/confirm", assertionBody{Response: confirm}).refused(http.StatusUnauthorized, "passkey")
	b.post("/account/passkeys/confirm", assertionBody{Response: confirm}).want(http.StatusOK)
}

// The purpose of the ceremony names the session, and nothing else compares the two.
func TestEnrol_FinishFromAnotherSessionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b, other := a.signedIn(), a.signedIn()
	epoch := a.user().Epoch
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK))
	made := newKey(t, passkeyConfig).create(t, started.Passkey.Options)
	other.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: made}).refused(http.StatusUnauthorized, "passkey")
	if h := a.holdings(); len(h.keys) != 0 || h.sheet != nil || h.user.Epoch != epoch {
		t.Fatal("a session that never stepped up finished the enrolment")
	}
	if !b.signedIn() || !other.signedIn() {
		t.Error("a refused enrolment ended a session")
	}
}

func TestEnrol_RestampAddedIncludesGeneratedSheet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode) // and no sheet: the new passkey brings one
	b := a.signedIn()
	out := a.nextKey(b)
	if len(out.Codes) != 10 || out.SignInAgain || !b.signedIn() {
		t.Fatalf("%d codes, sign in again: %t", len(out.Codes), out.SignInAgain)
	}
}

// Once the passkey is stored the codes are in no database: an answer without them locks the
// owner out as soon as the passkey is lost.
func TestEnrolPasskey_ConfirmSetupFailureStillReturnsCodes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	// The commit of the passkey has happened, and the flow of the confirmation cannot be kept.
	w.after("INSERT INTO goauth_webauthn_credentials", func() { w.fail("INSERT INTO goauth_flows", errInjected) })
	out, _ := a.firstKeyFinish(b)
	if len(out.Codes) != 10 || !out.SignInAgain || out.Confirm != nil {
		t.Fatalf("the answer has %d codes and says to sign in again: %t", len(out.Codes), out.SignInAgain)
	}
	if b.jar[sessionCookie] != "" || a.sessionsLeft() != 0 {
		t.Error("a session is left that no request can use")
	}
}

func TestEnrol_DuplicateCredentialRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	owner, thief := w.account(withPasskey), w.account(withCode)
	b := thief.signedIn()
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: thief.prove(b, actionAddKey, "")}).want(http.StatusOK))
	b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: owner.keys[0].create(t, started.Passkey.Options)}).refused(http.StatusConflict, "duplicate")
	if len(thief.holdings().keys) != 0 || len(owner.holdings().keys) != 1 {
		t.Fatal("a passkey moved to another account")
	}
	if thief.user().Epoch != 1 {
		t.Error("a refused enrolment raised the epoch")
	}
}

func TestEnrol_TooManyPasskeysRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	for range maxKeys {
		withPasskey(a)
	}
	b := a.signedIn()
	b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).refused(http.StatusConflict, "too_many_passkeys")
}

const saveBegin = "/account/passkeys/conditional/begin"

func TestEnrol_ConditionalNeedsFreshMultiFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	w.app.now = func() time.Time { return at }
	a := w.account(withCode)
	b := w.browser()
	b.post("/signin/totp", codeBody{Challenge: a.challenged(b), Code: codeAt(t, a.secret, at)}).want(http.StatusOK)
	signedInAt := at
	at = signedInAt.Add(w.app.cfg.Limits.UpgradeWindow)
	b.post(saveBegin, struct{}{}).want(http.StatusOK)
	at = at.Add(time.Microsecond)
	b.post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")

	// One factor, on an account that has a second: its session predates the factor.
	c := w.account(withCode)
	d := c.grafted()
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE goauth_families SET methods = '["pwd"]' WHERE subject = $1`, c.id); err != nil {
		t.Fatal(err)
	}
	d.post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")
	w.account().signedIn().post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")
}

func TestEnrol_ConditionalFinishFromAnotherSessionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b, other := a.signedIn(), a.signedIn()
	started := into[enrolled](b.post(saveBegin, struct{}{}).want(http.StatusOK))
	made := newKey(t, passkeyConfig).create(t, started.Passkey.Options)
	other.post("/account/passkeys/conditional/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: made}).refused(http.StatusUnauthorized, "passkey")
	if len(a.holdings().keys) != 0 {
		t.Fatal("another session saved a passkey")
	}
}

func TestEnrol_ConditionalNotOfferedWithPlaceholder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, suspended := range map[string]credential{
		"a carried factor": carriedFactor, "a passkey nobody confirmed": withSavedKey, "a marked passkey": withMarkedKey,
	} {
		a := w.account(withPasskey, suspended)
		b := w.browser()
		a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
		b.post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")
		if b.me().OfferUpgrade {
			t.Errorf("%s: the page offers it", name)
		}
	}
	// No second factor that can prove: the one the session proved has been turned off since.
	a := w.account(withCode)
	b := a.signedIn()
	if !b.me().OfferUpgrade {
		t.Error("a sign-in with two factors is not offered it")
	}
	if _, err := w.app.db.ExecContext(t.Context(), `UPDATE goauth_totp SET state = 3 WHERE subject = $1`, a.id); err != nil {
		t.Fatal(err)
	}
	b.post(saveBegin, struct{}{}).refused(http.StatusForbidden, "not_offered")
}

func TestConditional_DoesNotRestartUpgradeWindow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := a.signedIn()
	at := b.me().AuthTime
	w.shared.clock.advance(4 * time.Minute)
	if out, _ := a.savedKey(b); out.SignInAgain {
		t.Fatal("the session ended")
	}
	if got := b.me(); !got.AuthTime.Equal(at) || got.OfferUpgrade {
		t.Fatalf("AuthTime moved from %v to %v, or another passkey is offered", at, got.AuthTime)
	}
	if sent := titles(w.mails()); !slices.Equal(sent, []string{noticeKeyAdded.Title}) {
		t.Errorf("the owner was sent %q", sent)
	}
}

func TestConfirmConditional_NeedsStepUpAndItsOwnAssertion(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSavedKey, withPasskey, withCode)
	saved, own := a.keys[0], a.keys[1]
	b := a.signedIn()
	const begin, finish = "/account/passkeys/conditional/confirm/begin", "/account/passkeys/conditional/confirm"
	confirmed := func() bool { return a.holdings().key(saved.auth.CredentialID()).Confirmation == webauthn.Confirmed }

	b.post(begin, keyBody{Key: saved.id}).refused(http.StatusForbidden, "proof_needed")
	b.post(begin, keyBody{Key: saved.id, Proofs: a.keyProof(b, actionConfirmKey, saved.id, saved)}).refused(http.StatusUnauthorized, "step_up")

	started := func() begun {
		return into[begun](b.post(begin, keyBody{Key: saved.id, Proofs: a.prove(b, actionConfirmKey, saved.id)}).want(http.StatusOK))
	}
	g := started()
	b.post(finish, confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: own.assert(t, g.Options)}).refused(http.StatusUnauthorized, "passkey")
	if confirmed() {
		t.Fatal("a passkey was confirmed by the assertion of another one")
	}

	g = started()
	a.bump(w) // another change since the step-up
	c := a.signedIn()
	c.post(finish, confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: saved.assert(t, g.Options)}).refused(http.StatusUnauthorized, "passkey")
	if confirmed() {
		t.Fatal("another session confirmed it")
	}
	b = c
	g = started()
	rival := w.another()
	w.after("UPDATE goauth_webauthn_credentials SET sign_count", func() { a.bump(rival) })
	b.post(finish, confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: saved.assert(t, g.Options)}).refused(http.StatusConflict, "moved")
	if confirmed() {
		t.Fatal("it was confirmed on a state the step-up had not read")
	}

	b = a.signedIn()
	at := b.me().AuthTime
	w.shared.clock.advance(time.Minute)
	g = started()
	b.post(finish, confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: saved.assert(t, g.Options)}).want(http.StatusOK)
	if !confirmed() || !b.signedIn() {
		t.Fatal("the owner could not confirm the passkey")
	}
	if !b.me().AuthTime.Equal(at) {
		t.Error("the confirmation moved AuthTime")
	}
	a.keyAfterPassword(w.browser(), a.challenged(w.browser()), saved).want(http.StatusOK)
}

// The confirmation of a saved passkey allows every key of the account, and the assertion is
// recorded before its key is compared. A presence-only key that has since been given a PIN
// is refused there, and stays presence-only: the ceremony stands beside a session and may
// not establish that a key verifies its user.
func TestConfirmSaved_AnotherKeyEstablishesNoUserVerification(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSecurityKey, withSavedKey, withCode)
	b := a.signedIn()
	presence, saved := a.keys[0], a.keys[1]
	g := into[begun](b.post("/account/passkeys/conditional/confirm/begin", keyBody{Key: saved.id, Proofs: a.prove(b, actionConfirmKey, saved.id)}).want(http.StatusOK))
	verified := func(c *webauthntest.Ceremony) { c.Flags |= 0x04 } // UV
	raw, err := presence.auth.Assert(g.Options, testOrigin, verified)
	if err != nil {
		t.Fatal(err)
	}
	got := b.post("/account/passkeys/conditional/confirm", confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: raw})
	if got.status == http.StatusOK {
		t.Fatalf("another key confirms the saved passkey: %s", got.body)
	}
	for _, c := range a.holdings().keys {
		if bytes.Equal(c.ID, presence.auth.CredentialID()) && c.UVInitialized {
			t.Fatal("a refused confirmation established the user verification of another key")
		}
	}
}

func (a *account) removeKey(b *browser, k *key, p proofs) answer {
	return b.post("/account/passkeys/remove", keyBody{Key: k.id, Proofs: p})
}

func TestRemove_OnlyPasskey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withSheet)
	b := a.signedIn()
	k := a.keys[0]
	a.removeKey(b, k, proofs{Typed: a.typed}).refused(http.StatusUnauthorized, "step_up")
	if len(a.holdings().keys) != 1 {
		t.Fatal("the password alone removed the only passkey")
	}
	p := a.keyProof(b, actionRemoveKey, k.id, k)
	p.Typed = a.typed
	out := into[outcome](a.removeKey(b, k, p).want(http.StatusOK))
	if h := a.holdings(); len(h.keys) != 0 || h.sheet != nil {
		t.Error("the passkey or its recovery sheet is left")
	}
	if out.SignInAgain || !b.signedIn() || !slices.Equal(b.me().Methods, []amr.Method{amr.PWD}) {
		t.Error("the session does not go on with the password alone")
	}
	a.removeKey(b, k, proofs{Typed: a.typed}).refused(http.StatusNotFound, "none")
	b.post("/account/passkeys/remove", keyBody{Key: "%%%", Proofs: proofs{Typed: a.typed}}).refused(http.StatusNotFound, "none")
	if got := into[signedIn](a.password(w.browser()).want(http.StatusOK)); !got.SignedIn {
		t.Error("the password alone does not sign in again")
	}

	// Without a password the last passkey is the only way in.
	only := w.account(withPasskey, noPassword)
	c := only.signedIn()
	only.removeKey(c, only.keys[0], only.keyProof(c, actionRemoveKey, only.keys[0].id, only.keys[0])).refused(http.StatusConflict, "only_way_in")
	if len(only.holdings().keys) != 1 {
		t.Fatal("the account has no way in left")
	}
}

// An authenticator chooses the id of its credential, up to 1023 bytes of it.
func TestRemove_LongCredentialID(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := a.signedIn()
	id := bytes.Repeat([]byte("long"), 255)
	long := func(c *webauthntest.Ceremony) { c.CredentialID = id }
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK))
	made, err := newKey(t, passkeyConfig).auth.Register(started.Passkey.Options, testOrigin, long)
	if err != nil {
		t.Fatal(err)
	}
	b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: made}).want(http.StatusOK)
	shown := b.me().Passkeys
	if len(shown) != 1 {
		t.Fatalf("%d passkeys", len(shown))
	}
	b.post("/account/passkeys/remove", keyBody{Key: shown[0].ID, Proofs: a.prove(b, actionRemoveKey, shown[0].ID)}).want(http.StatusOK)
}

// The passkey that verified the user at the sign-in is removed, stepped up with another one
// that verified the user now. The session records no assertion but the first, so it goes on
// only because the request says which passkey it was.
func TestRemove_ThePasskeyOfTheSession(t *testing.T) {
	t.Parallel()
	for name, by := range map[string]int{"stepped up with the other one": 1, "stepped up with itself": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey, noPassword)
			a.addKey(passkeyConfig, false)
			b := a.signedIn()
			gone := a.keys[0]
			out := into[outcome](a.removeKey(b, gone, a.keyProof(b, actionRemoveKey, gone.id, a.keys[by])).want(http.StatusOK))
			goesOn := by == 1
			if out.SignInAgain == goesOn || b.signedIn() != goesOn {
				t.Fatalf("sign in again: %v, signed in: %v, want the session to go on: %v", out.SignInAgain, b.signedIn(), goesOn)
			}
			if goesOn && !slices.Contains(b.me().Methods, amr.MFA) {
				t.Errorf("methods %v: the passkey that verified the user is not counted", b.me().Methods)
			}
		})
	}
}

func TestRemove_PasskeySessionEnds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode)
	byKey, b := w.browser(), a.signedIn()
	a.signInWithKey(byKey, a.keys[0]).want(http.StatusOK)
	a.removeKey(b, a.keys[0], a.prove(b, actionRemoveKey, a.keys[0].id)).want(http.StatusOK)
	if byKey.signedIn() {
		t.Error("a session that rests on a removed passkey goes on")
	}
	// The session that removes the passkey it rests on ends too, if nothing else is left of it.
	c := w.account(withPasskey, withCode)
	d := w.browser()
	c.signInWithKey(d, c.keys[0]).want(http.StatusOK)
	out := into[outcome](c.removeKey(d, c.keys[0], c.keyProof(d, actionRemoveKey, c.keys[0].id, c.keys[0])).want(http.StatusOK))
	if !out.SignInAgain || d.signedIn() || c.sessionsLeft() != 0 {
		t.Error("a session goes on that proves nothing the account holds")
	}
}

func TestRemove_RefusesWhenOnlySuspendedFactorsRemain(t *testing.T) {
	t.Parallel()
	for name, suspended := range map[string]credential{"a marked passkey": withMarkedKey, "a passkey nobody confirmed": withSavedKey} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(suspended, withPasskey, withSheet)
			b := a.grafted()
			bad, good := a.keys[0], a.keys[1]
			prove := func(about string) proofs {
				p := a.keyProof(b, actionRemoveKey, about, good)
				p.Typed = a.typed
				return p
			}
			a.removeKey(b, good, prove(good.id)).refused(http.StatusConflict, "only_suspended_left")
			if len(a.holdings().keys) != 2 {
				t.Fatal("the account is left with nothing that proves")
			}
			a.removeKey(b, bad, prove(bad.id)).want(http.StatusOK)
			a.removeKey(b, good, prove(good.id)).want(http.StatusOK)

			c := w.account(suspended, withCode)
			d := c.signedIn()
			d.post("/account/totp/remove", stepUpBody{Proofs: c.prove(d, actionRemoveCode, "")}).refused(http.StatusConflict, "only_suspended_left")
			if c.holdings().code == nil {
				t.Error("the authenticator is gone")
			}

			// Taking away what proves nothing makes no account worse off, whatever is left.
			e := w.account(suspended, withSheet)
			suspended(e)
			f := e.grafted()
			for left := 1; left >= 0; left-- {
				e.removeKey(f, e.keys[left], proofs{Typed: e.typed, Recovery: e.recoveryCode()}).want(http.StatusOK)
				if n := len(e.holdings().keys); n != left {
					t.Fatalf("%d passkeys are left, want %d", n, left)
				}
				e.graft(f)
			}
		})
	}
}

func TestLiftSuspension_RevokesFirst(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, opts...)
			a := w.account(withMarkedKey, withCode)
			b, other := a.signedIn(), a.signedIn()
			k := a.keys[0]
			marked := func() bool { return !a.holdings().keys[0].CloneSuspectedAt.IsZero() }
			clearMark := func() answer {
				return b.post("/account/passkeys/clear-mark", keyBody{Key: k.id, Proofs: a.prove(b, actionClearMark, k.id)})
			}
			itself := a.keyProof(b, actionClearMark, k.id, k)
			itself.Typed = a.typed
			b.post("/account/passkeys/clear-mark", keyBody{Key: k.id, Proofs: itself}).refused(http.StatusUnauthorized, "step_up")
			undo := w.fail(revokeAll, errInjected)
			clearMark().refused(http.StatusInternalServerError, "fault")
			undo()
			if !marked() {
				t.Fatal("the mark was cleared while the sessions of the copy live")
			}
			clearMark().want(http.StatusOK)
			if marked() || a.sessionsLeft() != 0 || b.signedIn() || other.signedIn() {
				t.Fatalf("marked %t, %d sessions left", marked(), a.sessionsLeft())
			}
			a.signInWithKey(w.browser(), k).want(http.StatusOK)
			b = a.signedIn()
			clearMark().refused(http.StatusNotFound, "none") // there is no mark
		})
	}
}

func TestRevoke_RemovingAddedCredentialDoesNotReviveSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	b, captured := a.signedIn(), a.signedIn()
	before := a.holdings().state
	a.nextKey(b)
	k := a.keys[0]
	a.removeKey(b, k, a.prove(b, actionRemoveKey, k.id)).want(http.StatusOK)
	after := a.holdings().state
	if !slices.EqualFunc(before.Passkeys.IDs(), after.Passkeys.IDs(), slices.Equal) || !slices.EqualFunc(before.TOTP.IDs(), after.TOTP.IDs(), slices.Equal) {
		t.Fatal("the account does not hold what it held before")
	}
	if captured.signedIn() {
		t.Fatal("a session captured before the passkey was added works again")
	}
}

func TestAdded_CredentialIsMailed(t *testing.T) {
	t.Parallel()
	for want, tc := range map[string]struct {
		has []credential
		add func(a *account, b *browser)
	}{
		"passkey:" + noticeKeyAdded.Title:       {[]credential{withCode}, func(a *account, b *browser) { a.nextKey(b) }},
		"first passkey:" + noticeKeyAdded.Title: {nil, func(a *account, b *browser) { a.firstKeyFinish(b) }},
		"saved passkey:" + noticeKeyAdded.Title: {[]credential{withCode}, func(a *account, b *browser) { a.savedKey(b) }},
		"code:" + noticeAuthenticator.Title:     {nil, func(a *account, b *browser) { a.enrolCode(b) }},
		"sheet:" + noticeSheetAdded.Title: {[]credential{withCode}, func(a *account, b *browser) {
			b.post("/account/recovery/generate", stepUpBody{Proofs: a.prove(b, actionNewSheet, "")}).want(http.StatusOK)
		}},
		"identity:" + noticeLinked.Title: {nil, func(a *account, b *browser) { a.link(b, providerID).want(http.StatusOK) }},
	} {
		name, title, _ := strings.Cut(want, ":")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(tc.has...)
			b := a.signedIn()
			w.mails()
			tc.add(a, b)
			sent := w.mails()
			if len(sent) != 1 || sent[0].Title != title || sent[0].To != a.address {
				t.Fatalf("the owner was sent %q, want %q", titles(sent), title)
			}
		})
	}
}

// Without a password, a key that only shows presence signs nobody in by itself: the passkey
// beside it is the only way in.
func TestRemove_PresenceOnlyKeyIsNoWayIn(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withSecurityKey, noPassword)
	b := a.signedIn()
	k := a.keys[0]
	a.removeKey(b, k, a.keyProof(b, actionRemoveKey, k.id, k)).refused(http.StatusConflict, "only_way_in")
	if len(a.holdings().keys) != 2 {
		t.Fatal("the account has no way in left")
	}
}

func TestConfirmConditional_RefusesAConfirmedPasskey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode)
	b := a.signedIn()
	k := a.keys[0]
	body := keyBody{Key: k.id, Proofs: a.prove(b, actionConfirmKey, k.id)}
	b.post("/account/passkeys/conditional/confirm/begin", body).refused(http.StatusNotFound, "none")
}
