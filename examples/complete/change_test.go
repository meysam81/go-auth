package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// A stolen session is a second old too: a change needs a proof made for it.
func TestCredentialChange_RecentSignInIsNoProof(t *testing.T) {
	t.Parallel()
	for _, r := range everyStepUp() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(append(slices.Clone(r.has), withPasskey)...)
			byPassword := a.signedIn()
			byKey := w.browser()
			a.signInWithKey(byKey, a.keys[len(a.keys)-1]).want(http.StatusOK)
			before := a.holdings()
			for _, b := range []*browser{byPassword, byKey} {
				r.send(b, a, proofs{}).refused(http.StatusForbidden, "proof_needed")
			}
			if after := a.holdings(); after.user != before.user || after.state.Epoch != before.state.Epoch {
				t.Fatal("the account changed")
			}
			if n := w.count("goauth_totp WHERE slot = 1"); n != 0 {
				t.Fatal("an enrolment began")
			}
		})
	}
}

func TestChange_RefusedWhenEpochMoved(t *testing.T) {
	t.Parallel()
	for _, r := range everyStepUp() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a, rival := w.account(r.has...), w.another()
			b := a.signedIn()
			p := a.prove(b, r.action, r.key(a))
			// The step-up has completed on the state it read. Another change lands now.
			w.after("UPDATE goauth_challenge_counters SET used = used - 1", func() { a.bump(rival) })
			before := a.holdings()
			got := r.send(b, a, p)
			if r.action == actionConfirmKey || r.action == actionLink {
				// The change is the one of the later request, which is conditional on the epoch
				// recorded here: TestConfirmConditional_NeedsStepUpAndItsOwnAssertion and
				// TestLink_EpochMovedRefused.
				got.want(http.StatusOK)
				if e := w.openedEpoch(actionFor(r.action, r.key(a))); e != before.state.Epoch {
					t.Fatalf("the change is opened at epoch %d, and the step-up read %d", e, before.state.Epoch)
				}
				return
			}
			got.refused(http.StatusConflict, "moved")
			after := a.holdings()
			if after.state.Epoch != before.state.Epoch+1 || after.user.Encoded != before.user.Encoded || after.user.Disabled != active ||
				len(after.keys) != len(before.keys) || len(after.links) != len(before.links) || (after.code == nil) != (before.code == nil) || (after.sheet == nil) != (before.sheet == nil) {
				t.Fatal("a change went through that was allowed on another state")
			}
			if n := w.count("goauth_totp WHERE slot = 1") + w.count("opened"); n != 0 {
				t.Fatal("an enrolment began")
			}
		})
	}
}

func (w *world) openedEpoch(action string) uint64 {
	w.t.Helper()
	var e uint64
	if err := w.app.db.QueryRowContext(w.t.Context(), `SELECT epoch FROM opened WHERE action = $1`, action).Scan(&e); err != nil {
		w.t.Fatal(err)
	}
	return e
}

const revokeAll = "UPDATE goauth_families SET state = 3, revoked_at = ?, attrs = NULL WHERE subject = ? AND family <> ?"

func TestCredentialChange_FailedRevokeStaysOwed(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions)
	a := w.account()
	b, stolen := a.signedIn(), a.signedIn()
	undo := w.fail(revokeAll, errInjected)
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusInternalServerError, "fault")
	if n := w.count("owed_revokes"); n != 1 {
		t.Fatalf("%d revokes are owed, want 1", n)
	}
	if a.user().Version != 2 || a.sessionsLeft() != 2 {
		t.Fatal("the set-up of this test did not come about")
	}
	if stolen.signedIn() || b.signedIn() {
		t.Error("a session works whose revoke is owed: its stamp must refuse it")
	}
	undo()
	if err := w.app.work(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := w.count("owed_revokes"); n != 0 || a.sessionsLeft() != 1 { // the acting one is kept
		t.Errorf("after the retry %d revokes are owed and %d sessions left", n, a.sessionsLeft())
	}
}

// The sessions have ended when only the event is lost. Rolled back, they would live again,
// and the change they were ended for would be undone.
func TestChange_LostEventKeepsTheRevocation(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, append(opts, func(o *options) { o.lose = audit.KindSubjectSessionsRevoked })...)
			a := w.account()
			b, other := a.signedIn(), a.signedIn()
			b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
			if a.user().Version != 2 || other.signedIn() || a.sessionsLeft() != 1 || w.count("owed_revokes") != 0 {
				t.Fatalf("the version is %d and %d sessions are left", a.user().Version, a.sessionsLeft())
			}
		})
	}
}

func TestChange_OwedRevokeRunsBeforeTheNextChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions)
	a := w.account()
	b := a.signedIn()
	undo := w.fail(revokeAll, errInjected)
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusInternalServerError, "fault")
	a.typed = nextInput
	next := a.signedIn()
	version := a.user().Version
	next.post("/account/password", passwordBody{Next: "yet another passphrase", Proofs: proofs{Typed: a.typed}}).refused(http.StatusInternalServerError, "fault")
	if a.user().Version != version {
		t.Fatal("a change ran before the revoke that an earlier one owes")
	}
	undo()
	var order []string
	for _, text := range w.statements(func() {
		next.post("/account/password", passwordBody{Next: "yet another passphrase", Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
	}) {
		switch text {
		case revokeAll + " AND state IN (1, 2)":
			order = append(order, "revoke")
		case "UPDATE users SET password = ?, password_version = password_version + 1, password_invalidated = 0 WHERE id = ? AND address = ? AND password_version = ?":
			order = append(order, "write")
		default:
		}
	}
	if !slices.Equal(order, []string{"revoke", "write", "revoke"}) {
		t.Errorf("the order is %q", order)
	}
	if n := w.count("owed_revokes"); n != 0 {
		t.Errorf("%d revokes are owed", n)
	}
}

// Each change would otherwise restart the window in which more changes are easy.
func TestKeepSession_AuthTimeNotExtended(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	at := func(b *browser) time.Time { t.Helper(); return b.me().AuthTime }
	stays := func(name string, b *browser, before time.Time) {
		t.Helper()
		if now := at(b); !now.Equal(before) {
			t.Errorf("%s moves AuthTime from %v to %v", name, before, now)
		}
	}

	first := w.account()
	b := first.signedIn()
	before := at(b)
	w.shared.clock.advance(time.Minute)
	b.post("/account/passkeys/confirm", assertionBody{Response: first.firstKey(b)}).want(http.StatusOK)
	stays("a first passkey, a mailbox proof and the confirming assertion", b, before)

	// A passkey more, on an account with two factors: the step-up was in an earlier request.
	k := first.nextKey(b)
	if k.SignInAgain {
		t.Fatal("the session ended")
	}
	stays("a second passkey", b, before)

	second := w.account()
	c := second.signedIn()
	before = at(c)
	w.shared.clock.advance(time.Minute)
	second.enrolCode(c)
	stays("an authenticator just enrolled", c, before)

	w.shared.clock.advance(time.Minute)
	c.post("/account/recovery/generate", stepUpBody{Proofs: second.prove(c, actionNewSheet, "")}).want(http.StatusOK)
	if now := at(c); !now.After(before) {
		t.Error("a step-up does not move AuthTime")
	}
}

// nextKey adds a passkey to an account that has a second factor.
func (a *account) nextKey(b *browser) outcome {
	a.w.t.Helper()
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusOK))
	k := newKey(a.w.t, passkeyConfig)
	got := b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(a.w.t, started.Passkey.Options)})
	a.keys = append(a.keys, k)
	return into[outcome](got.want(http.StatusOK))
}

// enrolCode adds the account's first authenticator through the routes and returns what the
// confirmation answers.
func (a *account) enrolCode(b *browser) outcome {
	a.w.t.Helper()
	a.beginCode(b)
	return a.confirmCode(b)
}

func (a *account) beginCode(b *browser) {
	a.w.t.Helper()
	got := b.post("/account/totp/begin", stepUpBody{Proofs: a.prove(b, actionAddCode, "")})
	if got.status == http.StatusAccepted {
		link, action := a.w.mailed("factor")
		got = b.post("/account/mailbox", mailboxBody{Link: link, Action: action})
	}
	a.secret = into[enrolled](got.want(http.StatusOK)).Authenticator.Shown
}

func (a *account) confirmCode(b *browser) outcome {
	a.w.t.Helper()
	return into[outcome](b.post("/account/totp/confirm", confirmCodeBody{Code: a.code()}).want(http.StatusOK))
}

func TestKeepSession_RefusedIsEnded(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(), w.another()
	b := a.signedIn()
	// The change commits, and another lands before the session is moved: what it proves no
	// longer stands.
	w.after("UPDATE users SET credential_epoch = credential_epoch + 1", func() {
		u := rival.user(a.id)
		if ok, err := writePassword(t.Context(), rival.app.db, u.ID, u.Address, u.Version, "another"); err != nil || !ok {
			t.Errorf("write a password: %t, %v", ok, err)
		}
		a.bump(rival)
	})
	got := b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
	if out := into[outcome](got); !out.Done || !out.SignInAgain {
		t.Errorf("the answer is %+v", out)
	}
	if a.sessionsLeft() != 0 {
		t.Error("a session that could not be kept is left")
	}
	if b.jar[sessionCookie] != "" {
		t.Error("its cookie is left")
	}
}

// epochChange is something that happens to an account, and by how much the epoch rises.
type epochChange struct {
	has  []credential
	do   func(a *account, b *browser)
	rise uint64
}

func epochChanges() map[string]epochChange {
	step := func(path, action string) func(a *account, b *browser) {
		return func(a *account, b *browser) {
			b.post(path, stepUpBody{Proofs: a.prove(b, action, "")}).want(http.StatusOK)
		}
	}
	return map[string]epochChange{
		"an authenticator is confirmed": {nil, func(a *account, b *browser) { a.enrolCode(b) }, 1},
		"an authenticator is replaced":  {[]credential{withCode}, func(a *account, b *browser) { a.enrolCode(b) }, 1},
		"an authenticator is removed":   {[]credential{withCode}, step("/account/totp/remove", actionRemoveCode), 1},
		"a first passkey is added":      {nil, func(a *account, b *browser) { a.firstKeyFinish(b) }, 1},
		"a passkey is added":            {[]credential{withCode}, func(a *account, b *browser) { a.nextKey(b) }, 1},
		"a passkey is removed": {[]credential{withPasskey, withCode}, func(a *account, b *browser) {
			b.post("/account/passkeys/remove", keyBody{Key: a.keys[0].id, Proofs: a.prove(b, actionRemoveKey, a.keys[0].id)}).want(http.StatusOK)
		}, 1},
		"a passkey is saved by the browser": {[]credential{withCode}, func(a *account, b *browser) { a.savedKey(b) }, 1},
		"a saved passkey is confirmed":      {[]credential{withSavedKey, withCode}, func(a *account, b *browser) { a.confirmSaved(b, a.keys[0]).want(http.StatusOK) }, 1},
		"a mark is set": {[]credential{withPasskey, withCode}, func(a *account, _ *browser) {
			a.keys[0].cloned()
			a.signInWithKey(a.w.browser(), a.keys[0]).refused(http.StatusUnauthorized, "passkey")
		}, 1},
		"a mark is cleared": {[]credential{withMarkedKey, withCode}, func(a *account, b *browser) {
			b.post("/account/passkeys/clear-mark", keyBody{Key: a.keys[0].id, Proofs: a.prove(b, actionClearMark, a.keys[0].id)}).want(http.StatusOK)
		}, 1},
		"an identity is linked":      {nil, func(a *account, b *browser) { a.link(b, providerID).want(http.StatusOK) }, 1},
		"an identity is removed":     {[]credential{withLink}, func(a *account, b *browser) { a.unlink(b, a.firstLink()).want(http.StatusOK) }, 1},
		"recovery codes are made":    {[]credential{withCode}, step("/account/recovery/generate", actionNewSheet), 1},
		"recovery codes are removed": {[]credential{withCode, withSheet}, step("/account/recovery/remove", actionRemoveSheet), 1},
		"a carried factor is converted": {[]credential{withCode}, func(a *account, _ *browser) {
			c := a.w.account(carriedFactor)
			before := c.user().Epoch
			if err := a.w.app.convert(a.w.t.Context(), c.id); err != nil || c.user().Epoch != before+1 {
				a.w.t.Errorf("a conversion answers %v and raises the epoch by %d", err, c.user().Epoch-before)
			}
		}, 0},

		"an authenticator is pending": {nil, func(a *account, b *browser) { a.beginCode(b) }, 0},
		"a recovery code is spent": {[]credential{withCode, withSheet}, func(a *account, _ *browser) {
			c := a.w.browser()
			c.post("/signin/recovery", codeBody{Challenge: a.challenged(c), Code: a.recoveryCode()}).want(http.StatusOK)
		}, 0},
		"a code is accepted": {[]credential{withCode}, func(a *account, _ *browser) { a.signedIn() }, 0},
		"a password is rehashed": {nil, func(a *account, _ *browser) {
			a.set("password", quickEncode(olderPrefix, []byte(a.typed)))
			a.signedIn()
			if u := a.user(); u.Encoded[:len(quickPrefix)] != quickPrefix {
				a.w.t.Error("nothing was rehashed")
			}
		}, 0},
	}
}

func TestCredentialChange_RaisesTheEpoch(t *testing.T) {
	t.Parallel()
	for name, c := range epochChanges() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(c.has...)
			b := a.signedIn()
			before := a.user().Epoch
			c.do(a, b)
			if after := a.user().Epoch; after != before+c.rise {
				t.Fatalf("the epoch rose by %d, want %d", after-before, c.rise)
			}
		})
	}
}

// savedKey lets the browser save a passkey by itself.
func (a *account) savedKey(b *browser) (outcome, *key) {
	a.w.t.Helper()
	started := into[enrolled](b.post("/account/passkeys/conditional/begin", struct{}{}).want(http.StatusOK))
	k := newKey(a.w.t, passkeyConfig)
	got := b.post("/account/passkeys/conditional/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(a.w.t, started.Passkey.Options)})
	a.keys = append(a.keys, k)
	return into[outcome](got.want(http.StatusOK)), k
}

func (a *account) confirmSaved(b *browser, k *key) answer {
	a.w.t.Helper()
	g := into[begun](b.post("/account/passkeys/conditional/confirm/begin", keyBody{Key: k.id, Proofs: a.prove(b, actionConfirmKey, k.id)}).want(http.StatusOK))
	return b.post("/account/passkeys/conditional/confirm", confirmSavedBody{Key: k.id, FlowID: g.FlowID, Response: k.assert(a.w.t, g.Options)})
}

// passwordWrites is every write of a password there is. The browser is one the owner is
// signed in with.
func passwordWrites() map[string]func(a *account, b *browser) {
	reset := func(a *account, _ *browser) {
		a.w.t.Helper()
		b := a.w.browser()
		b.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		link, _ := a.w.mailed("reset")
		b.post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
	}
	operate := func(command string) func(a *account, _ *browser) {
		return func(a *account, _ *browser) {
			a.w.t.Helper()
			if err := a.w.app.operate(a.w.t.Context(), []string{command, a.address}, stdin(nextInput)); err != nil {
				a.w.t.Fatal(err)
			}
		}
	}
	return map[string]func(a *account, b *browser){
		"set": func(a *account, b *browser) {
			noPassword(a)
			a.graft(b)
			b.post("/account/password", passwordBody{Next: nextInput, Proofs: a.keyProof(b, actionNewPhrase, "", a.keys[0])}).want(http.StatusOK)
		},
		"change": func(a *account, b *browser) {
			b.post("/account/password", passwordBody{Next: nextInput, Proofs: a.prove(b, actionNewPhrase, "")}).want(http.StatusOK)
		},
		"removal": func(a *account, b *browser) {
			b.post("/account/password/remove", stepUpBody{Proofs: a.prove(b, actionDropPhrase, "")}).want(http.StatusOK)
		},
		"reset":                   reset,
		"the operator sets":       operate("set-password"),
		"the operator ends":       operate("invalidate-password"),
		"the operator removes it": operate("remove-password"),
	}
}

func TestPasswordWrite_RaisesTheEpoch(t *testing.T) {
	t.Parallel()
	for name, write := range passwordWrites() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey)
			b := a.signedIn()
			before := a.user()
			write(a, b)
			if after := a.user(); after.Epoch != before.Epoch+1 || after.Version != before.Version+1 {
				t.Fatalf("the epoch rose by %d and the version by %d, want 1 and 1", after.Epoch-before.Epoch, after.Version-before.Version)
			}
		})
	}
}

func TestCredentialChangeDiscardsChallenges(t *testing.T) {
	t.Parallel()
	step := func(path, action string) func(a *account, b *browser) {
		return func(a *account, b *browser) {
			b.post(path, stepUpBody{Proofs: a.prove(b, action, "")}).want(http.StatusOK)
		}
	}
	changes := map[string]func(a *account, b *browser){
		"a replaced sheet": step("/account/recovery/generate", actionNewSheet),
		"a removed sheet":  step("/account/recovery/remove", actionRemoveSheet),
		"a removed code":   step("/account/totp/remove", actionRemoveCode),
		"a removed passkey": func(a *account, b *browser) {
			b.post("/account/passkeys/remove", keyBody{Key: a.keys[0].id, Proofs: a.prove(b, actionRemoveKey, a.keys[0].id)}).want(http.StatusOK)
		},
	}
	changes["a removed identity"] = func(a *account, b *browser) {
		withLink(a)
		a.graft(b) // the link is in no session yet
		a.unlink(b, a.firstLink()).want(http.StatusOK)
	}
	for name, write := range passwordWrites() {
		changes["password: "+name] = write
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey, withCode, withSheet)
			b, c := a.signedIn(), w.browser()
			first := a.challenged(c)
			change(a, b)
			if n := w.count("goauth_challenges"); n != 0 {
				t.Errorf("%d challenges outlive the change", n)
			}
			c.post("/signin/recovery", codeBody{Challenge: first, Code: a.recoveryCode()}).refused(http.StatusUnauthorized, "second_step")
		})
	}
}

func TestChange_CapturedSessionRefused(t *testing.T) {
	t.Parallel()
	for name, write := range passwordWrites() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey)
			captured := w.browser()
			a.signInWithKey(captured, a.keys[0]).want(http.StatusOK)
			write(a, a.signedIn())
			if captured.signedIn() {
				t.Fatal("a cookie captured before the change still works")
			}
			captured.post("/account/recovery/generate", stepUpBody{}).refused(http.StatusUnauthorized, "signed_out")
		})
	}
}

func TestChange_SecondTabRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	tab := a.signedIn()
	second := tab.copied()
	tab.post("/account/password", passwordBody{Next: nextInput, Proofs: a.prove(tab, actionNewPhrase, "")}).want(http.StatusOK)
	if !tab.signedIn() {
		t.Fatal("the acting tab is signed out")
	}
	if second.signedIn() {
		t.Fatal("the token from before the change still works")
	}
}

func TestSurviving_TakesAwayAndNeverAdds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withPasskey, withSecurityKey)
	h := a.holdings()
	proof := func(kind amr.InputKind, id []byte) amr.Proof { return amr.Proof{Kind: kind, ID: id} }
	known := proof(amr.PasswordInput, amr.PasswordVersion(1))
	keyOf := func(i int) amr.Proof { return webauthn.ProofOf(*h.key(a.keys[i].auth.CredentialID())) }
	gone := proof(amr.PasskeyInput, []byte("gone"))
	for name, tc := range map[string]struct {
		methods []amr.Method
		proofs  []amr.Proof
		proven  []challenge.Proven
		want    []amr.Method
	}{
		"nothing is gone":                          {[]amr.Method{amr.PWD, amr.OTP}, []amr.Proof{known, proof(amr.TOTPInput, []byte(h.code.ID))}, nil, []amr.Method{amr.PWD, amr.OTP}},
		"what the account holds is never added":    {[]amr.Method{amr.PWD}, []amr.Proof{known}, nil, []amr.Method{amr.PWD}},
		"a method goes with its proof":             {[]amr.Method{amr.PWD, amr.OTP}, []amr.Proof{known, proof(amr.TOTPInput, []byte("gone"))}, nil, []amr.Method{amr.PWD}},
		"mfa goes with the passkey that proved it": {[]amr.Method{amr.HWK, amr.MFA}, []amr.Proof{gone, keyOf(1)}, nil, []amr.Method{amr.HWK}},
		"mfa stays with its passkey":               {[]amr.Method{amr.HWK, amr.MFA}, []amr.Proof{keyOf(0)}, nil, []amr.Method{amr.HWK, amr.MFA}},
		"a proof of this request counts":           {[]amr.Method{amr.PWD}, []amr.Proof{known}, provenBy(keyOf(0), amr.HWK, amr.MFA), []amr.Method{amr.PWD, amr.HWK, amr.MFA}},
		"but not of what it removed":               {[]amr.Method{amr.PWD}, []amr.Proof{known}, provenBy(gone, amr.HWK, amr.MFA), []amr.Method{amr.PWD}},
	} {
		s := sessionWith(tc.methods, tc.proofs)
		got, _ := surviving(&s, tc.proven, h.state)
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// Every removal of a way in, and every one brought back, is mailed to the owner.
func TestChange_RemovalsAreMailed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		has  []credential
		path string
		key  int // the passkey the action is about, -1 for none
		do   string
		want notice
	}{
		"sheet removed":   {[]credential{withCode, withSheet}, "/account/recovery/remove", -1, actionRemoveSheet, noticeSheetRemoved},
		"passkey removed": {[]credential{withPasskey, withCode}, "/account/passkeys/remove", 0, actionRemoveKey, noticeKeyRemoved},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(c.has...)
			b := a.signedIn()
			w.mails()
			if c.key < 0 {
				b.post(c.path, stepUpBody{Proofs: a.prove(b, c.do, "")}).want(http.StatusOK)
			} else {
				about := a.keys[c.key].id
				b.post(c.path, keyBody{Key: about, Proofs: a.prove(b, c.do, about)}).want(http.StatusOK)
			}
			if got := titles(w.mails()); !slices.Contains(got, c.want.Title) {
				t.Fatalf("the owner was sent %q, want %q", got, c.want.Title)
			}
		})
	}
}

// A passkey brought back into use is mailed too.
func TestChange_BroughtBackPasskeysAreMailed(t *testing.T) {
	t.Parallel()
	t.Run("mark cleared", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account(withMarkedKey, withCode)
		b := a.signedIn()
		w.mails()
		about := a.keys[0].id
		b.post("/account/passkeys/clear-mark", keyBody{Key: about, Proofs: a.prove(b, actionClearMark, about)}).want(http.StatusOK)
		if got := titles(w.mails()); !slices.Contains(got, noticeKeyCleared.Title) {
			t.Fatalf("the owner was sent %q", got)
		}
	})
	t.Run("saved passkey confirmed", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account(withSavedKey, withCode)
		b := a.signedIn()
		w.mails()
		saved := a.keys[0]
		g := into[begun](b.post("/account/passkeys/conditional/confirm/begin", keyBody{Key: saved.id, Proofs: a.prove(b, actionConfirmKey, saved.id)}).want(http.StatusOK))
		b.post("/account/passkeys/conditional/confirm", confirmSavedBody{Key: saved.id, FlowID: g.FlowID, Response: saved.assert(t, g.Options)}).want(http.StatusOK)
		if got := titles(w.mails()); !slices.Contains(got, noticeKeyConfirmed.Title) {
			t.Fatalf("the owner was sent %q", got)
		}
	})
}

// The worker settles the revoke of one change while a later change commits its own. The
// later row must stay, or its sessions are never revoked. Fails without "AND epoch = $2".
func TestChange_SettleKeepsTheRowOfALaterChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions)
	a := w.account()
	put := `INSERT INTO owed_revokes (subject, keep, epoch) VALUES ($1, '', 2)`
	if _, err := w.app.db.ExecContext(t.Context(), put, a.id); err != nil {
		t.Fatal(err)
	}
	w.before("DELETE FROM owed_revokes", func() {
		if _, err := w.another().app.db.ExecContext(t.Context(), `UPDATE owed_revokes SET epoch = 3 WHERE subject = $1`, a.id); err != nil {
			t.Error(err)
		}
	})
	if err := w.app.settle(t.Context(), a.id); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := w.app.db.QueryRowContext(t.Context(), `SELECT count(*) FROM owed_revokes WHERE subject = $1 AND epoch = 3`, a.id).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 1 {
		t.Fatal("settling one change dropped the revoke that a later change owes")
	}
}

// Two changes whose revokes are both owed: the later one cannot know which session made the
// first, so it keeps nobody.
func TestChange_TwoOwedRevokesKeepNobody(t *testing.T) {
	t.Parallel()
	w := newWorld(t, splitSessions)
	a := w.account()
	b := a.signedIn()
	sessions, err := w.app.sessions.List(t.Context(), w.app.sessionStore, a.id, w.now())
	if err != nil || len(sessions) != 1 {
		t.Fatalf("%d sessions, %v", len(sessions), err)
	}
	// Between the look for an owed revoke and the change, another instance owes one.
	w.after("FROM owed_revokes WHERE subject", func() {
		put := `INSERT INTO owed_revokes (subject, keep, epoch) VALUES ($1, 'another', 1)`
		if _, putErr := w.another().app.db.ExecContext(t.Context(), put, a.id); putErr != nil {
			t.Error(putErr)
		}
	})
	if err = w.app.change(t.Context(), a.id, 1, sessions[0].Family, nothing); err != nil {
		t.Fatal(err)
	}
	if b.signedIn() || a.sessionsLeft() != 0 || w.count("owed_revokes") != 0 {
		t.Fatalf("%d sessions are left and %d revokes are owed", a.sessionsLeft(), w.count("owed_revokes"))
	}
}

// With the sessions elsewhere the change commits before its revoke. When the revoke fails the
// answer is a fault, but the account has a sheet by then: codes that nobody was shown could
// never be used, and the ones before them are dead.
func TestChange_CodesOfAnUnfinishedChangeAreShown(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		has   []credential
		ready func(a *account, b *browser) func() answer
	}{
		"a new sheet": {[]credential{withCode, withSheet}, func(a *account, b *browser) func() answer {
			p := a.prove(b, actionNewSheet, "")
			return func() answer { return b.post("/account/recovery/generate", stepUpBody{Proofs: p}) }
		}},
		"the first authenticator": {nil, func(a *account, b *browser) func() answer {
			a.beginCode(b)
			code := a.code()
			return func() answer { return b.post("/account/totp/confirm", confirmCodeBody{Code: code}) }
		}},
		"the first passkey": {nil, func(a *account, b *browser) func() answer {
			b.post("/account/passkeys/begin", addKeyBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
			link, action := a.w.mailed("factor")
			g := into[enrolled](b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK)).Passkey
			k := newKey(a.w.t, passkeyConfig)
			in := keyFinishBody{FlowID: g.FlowID, Response: k.create(a.w.t, g.Options)}
			return func() answer { return b.post("/account/passkeys/finish", in) }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, splitSessions)
			a := w.account(c.has...)
			b := a.signedIn()
			send := c.ready(a, b)
			undo := w.fail(revokeAll, errInjected)
			got := send().refused(http.StatusInternalServerError, "fault")
			undo()
			body := into[map[string]any](got)
			shown := into[refusalBody](got).Codes
			if body["unfinished"] != true || body["done"] != nil || len(shown) != 10 {
				t.Fatalf("the sheet is written and the answer is %s", got.body)
			}
			if n := w.count("owed_revokes"); n != 1 {
				t.Errorf("%d revokes are owed, want 1", n)
			}
			for _, code := range shown {
				if strings.Contains(w.shared.log.String(), code) {
					t.Error("a recovery code is in the log (CWE-532)")
				}
			}
			w.mails() // the worker settles what is owed
			if n := w.count("owed_revokes"); n != 0 {
				t.Errorf("%d revokes are owed after a round of the worker", n)
			}
			next := w.browser()
			next.post("/signin/recovery", codeBody{Challenge: a.challenged(next), Code: shown[3]}).want(http.StatusOK)
			if !next.signedIn() {
				t.Error("a code that was shown signs nobody in")
			}
		})
	}
}

// A fault before the commit has written no sheet, and one of a change without a sheet has no
// codes: the answer is that of any fault.
func TestChange_FaultBeforeTheCommitShowsNoCodes(t *testing.T) {
	t.Parallel()
	plain := `{"error":"Something went wrong. Try again.","code":"fault"}`
	t.Run("before the commit", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, splitSessions)
		a := w.account(withCode, withSheet)
		b := a.signedIn()
		before := a.holdings().sheet.SheetID
		p := a.prove(b, actionNewSheet, "")
		undo := w.fail("UPDATE users SET credential_epoch = credential_epoch +", errInjected)
		got := b.post("/account/recovery/generate", stepUpBody{Proofs: p}).refused(http.StatusInternalServerError, "fault")
		undo()
		if string(got.body) != plain || a.holdings().sheet.SheetID != before {
			t.Errorf("nothing was written and the answer is %s", got.body)
		}
	})
	t.Run("a change without a sheet", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, splitSessions)
		a := w.account()
		b := a.signedIn()
		defer w.fail(revokeAll, errInjected)()
		got := b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusInternalServerError, "fault")
		if string(got.body) != plain {
			t.Errorf("the answer is %s", got.body)
		}
	})
}
