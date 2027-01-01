package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// heldMarker reports whether the carried factor is still in force.
func (a *account) heldMarker() bool { a.w.t.Helper(); return a.holdings().marker != nil }

// passwordAlone reports whether the password alone signs in.
func (a *account) passwordAlone() bool {
	a.w.t.Helper()
	return into[signedIn](a.password(a.w.browser()).want(http.StatusOK)).SignedIn
}

func TestMigration_UnconvertedSecondFactorIsNotPasswordOnly(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(carriedFactor)
	b := w.browser()
	first := a.challenged(b)
	// Nothing answers it: not even the code of the app the owner has.
	b.post("/signin/totp", codeBody{Challenge: first, Code: a.code()}).refused(http.StatusUnauthorized, "second_step")
	b.post("/signin/recovery", codeBody{Challenge: first, Code: "0000-0000-0000-0000"}).refused(http.StatusUnauthorized, "second_step")
	b.post("/signin/factor/begin", factorBeginBody{Challenge: first}).refused(http.StatusUnauthorized, "second_step")
	// Nor does a session that was there before let the password alone enroll anything.
	c := a.grafted()
	p := proofs{Typed: a.typed}
	c.post("/account/totp/begin", stepUpBody{Proofs: p}).refused(http.StatusForbidden, "ask_operator")
	c.post("/account/passkeys/begin", addKeyBody{Proofs: p}).refused(http.StatusForbidden, "ask_operator")
	c.post("/account/recovery/generate", stepUpBody{Proofs: p}).refused(http.StatusForbidden, "ask_operator")
	if !c.me().Unverifiable {
		t.Error("the settings do not say so")
	}
	// A factor the other system had not turned on is none.
	d := w.account()
	if err := w.app.carry(t.Context(), d.id, newTOTPSecret(), false); err != nil {
		t.Fatal(err)
	}
	if !d.passwordAlone() {
		t.Error("a factor that was never on is held")
	}
}

func TestMigration_EnrolmentClearsUnconvertedFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, carriedFactor)
	b := w.browser()
	a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	// The passkey proves; it stands in for the factor nothing can check.
	started := into[enrolled](b.post("/account/totp/begin", stepUpBody{Proofs: a.keyProof(b, actionAddCode, "", a.keys[0])}).want(http.StatusOK))
	a.secret = started.Authenticator.Shown
	a.confirmCode(b)
	if u := a.user(); u.unconverted() != nil {
		t.Fatal("the enrolment left the carried factor in force: it comes back when this one is removed")
	}
	b.post("/account/totp/remove", stepUpBody{Proofs: a.prove(b, actionRemoveCode, "")}).want(http.StatusOK)
	a.removeKey(b, a.keys[0], a.keyProof(b, actionRemoveKey, a.keys[0].id, a.keys[0])).want(http.StatusOK)
	if h := a.holdings(); h.secondFactor() || h.marker != nil {
		t.Fatal("a second factor is held that nothing can prove")
	}
	if !a.passwordAlone() {
		t.Fatal("the owner is locked out")
	}
}

func TestMigration_CarriedPasskeyClearsMarker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, carriedFactor)
	b := w.browser()
	a.keyAfterPassword(b, a.challenged(b), a.keys[0]).want(http.StatusOK)
	p := a.keyProof(b, actionRemoveKey, a.keys[0].id, a.keys[0])
	p.Typed = a.typed
	epoch := a.user().Epoch
	a.removeKey(b, a.keys[0], p).want(http.StatusOK)
	if a.heldMarker() || a.user().Epoch != epoch+1 {
		t.Fatal("removing the passkey left only a factor nothing can prove")
	}
	if !a.passwordAlone() {
		t.Fatal("the owner is locked out")
	}
}

func TestMigration_RegisteredPasskeyConsumesMarker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, carriedFactor)
	b := w.browser()
	a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	before := a.user()
	epoch, inForce := before.Epoch, string(before.unconverted())
	started := into[enrolled](b.post("/account/passkeys/begin", addKeyBody{Proofs: a.keyProof(b, actionAddKey, "", a.keys[0])}).want(http.StatusOK))
	k := newKey(t, passkeyConfig)
	out := into[outcome](b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(t, started.Passkey.Options)}).want(http.StatusOK))
	u := a.user()
	if inForce == "" || u.Carried.Consumed != inForce || u.Carried.Value != "" || u.Epoch != epoch+1 {
		t.Fatalf("right after the registration the carried value is consumed as %q at epoch %d", u.Carried.Consumed, u.Epoch)
	}
	if h := a.holdings(); h.state.TOTP.Any() {
		t.Fatal("an authenticator is held")
	}
	if !out.SignInAgain || b.signedIn() {
		t.Error("the session was kept across a change that took a credential away")
	}
	c := w.browser()
	a.signInWithKey(c, k).want(http.StatusOK)
	a.removeKey(c, a.keys[0], a.keyProof(c, actionRemoveKey, a.keys[0].id, k)).want(http.StatusOK)
	if a.heldMarker() {
		t.Error("the carried factor is back")
	}
	if err := w.app.convert(t.Context(), a.id); !errors.Is(err, errNothingCarried) || a.holdings().code != nil {
		t.Errorf("a late conversion answers %v", err)
	}
}

// The library holds a converted secret sealed. The clear one that the other system left is
// gone then, and a second run of the move does not bring it back (CWE-312).
func TestMigration_ConvertedSecretIsNotKept_CWE312(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(carriedFactor)
	kept := func(when string) {
		t.Helper()
		if n := w.count(`users WHERE carried_value <> '' OR carried_consumed = ''`); n != 0 {
			t.Errorf("%s: the clear secret is still in the row of its account, or nothing says that it was consumed", when)
		}
		if a.heldMarker() {
			t.Errorf("%s: the carried factor is in force", when)
		}
	}
	if err := w.app.convert(t.Context(), a.id); err != nil {
		t.Fatal(err)
	}
	kept("after the conversion")
	if err := w.app.carry(t.Context(), a.id, a.secret, true); err != nil {
		t.Fatal(err)
	}
	kept("after a second run of the move")
	if !a.signedIn().signedIn() { // with the app the owner had all along
		t.Error("the owner's app signs nobody in")
	}
}

// consumed is an account whose carried factor an authenticator of this system replaced.
func consumed(t *testing.T, w *world) (a *account, value string) {
	t.Helper()
	a = w.account(withPasskey, carriedFactor)
	value = a.user().Carried.Value
	b := w.browser()
	a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	started := into[enrolled](b.post("/account/totp/begin", stepUpBody{Proofs: a.keyProof(b, actionAddCode, "", a.keys[0])}).want(http.StatusOK))
	a.secret = started.Authenticator.Shown
	a.confirmCode(b)
	b.post("/account/totp/remove", stepUpBody{Proofs: a.prove(b, actionRemoveCode, "")}).want(http.StatusOK)
	return a, value
}

func TestMigration_RerunDoesNotRestoreMarker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, value := consumed(t, w)
	if err := w.app.carry(t.Context(), a.id, value, true); err != nil {
		t.Fatal(err)
	}
	if a.heldMarker() {
		t.Fatal("running the migration again brought a consumed factor back")
	}
	if err := w.app.convert(t.Context(), a.id); !errors.Is(err, errNothingCarried) {
		t.Fatalf("a conversion answers %v", err)
	}
}

func TestMigration_EnrolledAfterConversionIsStillHeld(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, _ := consumed(t, w)
	if err := w.app.carry(t.Context(), a.id, newTOTPSecret(), true); err != nil {
		t.Fatal(err)
	}
	if !a.heldMarker() {
		t.Fatal("a factor enrolled in the other system since is passed over: the password alone would sign in")
	}
}

func TestMigration_ImportClearsTheMarker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(carriedFactor)
	stale := a.grafted()
	epoch := a.user().Epoch
	if err := w.app.convert(t.Context(), a.id); err != nil {
		t.Fatal(err)
	}
	// Read from the row: beside an authenticator the reader does not show a marker that is
	// left, and it would be back when the authenticator goes.
	if h := a.holdings(); h.user.unconverted() != nil || !h.enabledCode() || h.user.Epoch != epoch+1 {
		t.Fatal("the conversion left the marker, or no authenticator")
	}
	if stale.signedIn() {
		t.Error("a session outlived the conversion")
	}
	a.signedIn() // with the code of the app the owner had all along
	if err := w.app.convert(t.Context(), a.id); !errors.Is(err, errNothingCarried) {
		t.Errorf("a second conversion answers %v", err)
	}
}

func TestMigration_ImportAfterEnrolmentIsRefused(t *testing.T) {
	t.Parallel()
	t.Run("an authenticator that is there", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, _ := consumed(t, w)
		if err := w.app.convert(t.Context(), a.id); !errors.Is(err, errNothingCarried) || a.holdings().code != nil {
			t.Fatalf("the import answers %v: a removed factor is back", err)
		}
	})
	t.Run("an enrolment before the import begins", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(withPasskey, carriedFactor), w.another()
		b := w.browser()
		a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
		started := into[enrolled](b.post("/account/totp/begin", stepUpBody{Proofs: a.keyProof(b, actionAddCode, "", a.keys[0])}).want(http.StatusOK))
		a.secret = started.Authenticator.Shown
		var id string
		w.after("SELECT s.id, s.created_at", func() { // the last read before the transaction of the import
			a.confirmCode(b.on(rival))
			r, err := rival.app.unbound.totp.Current(t.Context(), a.id)
			if err != nil {
				t.Error(err)
			}
			id = r.ID
		})
		if err := w.app.convert(t.Context(), a.id); !errors.Is(err, errMoved) {
			t.Fatalf("the import answers %v", err)
		}
		if got := a.holdings().code; got == nil || got.ID != id {
			t.Fatal("the import replaced the authenticator the owner has just enrolled")
		}
	})
}

func TestMigration_OperatorRecoveryReenrols(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, opts...)
			a := w.account(carriedFactor)
			b := a.grafted()
			link := a.resetLink()
			if err := w.app.operate(t.Context(), []string{"recover", a.address}, stdin("")); err != nil {
				t.Fatal(err)
			}
			if sent := titles(w.mails()); !slices.Equal(sent, []string{noticeRecovered.Title}) {
				t.Errorf("the owner was sent %q", sent)
			}
			if a.heldMarker() || b.signedIn() || a.sessionsLeft() != 0 {
				t.Fatal("the factor or a session is left")
			}
			w.browser().post("/reset", resetBody{Link: link, Next: nextInput}).refused(http.StatusUnauthorized, "link")
			// Whoever only knows the password gains nothing from the gap.
			a.password(w.browser()).refused(http.StatusUnauthorized, "wrong")

			w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
			a.typed = nextInput
			c := a.signedIn()
			a.enrolCode(c)
			if !c.signedIn() || !a.holdings().enabledCode() {
				t.Fatal("the owner has no new authenticator")
			}
			a.signedIn()
		})
	}
	t.Run("only when nothing proves", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		if err := w.app.recoverAccount(t.Context(), w.account().id); !errors.Is(err, errNothingCarried) {
			t.Errorf("an account without a second factor answers %v", err)
		}
		for name, has := range map[string][]credential{"an authenticator": {withCode}, "a passkey": {withPasskey, carriedFactor}} {
			a := w.account(has...)
			before := a.user()
			if err := w.app.recoverAccount(t.Context(), a.id); !errors.Is(err, errHasFactor) || a.user() != before {
				t.Errorf("%s: %v", name, err)
			}
		}
		a := w.account(withMarkedKey, withSavedKey, noPassword)
		if err := w.app.recoverAccount(t.Context(), a.id); err != nil || a.holdings().secondFactor() {
			t.Errorf("passkeys that prove nothing: %v", err)
		}
	})
}

// stands is the row of a session that the other system goes on holding.
func (o oldSession) stands(context.Context) (oldSession, error) { return o, nil }

// oldSessionOf is a session of the other system from a password an hour ago, and the browser
// that holds its cookie.
func (w *world) oldSessionOf(methods ...amr.Method) (*browser, oldSession) {
	w.t.Helper()
	at := w.now().Add(-time.Hour).Truncate(time.Microsecond).UTC()
	cookie := rand.Text()
	b := w.browser()
	b.jar[sessionCookie] = cookie
	return b, oldSession{Cookie: keyring.NewSecret(cookie), Methods: methods, AuthTime: at, CreatedAt: at, ExpiresAt: at.Add(12 * time.Hour)}
}

func TestBackfill_BelowFloorNotMoved(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	plain, factor := w.account(), w.account(withCode)
	for name, tc := range map[string]struct {
		a       *account
		methods []amr.Method
		want    bool
	}{
		"a password, on an account with a second factor": {factor, []amr.Method{amr.PWD}, false},
		"two factors":                        {factor, []amr.Method{amr.PWD, amr.OTP}, true},
		"a password, and no second factor":   {plain, []amr.Method{amr.PWD}, true},
		"a passkey, and nobody knows which":  {factor, []amr.Method{amr.HWK, amr.MFA}, false},
		"a factor the account does not hold": {plain, []amr.Method{amr.PWD, amr.OTP}, false},
		"no method":                          {plain, nil, false},
		"nobody":                             {&account{w: w, id: unknownSubject}, []amr.Method{amr.PWD}, false},
	} {
		b, s := w.oldSessionOf(tc.methods...)
		moved, err := w.app.backfill(t.Context(), tc.a.id, s.stands)
		if err != nil || moved != tc.want || b.signedIn() != tc.want {
			t.Errorf("%s: moved %t, %v; the cookie works: %t", name, moved, err, b.signedIn())
			continue
		}
		if !tc.want {
			continue
		}
		if got := b.me(); !got.AuthTime.Equal(s.AuthTime) || !slices.Equal(got.Methods, tc.methods) {
			t.Errorf("%s: AuthTime %v, methods %q", name, got.AuthTime, got.Methods)
		}
		if again, againErr := w.app.backfill(t.Context(), tc.a.id, s.stands); againErr != nil || again {
			t.Errorf("%s: moved a second time: %t, %v", name, again, againErr)
		}
	}
}

// A second factor is enrolled between the two readings of the account that a move makes: the
// stamp, and what the old session is judged by. The enrolment runs inside the move, when the
// first of them has ended. The cookie must not work: the session is weaker than a sign-in
// must be now, and nothing asks for its strength later.
func TestBackfill_FactorEnrolledBetweenTheReadings(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, old := w.oldSessionOf(amr.PWD)
	enrolled := &account{w: w.another(), id: a.id}
	w.after("FROM users", func() { withCode(enrolled) })
	moved, err := w.app.backfill(t.Context(), a.id, old.stands)
	if err != nil {
		t.Fatal(err)
	}
	if enrolled.secret == "" || a.holdings().code == nil {
		t.Fatal("no factor was enrolled during the move")
	}
	if b.signedIn() {
		t.Fatalf("moved %t: a session from a password alone works on an account with a second factor", moved)
	}
}

// A session that an application writes itself, without the stamp of its account, is stored and
// made active like any other, and then every request with its cookie is a server error: no
// answer about the session. Adopt refuses such a request.
func TestBackfill_WithoutAFingerprintEveryRequestFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	h := a.holdings()
	methods := []amr.Method{amr.PWD}
	held, ok := backing(h, methods)
	if !ok {
		t.Fatal("the account does not back a password")
	}
	cookie := rand.Text()
	digest, err := w.app.ring.Digest("session.token", []byte(cookie))
	if err != nil {
		t.Fatal(err)
	}
	family, err := store.NewFlowID()
	if err != nil {
		t.Fatal(err)
	}
	now := w.now()
	at := now.Add(-time.Hour)
	if err = w.app.sessionStore.Create(t.Context(), session.Record{
		Family: family, Subject: a.id, State: session.StatePending, Generation: 1, Methods: methods, Proofs: held,
		AuthTime: at, CreatedAt: at, ActivateBy: now.Add(time.Minute), LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}, session.TokenRow{Digest: digest, Family: family, Generation: 1, State: session.TokenPending, CreatedAt: now}, now); err != nil {
		t.Fatal(err)
	}
	active, err := w.app.sessionStore.Activate(t.Context(), session.Activation{Family: family, Digest: digest}, now)
	if err != nil || !active {
		t.Fatalf("Activate = %t, %v", active, err)
	}
	b := w.browser()
	b.jar[sessionCookie] = cookie
	for range 2 {
		b.get("/me").want(http.StatusInternalServerError)
	}
}

// The operator's recovery is for an account of which no second factor can prove anything:
// every held one suspended and no recovery code unused. A sheet with codes left proves.
func TestMigration_RecoveryRefusedWhileACodeIsUnused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withMarkedKey, withSheet)
	b := w.browser()
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}).want(http.StatusOK)
	if err := w.app.operate(t.Context(), []string{"recover", a.address}, stdin("")); err == nil {
		h := a.holdings()
		t.Fatalf("the owner could sign in with a code, and recover removed: sheet %v, passkeys %d, password ended %t", h.sheet, len(h.keys), h.user.Invalidated)
	}
}

// A session of the other system that names no method is not moved.
func TestBackfill_SessionWithoutAMethodNotMoved(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	if held, ok := backing(a.holdings(), nil); ok || len(held) != 0 {
		t.Fatalf("a session without a method is backed by %v", held)
	}
}

// The operator's recovery is for an account of which no second factor can prove anything. A
// sheet with codes left can.
func TestMigration_RecoverKeepsASheetThatCanProve(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withMarkedKey, withSheet)
	// The owner can still get in: the password, then a recovery code.
	b := w.browser()
	b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}).want(200)
	err := w.app.recoverAccount(t.Context(), a.id)
	if h := a.holdings(); !errors.Is(err, errHasFactor) || h.sheet == nil || h.user.Invalidated {
		t.Fatalf("recover answers %v, sheet kept %t, password ended %t", err, h.sheet != nil, h.user.Invalidated)
	}
}

// The backfill runs again after a key of the ring was promoted, as on a redeploy during a
// rotation. A session that was moved before is not moved a second time, and a cookie that
// was signed out does not work again, neither beside the old key nor once that has left.
func TestBackfill_AfterAPromotionRevivesNoSignedOutSession_CWE613(t *testing.T) {
	t.Parallel()
	k1 := keyring.Key{ID: "k1", Secret: randomKey(), State: keyring.Active}
	k2 := keyring.Key{ID: "k2", Secret: randomKey(), State: keyring.Active}
	w := newWorld(t, ringOf(t, k1))
	a := w.account()
	b, old := w.oldSessionOf(amr.PWD)
	captured := b.copied()
	if moved, err := w.app.backfill(t.Context(), a.id, old.stands); err != nil || !moved || !b.signedIn() {
		t.Fatalf("the first run: moved %t, %v", moved, err)
	}
	promoted, alone := w.anotherWith(ringOf(t, k2, k1)), w.anotherWith(ringOf(t, k2))
	if moved, err := promoted.app.backfill(t.Context(), a.id, old.stands); err != nil || moved {
		t.Errorf("a session that was moved before is moved a second time: %t, %v", moved, err)
	}
	if !b.on(promoted).signedIn() {
		t.Error("the run after the promotion ended the session")
	}
	b.on(promoted).post("/signout", struct{}{}).want(http.StatusOK)
	for name, instance := range map[string]*world{"the old ring": w, "promoted": promoted, "the old key gone": alone} {
		if moved, err := instance.app.backfill(t.Context(), a.id, old.stands); err != nil || moved {
			t.Errorf("%s: a session that was signed out is moved again: %t, %v", name, moved, err)
		}
		if captured.on(instance).signedIn() {
			t.Errorf("%s: the signed-out cookie is signed in again", name)
		}
	}
}

// watched is the row of an old session. What a test sets to run after a reading runs when that
// reading has its answer, so it lies between it and what the move does next.
type watched struct {
	oldSession

	gone  bool
	reads int
	after map[int]func()
}

func (r *watched) read(context.Context) (oldSession, error) {
	r.reads++
	if r.gone {
		return oldSession{}, store.ErrNotFound
	}
	if do := r.after[r.reads]; do != nil {
		do()
	}
	return r.oldSession, nil
}

// A session ends while it is moved, in both systems as the move guide asks: the old row goes,
// and this system is told to end what it holds, which is nothing yet. The cookie does not work
// afterwards. The end runs inside the move, when the old row has just been read (CWE-613).
func TestBackfill_SessionEndedWhileItIsMoved_CWE613(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(w *world, a *account, b *browser){
		"a sign-out": func(_ *world, _ *account, b *browser) {
			b.copied().post("/signout", struct{}{}).want(http.StatusOK)
		},
		"a password reset": func(w *world, a *account, _ *browser) {
			w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
		},
		"nothing": nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account()
			b, old := w.oldSessionOf(amr.PWD)
			row := &watched{oldSession: old}
			if end != nil {
				row.after = map[int]func(){1: func() { row.gone = true; end(w, a, b) }}
			}
			moved, err := w.app.backfill(t.Context(), a.id, row.read)
			if want := end == nil; err != nil || moved != want || b.signedIn() != want {
				t.Errorf("moved %t, %v, the cookie works: %t; want %t", moved, err, b.signedIn(), want)
			}
			if row.reads != 2 {
				t.Errorf("the old row was read %d times, want before the move and after it", row.reads)
			}
			// No later run brings it back.
			if again, err := w.app.backfill(t.Context(), a.id, old.stands); err != nil || again || b.signedIn() != (end == nil) {
				t.Errorf("a second run: moved %t, %v, the cookie works: %t", again, err, b.signedIn())
			}
		})
	}
	t.Run("before its row is read", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account()
		b, old := w.oldSessionOf(amr.PWD)
		moved, err := w.app.backfill(t.Context(), a.id, (&watched{oldSession: old, gone: true}).read)
		if err != nil || moved || b.signedIn() || a.sessionsLeft() != 0 {
			t.Errorf("moved %t, %v, the cookie works: %t", moved, err, b.signedIn())
		}
	})
}

// The password is reset here when the old row has been read, and the old system is told only
// after the move. The stamp of the session is older than its row, so it does not name the new
// password, and the cookie of whoever held the old one does not work (CWE-613).
func TestBackfill_CredentialChangedAfterTheRowWasRead_CWE613(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, old := w.oldSessionOf(amr.PWD)
	row := &watched{oldSession: old}
	row.after = map[int]func(){1: func() {
		w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	}}
	moved, err := w.app.backfill(t.Context(), a.id, row.read)
	if err != nil {
		t.Fatal(err)
	}
	if b.signedIn() {
		t.Errorf("moved %t: a session from before the reset is backed by the new password", moved)
	}
}

// The old system does not answer after the move, and the run is being stopped. Whether the
// session still stands there is not known, and no later run would ask: it ends.
func TestBackfill_OldRowUnreadableAfterTheMove(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b, old := w.oldSessionOf(amr.PWD)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	reads := 0
	moved, err := w.app.backfill(ctx, a.id, func(ctx context.Context) (oldSession, error) {
		reads++
		if reads == 2 {
			stop()
		}
		return old, ctx.Err()
	})
	if moved || !errors.Is(err, context.Canceled) || reads != 2 {
		t.Errorf("moved %t, %v after %d readings", moved, err, reads)
	}
	if b.signedIn() || a.sessionsLeft() != 0 {
		t.Error("a session that may have ended works")
	}
}

// The account check refuses every sign-in of a blocked account and of one whose address is not
// verified, and a revoke does not reach a session that was not moved yet. Adopt does not ask
// the check and no request does later, so the move does (CWE-285).
func TestBackfill_AccountThatMayNotSignInNotMoved_CWE285(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, shut := range map[string]credential{codeDisabled: disabled, codeUnverified: unverified} {
		a := w.account()
		shut(a)
		if _, err := w.app.sessions.RevokeSubject(t.Context(), w.app.sessionStore, a.id, "account_blocked", w.now()); err != nil {
			t.Fatal(err)
		}
		b, old := w.oldSessionOf(amr.PWD)
		if moved, err := w.app.backfill(t.Context(), a.id, old.stands); err != nil || moved || b.signedIn() || a.sessionsLeft() != 0 {
			t.Errorf("%s: moved %t, %v, the cookie works: %t", name, moved, err, b.signedIn())
		}
	}
}

// The session ends in both systems while it is moved, and the answer to the commit that makes
// it active is lost: Adopt reports an error, and the session works. No later run looks at it,
// so this one reads the old row again all the same (CWE-613).
func TestBackfill_AdoptFailsAfterItsCommit_CWE613(t *testing.T) {
	t.Parallel()
	for name, ends := range map[string]bool{"signed out": true, "still there": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account()
			b, old := w.oldSessionOf(amr.PWD)
			row := &watched{oldSession: old}
			if ends {
				row.after = map[int]func(){1: func() {
					row.gone = true
					b.copied().post("/signout", struct{}{}).want(http.StatusOK)
				}}
			}
			var conn int64
			activated, lost := false, false
			stop := w.w.on(func(s *step) error {
				switch {
				case lost || s.phase != ended:
				case strings.HasPrefix(s.text, "UPDATE goauth_session") && strings.Contains(s.text, "state"):
					conn, activated = s.conn, true
				case activated && s.conn == conn && s.text == "COMMIT":
					lost = true
					return errInjected
				}
				return nil
			})
			moved, err := w.app.backfill(t.Context(), a.id, row.read)
			stop()
			if !lost {
				t.Fatal("no answer to a commit was lost")
			}
			if moved || err == nil || row.reads != 2 {
				t.Errorf("moved %t, %v after %d readings", moved, err, row.reads)
			}
			if b.signedIn() == ends {
				t.Errorf("the cookie works: %t", ends)
			}
		})
	}
}
