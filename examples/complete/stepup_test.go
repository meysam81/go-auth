package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// steppedUp is a route that needs a step-up in the same request.
type steppedUp struct {
	name   string
	action string
	about  bool // the action is about the first passkey
	send   func(b *browser, a *account, p proofs) answer
	// has is what the account needs for the change to be possible.
	has []credential
	// names is what the action is about when that is no passkey.
	names func(a *account) string
}

const nextInput = "the next long passphrase"

// everyStepUp is every route that needs a step-up. TestRoutes_ChangeNothingWithoutAProof
// finds one that is missing here.
func everyStepUp() []steppedUp {
	simple := func(path string) func(b *browser, _ *account, p proofs) answer {
		return func(b *browser, _ *account, p proofs) answer { return b.post(path, stepUpBody{Proofs: p}) }
	}
	ofKey := func(path string) func(b *browser, a *account, p proofs) answer {
		return func(b *browser, a *account, p proofs) answer {
			return b.post(path, keyBody{Key: a.keys[0].id, Proofs: p})
		}
	}
	return []steppedUp{
		{"add an authenticator", actionAddCode, false, simple("/account/totp/begin"), []credential{withCode}, nil},
		{"remove the authenticator", actionRemoveCode, false, simple("/account/totp/remove"), []credential{withCode}, nil},
		{"add a passkey", actionAddKey, false, func(b *browser, _ *account, p proofs) answer {
			return b.post("/account/passkeys/begin", addKeyBody{Proofs: p})
		}, []credential{withCode}, nil},
		{"add a security key", actionAddSecurityKey, false, func(b *browser, _ *account, p proofs) answer {
			return b.post("/account/passkeys/begin", addKeyBody{SecurityKey: true, Proofs: p})
		}, []credential{withCode}, nil},
		{"remove a passkey", actionRemoveKey, true, ofKey("/account/passkeys/remove"), []credential{withPasskey, withCode}, nil},
		{"clear a mark", actionClearMark, true, ofKey("/account/passkeys/clear-mark"), []credential{withMarkedKey, withCode}, nil},
		{"confirm a saved passkey", actionConfirmKey, true, ofKey("/account/passkeys/conditional/confirm/begin"), []credential{withSavedKey, withCode}, nil},
		{"make recovery codes", actionNewSheet, false, simple("/account/recovery/generate"), []credential{withCode}, nil},
		{"remove the recovery codes", actionRemoveSheet, false, simple("/account/recovery/remove"), []credential{withCode, withSheet}, nil},
		{"change the password", actionNewPhrase, false, func(b *browser, _ *account, p proofs) answer {
			return b.post("/account/password", passwordBody{Next: nextInput, Proofs: p})
		}, []credential{withCode}, nil},
		{"remove the password", actionDropPhrase, false, simple("/account/password/remove"), []credential{withPasskey, withCode}, nil},
		{"delete the account", actionDelete, false, simple("/account/delete"), []credential{withCode}, nil},
		{"link an identity", actionLink, false, func(b *browser, _ *account, p proofs) answer {
			return b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: p})
		}, []credential{withCode}, func(*account) string { return providerID }},
		{"unlink an identity", actionUnlink, false, func(b *browser, a *account, p proofs) answer {
			return b.post("/account/identities/remove", unlinkBody{Identity: a.firstLink(), Proofs: p})
		}, []credential{withCode, withLink}, (*account).firstLink},
	}
}

func (a *account) firstLink() string {
	if l := a.links(); len(l) > 0 {
		return l[0].ID
	}
	return ""
}

func (s *steppedUp) key(a *account) string {
	if s.names != nil {
		return s.names(a)
	}
	if s.about {
		return a.keys[0].id
	}
	return ""
}

func TestStepUp_DecisionTable(t *testing.T) {
	t.Parallel()
	yes := []bool{true, false}
	n := 0
	for _, known := range yes {
		for _, verified := range yes {
			for _, passkey := range []string{"none", "verifies", "presence", "marked", "unconfirmed"} {
				for _, code := range []string{"none", "held", "off", "carried"} {
					for _, sheet := range []string{"none", "unused", "used up"} {
						for _, brings := range []string{"nothing", "password", "passkey", "code"} {
							n++
							h := tableHoldings(known, verified, passkey, code, sheet)
							p := proofs{}
							switch brings {
							case "password":
								p.Typed = "typed"
							case "passkey":
								p.Passkey = json.RawMessage(`{}`)
							case "code":
								p.Code, p.Recovery = "000000", "0000"
							default:
							}
							// Read from the rule and not from the code.
							factor := passkey != "none" || code != "none"
							proves := passkey == "verifies" || passkey == "presence" || code == "held" || sheet == "unused"
							var want stepUpAnswer
							switch {
							case factor && !proves:
								want = stepUpAskTheOperators
							case !known && passkey != "verifies" && !verified:
								want = stepUpVerifyAddress
							case !known && passkey != "verifies":
								want = stepUpSetPassword
							case known && brings == "password" || passkey == "verifies" && brings == "passkey":
								want = stepUpGoOn
							default:
								want = stepUpAsk
							}
							if got := canFinish(h, &p); got != want {
								t.Errorf("password %t, verified %t, passkey %s, authenticator %s, sheet %s, brings %s: %d, want %d",
									known, verified, passkey, code, sheet, brings, got, want)
							}
							if err := want.refusal(); (err == nil) != (want == stepUpGoOn) {
								t.Errorf("answer %d refuses with %v", want, err)
							}
						}
					}
				}
			}
		}
	}
	if n != 2*2*5*4*3*4 {
		t.Fatalf("%d rows", n)
	}
}

func tableHoldings(known, verified bool, passkey, code, sheet string) *holdings {
	h := &holdings{user: user{ID: "id", Epoch: 1, Version: 1, Verified: verified}}
	h.state = amr.CredentialState{Epoch: 1, Password: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered()}
	if known {
		h.state.Password = amr.Held(amr.PasswordVersion(1))
	}
	if passkey != "none" {
		c := webauthn.Credential{ID: []byte("key"), Confirmation: webauthn.Confirmed, UVInitialized: passkey != "presence", CreatedAt: time.Unix(1, 0)}
		switch passkey {
		case "marked":
			c.CloneSuspectedAt = time.Unix(2, 0)
		case "unconfirmed":
			c.Confirmation = webauthn.Unconfirmed
		default:
		}
		h.keys = []webauthn.Credential{c}
	}
	h.state.Passkeys = webauthn.FingerprintInputs(h.keys)
	h.state.TOTP = amr.NoneHeld()
	switch code {
	case "held", "off":
		h.code = &totp.Record{ID: "code", State: totp.Enabled}
		if code == "off" {
			h.code.State = totp.Disabled
		}
		h.state.TOTP = totp.FingerprintInputs(*h.code)
	case "carried":
		h.marker = []byte("marker")
		h.state.TOTP = amr.Held(h.marker).Suspend(h.marker)
	default:
	}
	h.state.Recovery = amr.NoneHeld()
	if sheet != "none" {
		h.sheet = &recovery.Status{SheetID: "sheet", Remaining: map[string]int{"unused": 10}[sheet]}
		h.state.Recovery = recovery.FingerprintInputs(*h.sheet)
	}
	return h
}

// spends lists the statements that take from a budget or look at a secret.
func spends(ran []string) []string {
	var out []string
	for _, text := range ran {
		for _, table := range []string{"goauth_attempts", "goauth_challenge", "UPDATE goauth_totp", "goauth_recovery_codes", "UPDATE goauth_flows"} {
			if strings.Contains(text, table) && !strings.HasPrefix(text, "SELECT count(*) FROM goauth_recovery_codes") &&
				!strings.Contains(text, "FROM goauth_recovery_sheets") {
				out = append(out, text)
				break
			}
		}
	}
	return out
}

// graft gives a browser a live session of an account that could not sign in as it now stands:
// one that rests on whatever it holds that can prove. Such sessions exist. Their owner signed
// in before the account came to this, or through another way in.
func (a *account) graft(b *browser) {
	a.w.t.Helper()
	h := a.holdings()
	var methods []amr.Method
	var held []amr.Proof
	if h.user.Encoded != "" {
		methods, held = append(methods, amr.PWD), append(held, amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(h.user.Version)})
	}
	if h.enabledCode() {
		methods, held = append(methods, amr.OTP), append(held, amr.Proof{Kind: amr.TOTPInput, ID: []byte(h.code.ID)})
	}
	for i := range h.keys {
		if usable(&h.keys[i]) {
			methods, held = append(methods, amr.HWK), append(held, webauthn.ProofOf(h.keys[i]))
			break
		}
	}
	ctx, now, app := a.w.t.Context(), a.w.now(), a.w.app
	stamp := a.stamp()
	cookie := rand.Text()
	moved, err := app.sessions.Adopt(ctx, app.sessionStore, session.AdoptRequest{
		Token: keyring.NewSecret(cookie), Subject: a.id, Methods: methods, Proofs: held, Since: stamp,
		AuthTime: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}, now)
	if err != nil || !moved {
		a.w.t.Fatalf("the session of the set-up: %t, %v", moved, err)
	}
	b.jar[sessionCookie] = cookie
	if !b.signedIn() {
		a.w.t.Fatal("the session of the set-up does not verify")
	}
}

func (a *account) grafted() *browser {
	a.w.t.Helper()
	b := a.w.browser()
	a.graft(b)
	return b
}

func TestStepUpWithNothingToProveSpendsNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		has  []credential
		code string
	}{
		"no password, an authenticator and codes":        {[]credential{withCode, withSheet, noPassword}, "set_password_first"},
		"no password and a key that shows presence":      {[]credential{withSecurityKey, noPassword}, "set_password_first"},
		"no password and no verified address":            {[]credential{withCode, noPassword, unverified}, "verify_address_first"},
		"only a marked passkey":                          {[]credential{withMarkedKey}, "ask_operator"},
		"only a passkey nobody confirmed":                {[]credential{withSavedKey}, "ask_operator"},
		"only a carried factor":                          {[]credential{carriedFactor}, "ask_operator"},
		"only a carried factor, and no verified address": {[]credential{carriedFactor, unverified}, "ask_operator"},
		"only a carried factor, and the codes used up":   {[]credential{carriedFactor, withSheet, spentSheet}, "ask_operator"},
		"nothing brought that could be a first step":     {[]credential{withCode}, "proof_needed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(tc.has...)
			b := a.grafted()
			p := proofs{Typed: "anything", Code: "000000", Recovery: "0000-0000-0000-0000"}
			if tc.code == "proof_needed" {
				p.Typed = ""
			}
			for _, r := range everyStepUp() {
				if r.about {
					continue // refused before the step-up for want of the passkey, or the same path
				}
				ran := w.statements(func() { r.send(b, a, p).refused(http.StatusForbidden, tc.code) })
				if s := spends(ran); len(s) != 0 {
					t.Errorf("%s: a request that cannot succeed ran %q", r.name, s)
				}
			}
		})
	}
}

func spentSheet(a *account) {
	a.w.t.Helper()
	for len(a.codes) > 0 {
		if _, err := a.w.app.codes.Spend(a.w.t.Context(), a.w.app.unbound.recovery, a.id, a.recoveryCode(), a.w.now()); err != nil {
			a.w.t.Fatal(err)
		}
	}
}

// A stolen session must not turn the owner's authenticator off.
func TestStepUpWithoutPasswordNeverCountsTOTPFailure(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { // no budget stops what the order must stop
		l.StepUpFirst = attempt.Limit{Max: 100, Window: time.Hour}
		l.StepUps = challenge.Budget{PerChallenge: 5, PerSession: 50, PerSubject: 60, Window: time.Hour}
	}))
	a := w.account(withCode)
	b := a.signedIn()
	for i := range 30 {
		p := proofs{Code: a.wrongCode()}
		if i%2 == 1 {
			p.Typed = "wrong"
		}
		if got := b.post("/account/password", passwordBody{Next: nextInput, Proofs: p}); got.status == http.StatusOK {
			t.Fatal("the password changed")
		}
	}
	if f := a.holdings().code.Failures; f != 0 {
		t.Fatalf("%d failures were counted without the password", f)
	}
}

func TestStepUpPasswordGuessesNeverSpendTheSignInBudget(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(func(l *limits) { l.StepUpFirst = attempt.Limit{Max: 2, Window: time.Hour} }))
	a := w.account()
	b := a.signedIn()
	pol.take()
	for range 2 {
		b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: "wrong"}}).refused(http.StatusUnauthorized, "step_up")
	}
	pol.take()
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusTooManyRequests, "too_many")
	if ran := pol.take(); len(ran) != 0 {
		t.Errorf("over the budget the policy ran %q", ran)
	}
	if n := w.count("goauth_attempts"); n != 1 {
		t.Errorf("%d counters, want the one of the step-up", n)
	}
	other := w.browser()
	if got := into[signedIn](a.password(other).want(http.StatusOK)); !got.SignedIn {
		t.Fatal("guesses in a stolen session reach the owner's sign-in")
	}
}

func TestStepUpCodeGuessesAreLimited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := a.signedIn()
	limited := false
	for range w.app.cfg.Limits.CodeFailures {
		got := b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed, Code: a.wrongCode()}})
		limited = limited || got.status == http.StatusTooManyRequests
	}
	h := a.holdings()
	if !limited || h.code.State != totp.Enabled || h.code.Failures != w.app.cfg.Limits.StepUpSecond.Max {
		t.Fatalf("limited %t, and the authenticator is %d after %d failures", limited, h.code.State, h.code.Failures)
	}
}

func TestStepUp_ProviderOnlyFactorAloneRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet, withSecurityKey, noPassword)
	b := a.grafted()
	key := a.keyProof(b, actionNewPhrase, "", a.keys[0])
	for name, p := range map[string]proofs{
		"a code": {Code: a.code()}, "a recovery code": {Recovery: a.recoveryCode()}, "a key that shows presence": key,
	} {
		ran := w.statements(func() {
			b.post("/account/password", passwordBody{Next: nextInput, Proofs: p}).refused(http.StatusForbidden, "set_password_first")
		})
		if s := spends(ran); len(s) != 0 {
			t.Errorf("%s: ran %q", name, s)
		}
	}
	h := a.holdings()
	if h.code.Failures != 0 || h.sheet.Remaining != 10 || h.user.Encoded != "" {
		t.Error("something was spent or changed")
	}
}

func TestStepUp_SetPasswordByLinkThenFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, noPassword)
	c := w.browser()
	c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("reset")
	a.typed = nextInput
	c.post("/reset", resetBody{Link: link, Next: a.typed}).want(http.StatusOK)
	if h := a.holdings(); h.code == nil || h.code.State != totp.Enabled {
		t.Fatal("the link that sets a password touched the second factor")
	}
	b := a.signedIn()
	b.post("/account/recovery/generate", stepUpBody{Proofs: proofs{Typed: a.typed, Code: a.code()}}).want(http.StatusOK)
}

func TestStepUp_OneVerifiedAssertionIsEnough(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, a := range map[string]*account{"with a password": w.account(withPasskey), "without one": w.account(withPasskey, noPassword)} {
		b := a.signedIn()
		got := b.post("/account/recovery/generate", stepUpBody{Proofs: a.keyProof(b, actionNewSheet, "", a.keys[0])}).want(http.StatusOK)
		if out := into[outcome](got); len(out.Codes) != 10 || out.SignInAgain {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

func TestStepUp_PresenceOnlyKeyNeedsThePassword(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSecurityKey, withPasskey)
	b := a.signedIn()
	alone := a.keyProof(b, actionNewSheet, "", a.keys[0])
	b.post("/account/recovery/generate", stepUpBody{Proofs: alone}).refused(http.StatusUnauthorized, "step_up")
	both := a.keyProof(b, actionNewSheet, "", a.keys[0])
	both.Typed = a.typed
	b.post("/account/recovery/generate", stepUpBody{Proofs: both}).want(http.StatusOK)
}

func TestStepUp_ConditionalKeyIsNotASecondFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSavedKey, withCode)
	b := a.signedIn()
	p := a.keyProof(b, actionRemoveCode, "", a.keys[0])
	p.Typed = a.typed
	at := b.me().AuthTime
	b.post("/account/totp/remove", stepUpBody{Proofs: p}).refused(http.StatusUnauthorized, "step_up")
	if a.holdings().code == nil || !b.me().AuthTime.Equal(at) {
		t.Fatal("a passkey nobody confirmed takes the owner's authenticator away")
	}
}

func TestStepUp_InvalidatedPasswordIsAMismatch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(func(a *account) { a.set("password_invalidated", 1) })
	b := a.grafted()
	b.post("/account/password", passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}).refused(http.StatusUnauthorized, "step_up")
	if u := a.user(); u.Version != 1 || !u.Invalidated {
		t.Fatal("a password the operator has ended changes the password")
	}
}

func TestAction_ProofForAnotherActionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode)
	b, other := a.signedIn(), a.signedIn()
	b.post("/account/totp/remove", stepUpBody{Proofs: a.keyProof(b, actionNewSheet, "", a.keys[0])}).refused(http.StatusUnauthorized, "step_up")
	other.post("/account/totp/remove", stepUpBody{Proofs: a.keyProof(b, actionRemoveCode, "", a.keys[0])}).refused(http.StatusUnauthorized, "step_up")
	withPasskey(a) // a third passkey, for an action that is about one of them
	a.bump(w)
	b = a.signedIn()
	b.post("/account/passkeys/remove", keyBody{Key: a.keys[1].id, Proofs: a.keyProof(b, actionRemoveKey, a.keys[0].id, a.keys[0])}).refused(http.StatusUnauthorized, "step_up")
	if h := a.holdings(); h.code == nil || len(h.keys) != 2 {
		t.Fatal("a proof for one action made another")
	}
	b.post("/account/totp/remove", stepUpBody{Proofs: a.keyProof(b, actionRemoveCode, "", a.keys[0])}).want(http.StatusOK)
}

// The assertion of a step-up stands beside a session and nothing else, so it may not
// establish that a key verifies its user: whoever holds the session and the key would
// otherwise turn it, on the second try, into two factors by itself.
func TestStepUp_AssertionNeverEstablishesUserVerification(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSecurityKey, withPasskey)
	b := a.signedIn()
	// The key was registered without a PIN and has since been given one, by whoever holds it.
	verified := func(c *webauthntest.Ceremony) { c.Flags |= 0x04 } // UV
	for try := range 2 {
		g := into[begun](b.post("/step-up/passkey/begin", stepUpKeyBody{Action: actionNewSheet}).want(http.StatusOK))
		raw, err := a.keys[0].auth.Assert(g.Options, testOrigin, verified)
		if err != nil {
			t.Fatal(err)
		}
		alone := proofs{FlowID: g.FlowID, Passkey: raw}
		if got := b.post("/account/recovery/generate", stepUpBody{Proofs: alone}); got.status != http.StatusUnauthorized {
			t.Fatalf("try %d: a presence-only key alone answers %d", try, got.status)
		}
	}
	for _, c := range a.holdings().keys {
		if bytes.Equal(c.ID, a.keys[0].auth.CredentialID()) && c.UVInitialized {
			t.Fatal("a step-up established user verification")
		}
	}
}

// Every begin of a passkey ceremony writes a flow (CWE-770). The budget is that of one
// session: another one of the account goes on.
func TestPasskeyBegin_ASessionHasABudget(t *testing.T) {
	t.Parallel()
	for path, body := range map[string]any{
		"/step-up/passkey/begin":              stepUpKeyBody{Action: actionNewSheet},
		"/account/passkeys/conditional/begin": struct{}{},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, withLimits(func(l *limits) { l.Begins.Max = 3 }))
			a := w.account(withPasskey, withCode)
			b, other := a.signedIn(), a.signedIn()
			for range 3 {
				b.post(path, body).want(http.StatusOK)
			}
			flows := w.count("goauth_flows")
			b.post(path, body).refused(http.StatusTooManyRequests, "too_many")
			if n := w.count("goauth_flows"); n != flows {
				t.Errorf("over the budget %d flows became %d", flows, n)
			}
			other.post(path, body).want(http.StatusOK)
		})
	}
}
