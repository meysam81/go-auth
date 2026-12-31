package main

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
)

// faulty is one request whose statements fail in turn.
type faulty struct {
	has []credential
	// ready makes everything the request needs and returns it. The second call of the request
	// sends the same again.
	ready func(a *account, b *browser) func() answer
	// done reports whether the change of the request has happened, whole. nil for none.
	done func(a *account) bool
}

func faultyRequests() map[string]faulty {
	return map[string]faulty{
		"a sign-in": {nil, func(a *account, b *browser) func() answer {
			return func() answer { return a.password(b) }
		}, nil},
		"a second step": {[]credential{withCode}, func(a *account, b *browser) func() answer {
			in := codeBody{Challenge: a.challenged(b), Code: a.code()}
			return func() answer { return b.post("/signin/totp", in) }
		}, nil},
		"a passkey sign-in": {[]credential{withPasskey}, func(a *account, b *browser) func() answer {
			g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
			in := keyFinishBody{FlowID: g.FlowID, Response: a.keys[0].assert(a.w.t, g.Options)}
			return func() answer { return b.post("/signin/passkey/finish", in) }
		}, nil},
		"an enrolment": {nil, func(a *account, b *browser) func() answer {
			a.signIn(b)
			a.beginCode(b)
			in := confirmCodeBody{Code: a.code()}
			return func() answer { return b.post("/account/totp/confirm", in) }
		}, func(a *account) bool {
			h := a.holdings()
			if (h.code != nil) != (h.sheet != nil) || (h.code != nil) != (h.user.Epoch == 2) {
				a.w.t.Errorf("half of the enrolment happened: authenticator %t, sheet %t, epoch %d", h.code != nil, h.sheet != nil, h.user.Epoch)
			}
			return h.code != nil
		}},
		"a change": {nil, func(a *account, b *browser) func() answer {
			a.signIn(b)
			in := passwordBody{Next: nextInput, Proofs: proofs{Typed: a.typed}}
			return func() answer { return b.post("/account/password", in) }
		}, passwordChanged},
		"a sign-in through a provider": {[]credential{withLink}, func(_ *account, b *browser) func() answer {
			in := redeemBody{Code: b.codeFrom(providerID)}
			return func() answer { return b.post("/federated/redeem", in) }
		}, nil},
		"a first sign-in through a provider": {nil, func(_ *account, b *browser) func() answer {
			in := redeemBody{Code: b.codeFrom(providerID)}
			return func() answer { return b.post("/federated/redeem", in) }
		}, nil},
		"a link": {nil, func(a *account, b *browser) func() answer {
			a.signIn(b)
			in := redeemBody{Code: b.send(b.comeBack(a.linkBegun(b, providerID))).told(backWithCode)}
			return func() answer { return b.post("/federated/redeem", in) }
		}, func(a *account) bool {
			linked, u := len(a.links()) == 1, a.user()
			if linked != (u.Epoch == 2) {
				a.w.t.Errorf("half of the link happened: linked %t, epoch %d", linked, u.Epoch)
			}
			return linked
		}},
		"the mailbox proof of a link": {nil, func(a *account, b *browser) func() answer {
			a.signIn(b)
			b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: a.prove(b, actionLink, providerID)}).want(http.StatusAccepted)
			mailed, action := a.w.mailed("factor")
			in := mailboxBody{Link: mailed, Action: action}
			return func() answer { return b.post("/account/mailbox", in) }
		}, nil},
		"an unlink": {[]credential{withLink}, func(a *account, b *browser) func() answer {
			a.signIn(b)
			in := unlinkBody{Identity: a.firstLink(), Proofs: proofs{Typed: a.typed}}
			return func() answer { return b.post("/account/identities/remove", in) }
		}, func(a *account) bool {
			gone, u := len(a.links()) == 0, a.user()
			if gone != (u.Epoch == 2) {
				a.w.t.Errorf("half of the unlink happened: gone %t, epoch %d", gone, u.Epoch)
			}
			return gone
		}},
		"a reset": {nil, func(a *account, b *browser) func() answer {
			in := resetBody{Link: a.resetLink(), Next: nextInput}
			return func() answer { return b.post("/reset", in) }
		}, passwordChanged},
	}
}

func passwordChanged(a *account) bool {
	u := a.user()
	if (u.Version == 2) != (u.Epoch == 2) {
		a.w.t.Errorf("half of the change happened: version %d, epoch %d", u.Version, u.Epoch)
	}
	return u.Version == 2
}

func TestFault_EveryStatementInTurn(t *testing.T) {
	t.Parallel()
	for name, r := range faultyRequests() {
		t.Run(name, func(t *testing.T) { t.Parallel(); r.inTurn(t) })
	}
}

// inTurn makes each statement of the request fail, on an account of its own every time. An
// outage is a fault, hands out no session, and the request can be made again.
func (r *faulty) inTurn(t *testing.T, opts ...option) {
	t.Helper()
	w := newWorld(t, opts...)
	a := w.account(r.has...)
	send := r.ready(a, w.browser())
	ran := w.statements(func() { send().want(http.StatusOK) })
	if len(ran) < 5 {
		t.Fatalf("the request ran %d statements", len(ran))
	}
	for i, text := range ran {
		t.Run(fmt.Sprintf("%02d %.40s", i, text), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, opts...)
			a := w.account(r.has...)
			b := w.browser()
			send := r.ready(a, b)
			before := b.jar[sessionCookie]
			failed, stop := w.failNth(i)
			got := send()
			stop()
			if !failed() {
				t.Fatal("the request ran fewer statements this time")
			}
			if set := got.session(); set != "" && (got.status != http.StatusOK || !b.signedIn()) {
				t.Errorf("a session is handed out beside %d", got.status)
			}
			if r.done != nil && !r.done(a) && got.status == http.StatusOK {
				t.Error("a change that did not happen is reported as done")
			}
			if out := into[outcome](got); got.status == http.StatusOK && before != "" && out.Confirm == nil && b.signedIn() == out.SignInAgain {
				t.Error("the answer does not say whether the session goes on")
			}
			if got.status != http.StatusOK && got.status != http.StatusInternalServerError {
				t.Errorf("an outage reads as %d %s", got.status, got.body)
			}
			// The same again: it goes through, or says what to do.
			b.jar[sessionCookie] = before
			if before == "" {
				delete(b.jar, sessionCookie)
			}
			switch again := send(); {
			case again.status == http.StatusOK:
				if r.done != nil && !r.done(a) {
					t.Error("the second request is answered as done and is not")
				}
			case again.status >= http.StatusInternalServerError:
				t.Errorf("the second request answers %d", again.status)
			case into[refusalBody](again).Error == "":
				t.Error("the second request says nothing")
			}
		})
	}
}

func rings(t *testing.T) (first, second keyring.Key) {
	t.Helper()
	return keyring.Key{ID: "k1", Secret: randomKey()}, keyring.Key{ID: "k2", Secret: randomKey()}
}

func ringOf(t *testing.T, active keyring.Key, older ...keyring.Key) option {
	t.Helper()
	active.State = keyring.Active
	keys := append(make([]keyring.Key, 0, 1+len(older)), active)
	for _, k := range older {
		k.State = keyring.VerifyOnly
		keys = append(keys, k)
	}
	r, err := keyring.New(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return func(o *options) { o.ring = r }
}

func TestKeys_PromotionInFlight(t *testing.T) {
	t.Parallel()
	k1, k2 := rings(t)
	w := newWorld(t, ringOf(t, k1))
	a, c := w.account(withCode, withSheet), w.account()
	// Under the first key: a session, a link and a challenge, for each of what comes next.
	b, d := a.signedIn(), a.signedIn()
	link := c.resetLink()
	x, y := w.browser(), w.browser()
	first := a.challenged(x)

	promoted := w.anotherWith(ringOf(t, k2, k1))
	if !b.on(promoted).signedIn() {
		t.Error("a promotion ends the sessions under the older key")
	}
	x.on(promoted).post("/signin/totp", codeBody{Challenge: first, Code: a.code()}).want(http.StatusOK)
	promoted.browser().post("/reset", resetBody{Link: link, Next: nextInput}).want(http.StatusOK)
	c.typed = nextInput
	// And back: an instance that has the new key and does not use it yet.
	before := w.anotherWith(ringOf(t, k1, k2))
	fresh := promoted.browser()
	c.signInTo(fresh)
	if !fresh.on(before).signedIn() {
		t.Error("an instance that is behind refuses what the promoted one made")
	}

	second := a.challenged(y)
	link = c.resetLink()
	dropped := w.anotherWith(ringOf(t, k2))
	n := a.sessionsLeft()
	if d.on(dropped).signedIn() {
		t.Error("a session under a key that is gone verifies")
	}
	y.on(dropped).post("/signin/totp", codeBody{Challenge: second, Code: a.code()}).refused(http.StatusUnauthorized, "second_step")
	dropped.browser().post("/reset", resetBody{Link: link, Next: "one more long passphrase"}).refused(http.StatusUnauthorized, "link")
	// The secret of the authenticator does not open: that is a fault, and never a wrong code.
	z := dropped.browser()
	third := into[signedIn](z.post("/signin", signInBody{Address: a.address, Typed: a.typed}).want(http.StatusOK)).Challenge
	z.post("/signin/totp", codeBody{Challenge: third, Code: a.code()}).refused(http.StatusInternalServerError, "fault")
	if a.sessionsLeft() != n || !d.signedIn() {
		t.Error("a missing key revoked something")
	}
}

func TestClock_InstancesApart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	shifted := func(d time.Duration) *world {
		return w.anotherWith(func(o *options) { o.now = func() time.Time { return w.shared.clock.now().Add(d) } })
	}
	ahead := shifted(30 * time.Second)
	a := w.account(withCode)

	b := a.signedIn()
	if !b.on(ahead).signedIn() {
		t.Error("an instance 30 seconds ahead refuses a session")
	}
	c := ahead.browser()
	first := into[signedIn](c.post("/signin", signInBody{Address: a.address, Typed: a.typed}).want(http.StatusOK)).Challenge
	c.on(w).post("/signin/totp", codeBody{Challenge: first, Code: a.code()}).want(http.StatusOK)
	if !c.on(w).signedIn() {
		t.Error("a session is refused by the instance that is behind")
	}
	ahead.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput

	// A clock that went back decides by its own time, and what has ended for it stays ended.
	d := a.signedIn()
	link := a.resetLink()
	w.shared.clock.advance(w.app.cfg.Limits.SessionLifetime + time.Second)
	back := shifted(-30 * time.Second)
	if d.on(w).signedIn() {
		t.Error("a session outlives its lifetime")
	}
	w.shared.clock.advance(30 * time.Second)
	if d.on(back).signedIn() {
		t.Error("an instance that is behind grants a session that has ended by its own time")
	}
	back.browser().post("/reset", resetBody{Link: link, Next: "one more long passphrase"}).refused(http.StatusUnauthorized, "link")

	// A clock that answers nothing grants nothing.
	zero := w.anotherWith(func(o *options) { o.now = func() time.Time { return time.Time{} } })
	e := a.signedIn()
	if got := e.on(zero).get("/me"); got.status != http.StatusInternalServerError {
		t.Errorf("/me under a zero clock answers %d", got.status)
	}
	bodies := validBodies()
	bodies["/signin"] = signInBody{Address: a.address, Typed: a.typed}
	before := a.user()
	for _, p := range zero.app.posts() {
		body, ok := bodies[p.path]
		if !ok {
			body = struct{}{}
		}
		if p.path == "/signout" {
			continue // it ends what there is, and grants nothing
		}
		got := e.copied().on(zero).post(p.path, body)
		if got.session() != "" || got.status == http.StatusOK {
			t.Errorf("%s under a zero clock answers %d %s", p.path, got.status, got.body)
		}
	}
	if a.user() != before {
		t.Error("the account changed under a zero clock")
	}
}

// winners sends every request at once and returns their answers.
func winners(t *testing.T, sends ...func() answer) []answer {
	t.Helper()
	all := make([]*running, len(sends))
	for i, send := range sends {
		all[i] = started(send)
	}
	out := make([]answer, len(sends))
	for i := range all {
		out[i] = all[i].join(t)
	}
	return out
}

// oneOf asserts that one answer is a success and the others are refusals, and returns it.
func oneOf(t *testing.T, answers []answer) answer {
	t.Helper()
	var won []answer
	for _, a := range answers {
		switch {
		case a.status == http.StatusOK:
			won = append(won, a)
		case a.status >= http.StatusInternalServerError:
			t.Errorf("a request that lost answers %d %s", a.status, a.body)
		case a.session() != "":
			t.Error("a request that lost got a session")
		}
	}
	if len(won) != 1 {
		t.Fatalf("%d of %d requests were granted, want 1", len(won), len(answers))
	}
	return won[0]
}

func TestConcurrent_OneWinner(t *testing.T) {
	t.Parallel()
	t.Run("16 requests redeem one reset link", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a := w.account()
		link := a.resetLink()
		const n = 16
		at, sends := make([]point, n), make([]func() answer, n)
		for i := range n {
			rival := w.another()
			rival.user(a.id) // its connection is open before the race
			at[i] = rival.past("FROM goauth_tokens WHERE digest IN")
			sends[i] = func() answer {
				return rival.browser().post("/reset", resetBody{Link: link, Next: fmt.Sprintf("%s number %d", nextInput, i)})
			}
		}
		meet(t, at...)
		answers := winners(t, sends...)
		oneOf(t, answers)
		if u := a.user(); u.Version != 2 || u.Epoch != 2 {
			t.Errorf("the version is %d and the epoch %d", u.Version, u.Epoch)
		}
		for i, got := range answers {
			if got.status == http.StatusOK {
				a.typed = fmt.Sprintf("%s number %d", nextInput, i)
			}
		}
		a.signedIn()
	})
	t.Run("a code and a passkey answer one challenge", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, x, y := w.account(withPasskey, withCode), w.another(), w.another()
		b := w.browser()
		first := a.challenged(b)
		byCode, byKey := b.copied().on(x), b.copied().on(y)
		g := into[begun](byKey.post("/signin/factor/begin", factorBeginBody{Challenge: first}).want(http.StatusOK))
		signed, code := a.keys[0].assert(t, g.Options), a.code()
		x.user(a.id)
		meet(t, x.past("UPDATE goauth_totp SET last_step"), y.past("UPDATE goauth_webauthn_credentials SET sign_count"))
		won := oneOf(t, winners(t,
			func() answer { return byCode.post("/signin/totp", codeBody{Challenge: first, Code: code}) },
			func() answer {
				return byKey.post("/signin/factor/finish", factorFinishBody{Challenge: first, FlowID: g.FlowID, Response: signed})
			}))
		if won.session() == "" || a.sessionsLeft() != 1 {
			t.Errorf("%d sessions, want 1", a.sessionsLeft())
		}
	})
	t.Run("one recovery code twice", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, x, y := w.account(withCode, withSheet), w.another(), w.another()
		b := w.browser()
		first, code := a.challenged(b), a.recoveryCode()
		x.user(a.id)
		y.user(a.id)
		meet(t, x.past("m.digest IN"), y.past("m.digest IN"))
		oneOf(t, winners(t,
			func() answer {
				return b.copied().on(x).post("/signin/recovery", codeBody{Challenge: first, Code: code})
			},
			func() answer {
				return b.copied().on(y).post("/signin/recovery", codeBody{Challenge: first, Code: code})
			}))
		if left := a.holdings().sheet.Remaining; left != 9 || a.sessionsLeft() != 1 {
			t.Errorf("%d codes and %d sessions are left", left, a.sessionsLeft())
		}
		if sent := w.mails(); len(sent) != 1 {
			t.Errorf("the owner was told %d times", len(sent))
		}
	})
	t.Run("two changes at one epoch", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, x, y := w.account(), w.another(), w.another()
		b, c := a.signedIn().on(x), a.signedIn().on(y)
		x.user(a.id)
		y.user(a.id)
		// The step-up is complete, and the last read before the change has ended.
		const proved, read = "UPDATE goauth_challenge_counters SET used = used - 1", "SELECT s.id, s.created_at"
		meet(t, x.past(proved, read), y.past(proved, read))
		p := proofs{Typed: a.typed}
		answers := winners(t,
			func() answer {
				return b.post("/account/password", passwordBody{Next: "the passphrase of one tab", Proofs: p})
			},
			func() answer {
				return c.post("/account/password", passwordBody{Next: "the passphrase of the other", Proofs: p})
			})
		oneOf(t, answers)
		for _, got := range answers {
			if got.status != http.StatusOK {
				got.refused(http.StatusConflict, "moved")
			}
		}
		if u := a.user(); u.Version != 2 || u.Epoch != 2 {
			t.Errorf("the version is %d and the epoch %d", u.Version, u.Epoch)
		}
	})
}

func BenchmarkSignIn(b *testing.B) {
	w := newWorld(b, withLimits(func(l *limits) { l.Challenge = challenge.Budget{PerChallenge: 5, PerSubject: 100, Window: time.Hour} }))
	a := w.account()
	b.ReportAllocs()
	for b.Loop() {
		a.password(w.browser()).want(http.StatusOK)
	}
}

func BenchmarkRequest(b *testing.B) {
	w := newWorld(b)
	s := w.account().signedIn()
	b.ReportAllocs()
	for b.Loop() {
		s.get("/me").want(http.StatusOK)
	}
}

// Two changes that share no column of their own are kept apart by the conditional write of
// the user's row and by nothing else. A password change has its version predicate beside it,
// so a pair of password changes cannot show this. (PostgreSQL) for a read before the write
// in place of the condition.
func TestConcurrent_TwoUnlikeChangesAtOneEpoch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, x, y := w.account(withSheet), w.another(), w.another()
	b, c := a.signedIn().on(x), a.signedIn().on(y)
	x.user(a.id)
	y.user(a.id)
	// Both step-ups are complete, each having given back its two counts, and both stop at the
	// first write after that, which is the change's own.
	const proved = "UPDATE goauth_challenge_counters SET used = used - 1"
	meet(t, x.past(proved, proved), y.past(proved, proved))
	p := proofs{Typed: a.typed}
	answers := winners(t,
		func() answer {
			return b.post("/account/password", passwordBody{Next: "the passphrase of one tab", Proofs: p})
		},
		func() answer { return c.post("/account/recovery/remove", stepUpBody{Proofs: p}) })
	oneOf(t, answers)
	if u := a.user(); u.Epoch != 2 {
		t.Errorf("the epoch is %d", u.Epoch)
	}
}
