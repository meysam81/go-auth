package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// linkBegun steps up for the linking of an identity and returns where the page goes. Without a
// second factor the way there leads through the mailbox.
func (a *account) linkBegun(b *browser, provider string) string {
	a.w.t.Helper()
	got := b.post("/account/identities/begin", linkBeginBody{Provider: provider, Proofs: a.prove(b, actionLink, provider)})
	if !a.holdings().secondFactor() {
		got.want(http.StatusAccepted)
		mailed, action := a.w.mailed("factor")
		got = b.post("/account/mailbox", mailboxBody{Link: mailed, Action: action})
	}
	return into[goTo](got.want(http.StatusOK)).URL
}

// link links whoever is signed in at the provider, all the way, and returns the last answer.
func (a *account) link(b *browser, provider string) answer {
	a.w.t.Helper()
	return b.redeem(b.send(b.comeBack(a.linkBegun(b, provider))).told(backWithCode))
}

func (a *account) unlink(b *browser, id string) answer {
	a.w.t.Helper()
	return b.post("/account/identities/remove", unlinkBody{Identity: id, Proofs: a.prove(b, actionUnlink, id)})
}

// A way in is added only by somebody who proves to be the owner with what this application
// can check: not by a session, however fresh, not by a sign-in at the provider, and not
// without the second factor where one is held.
func TestLink_StepUpBeforeBegin(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	begin := func(b *browser, p proofs) answer {
		return b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: p})
	}
	m.SignIn(someone("a stranger", "stranger@example.test"))

	only, moments := w.joined(m, "alice", "alice@example.test")
	known, second := w.account(), w.account(withCode)
	known.linked(providerID, "bob")
	asked, flows := len(m.Requests()), w.count("goauth_flows")
	begin(moments, proofs{}).refused(http.StatusForbidden, "set_password_first")
	begin(moments, proofs{Typed: "anything", Code: "000000"}).refused(http.StatusForbidden, "set_password_first")
	if len(only.links()) != 1 {
		t.Fatal("an identity was linked")
	}
	bySession := known.signedIn()
	begin(bySession, proofs{}).refused(http.StatusForbidden, "proof_needed")
	begin(bySession, proofs{Typed: "wrong"}).refused(http.StatusUnauthorized, "step_up")
	two := second.signedIn()
	begin(two, proofs{Typed: second.typed}).refused(http.StatusUnauthorized, "step_up")
	begin(two, proofs{Code: second.code()}).refused(http.StatusForbidden, "proof_needed")
	begin(two, second.prove(two, actionUnlink, providerID)).want(http.StatusOK) // the proofs are right ones
	if n := w.count("opened"); n != 1 {
		t.Errorf("%d changes were opened, want the one with both proofs", n)
	}
	if got := len(m.Requests()); got != asked {
		t.Errorf("the provider was asked %d times before a proof", got-asked)
	}
	if n := w.count("goauth_flows"); n != flows+1 {
		t.Errorf("%d flows were written, want 1", n-flows)
	}
}

// A linked identity signs in by itself and outlives a reset of the password. So on an account
// without a second factor the password alone begins no link, as it plants no passkey.
func TestLink_PasswordAloneBeginsNoLink(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	thief := a.signedIn()
	begin := func(provider string) answer {
		return thief.post("/account/identities/begin", linkBeginBody{Provider: provider, Proofs: proofs{Typed: a.typed}})
	}
	begin("unknown").refused(http.StatusNotFound, "provider")
	if n := w.count("mail_queue"); n != 0 {
		t.Error("a proof is mailed for a provider that is not offered")
	}
	got := into[accepted](begin(providerID).want(http.StatusAccepted))
	if !got.Mailed || w.count("opened")+w.count("goauth_flows") != 0 || len(m.Requests()) != 0 {
		t.Fatalf("the password alone began a link: %+v", got)
	}
	mailed, action := w.mailed("factor")
	// The owner reads the message and resets the password. That ends the proof too.
	w.browser().post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	a.signedIn().post("/account/mailbox", mailboxBody{Link: mailed, Action: action}).refused(http.StatusUnauthorized, "link")
	if len(a.links()) != 0 || w.count("opened")+w.count("goauth_flows") != 0 {
		t.Fatal("a link outlives the reset")
	}
}

// The mailed proof begins one link: to the provider it was asked for, in the session that
// asked, on the credentials it was asked on, once.
func TestLink_MailboxProofIsForOneLink(t *testing.T) {
	t.Parallel()
	w, one, two := twoProviders(t)
	a := w.account()
	b, other := a.signedIn(), a.signedIn()
	ask := func() mailboxBody {
		t.Helper()
		b.post("/account/identities/begin", linkBeginBody{Provider: otherProvider, Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
		mailed, action := w.mailed("factor")
		return mailboxBody{Link: mailed, Action: action}
	}
	in := ask()
	elsewhere := in
	elsewhere.Action = actionAddKey
	for name, got := range map[string]answer{
		"another session": other.post("/account/mailbox", in),
		"another account": w.account().signedIn().post("/account/mailbox", in),
		"another action":  b.post("/account/mailbox", elsewhere),
	} {
		got.refused(http.StatusUnauthorized, "link")
		if n := w.count("goauth_tokens WHERE used_at IS NULL"); n != 1 {
			t.Errorf("%s spends the proof", name)
		}
	}
	if w.count("opened")+w.count("goauth_flows") != 0 || len(one.Requests())+len(two.Requests()) != 0 {
		t.Fatal("a refused proof began something")
	}
	two.SignIn(someone("alice", ""))
	to := into[goTo](b.post("/account/mailbox", in).want(http.StatusOK)).URL
	b.post("/account/mailbox", in).refused(http.StatusUnauthorized, "link")
	b.redeem(b.send(b.comeBack(to)).told(backWithCode)).want(http.StatusOK)
	if l := a.links(); len(l) != 1 || l[0].Provider != otherProvider {
		t.Fatalf("the links are %+v", l)
	}

	in = ask()
	a.bump(w)
	b.jar[sessionCookie] = a.reauthenticated(b) // the same session, on the new state
	b.post("/account/mailbox", in).refused(http.StatusUnauthorized, "link")
	if n := w.count("opened"); n != 0 {
		t.Error("a proof from before another change began a link")
	}
}

// The proof is spent before the way to the provider begins. When that cannot begin it is a
// fault, nothing is linked, and the proof does not work again.
func TestLink_FaultAfterTheMailboxProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
	mailed, action := w.mailed("factor")
	in := mailboxBody{Link: mailed, Action: action}
	defer w.fail("INSERT INTO goauth_flows", errInjected)()
	b.post("/account/mailbox", in).refused(http.StatusInternalServerError, "fault")
	b.post("/account/mailbox", in).refused(http.StatusUnauthorized, "link")
	if len(a.links()) != 0 || !b.signedIn() {
		t.Error("something changed")
	}
}

// The assertion of a passkey is for one provider and one action.
func TestLink_AssertionForAnotherProviderRefused(t *testing.T) {
	t.Parallel()
	w, _, _ := twoProviders(t)
	a := w.account(withPasskey)
	b := a.signedIn()
	for _, about := range [][2]string{{actionLink, otherProvider}, {actionUnlink, providerID}, {actionLink, ""}} {
		p := a.keyProof(b, about[0], about[1], a.keys[0])
		b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: p}).refused(http.StatusUnauthorized, "step_up")
	}
	b.post("/account/identities/begin", linkBeginBody{Provider: providerID, Proofs: a.keyProof(b, actionLink, providerID, a.keys[0])}).want(http.StatusOK)
}

func TestLink_KeepsTheSessionAndRaisesNothing(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t, opts...)
			a := w.account(withCode)
			b, other := a.signedIn(), a.signedIn()
			before := b.me()
			m.SignIn(someone("alice", "elsewhere@example.test"))
			captured := b.copied()
			out := into[outcome](a.link(b, providerID).want(http.StatusOK))
			after := b.me()
			if !out.Done || out.SignInAgain || !slices.Equal(after.Methods, before.Methods) || !after.AuthTime.Equal(before.AuthTime) {
				t.Fatalf("%+v: the session proves %q since %v, before %q since %v", out, after.Methods, after.AuthTime, before.Methods, before.AuthTime)
			}
			if other.signedIn() || captured.signedIn() {
				t.Error("a session from before the change goes on")
			}
			if a.user().Address == "elsewhere@example.test" || len(after.Identities) != 1 {
				t.Errorf("the settings show %+v", after)
			}
			if sent := titles(w.mails()); !slices.Equal(sent, []string{noticeLinked.Title}) {
				t.Errorf("the owner was sent %q", sent)
			}
		})
	}
}

// A link begun in one session is finished in that one, and by nobody else: not by a second
// session of the owner, not by another account in the same browser, not signed out.
func TestLink_FinishedByAnotherSessionRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a, attacker := w.account(), w.account()
	m.SignIn(someone("of the attacker", "x@example.test"))
	swap := map[string]func(b *browser){
		"another account":  func(b *browser) { b.jar[sessionCookie] = attacker.signedIn().jar[sessionCookie] },
		"another session":  func(b *browser) { b.jar[sessionCookie] = a.signedIn().jar[sessionCookie] },
		"signed out":       func(b *browser) { delete(b.jar, sessionCookie) },
		"an ended session": func(b *browser) { b.copied().post("/signout", struct{}{}).want(http.StatusOK) },
	}
	for name, change := range swap {
		// Between the begin and the callback.
		b := a.signedIn()
		back := b.comeBack(a.linkBegun(b, providerID)).URL.RequestURI()
		change(b)
		b.send(b.request(http.MethodGet, back, nil)).told(backRefused)
		// And between the callback and the page.
		b = a.signedIn()
		code := b.send(b.comeBack(a.linkBegun(b, providerID))).told(backWithCode)
		change(b)
		b.redeem(code).refused(http.StatusUnauthorized, "federated")
		if n := w.count("links"); n != 0 {
			t.Fatalf("%s: %d identities are linked", name, n)
		}
	}
	if a.user().Epoch != 1 || attacker.user().Epoch != 1 {
		t.Error("an account changed")
	}
}

// The attacker begins a link in their own account and has the victim's browser finish it
// (RFC 6819, section 4.4.1.8): the identity of the victim would open the attacker's account,
// or the one of the attacker the victim's.
func TestLink_CallbackInTheVictimsBrowserRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	attacker, victim := w.account(), w.account()
	m.SignIn(someone("of the attacker", "x@example.test"))
	b, v := attacker.signedIn(), victim.signedIn()
	back := b.comeBack(attacker.linkBegun(b, providerID)).URL.RequestURI()
	v.send(v.request(http.MethodGet, back, nil)).told(backRefused)
	// Also when the victim is linking at this moment.
	victim.linkBegun(v, providerID)
	v.send(v.request(http.MethodGet, back, nil)).told(backRefused)
	code := b.send(b.request(http.MethodGet, back, nil)).told(backWithCode)
	v.redeem(code).refused(http.StatusUnauthorized, "federated")
	if len(victim.links())+len(attacker.links()) != 0 {
		t.Fatal("an identity was linked")
	}
}

func TestLink_IdentityOfAnotherAccountRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	owner, attacker := w.account(), w.account()
	l := owner.linked(providerID, "alice")
	m.SignIn(someone("alice", owner.address))
	b := attacker.signedIn()
	attacker.link(b, providerID).refused(http.StatusConflict, "identity_in_use")
	if got := owner.links(); len(got) != 1 || got[0].ID != l.ID || len(attacker.links()) != 0 || attacker.user().Epoch != 1 {
		t.Fatal("the identity moved to another account")
	}
	if !b.signedIn() {
		t.Error("a refused link ended the session")
	}
	// Nor can the owner link it twice.
	c := owner.signedIn()
	owner.link(c, providerID).refused(http.StatusConflict, "identity_in_use")
}

// Two accounts link one identity at the same moment. The index decides, and one of them has it.
func TestConcurrent_OneIdentityTwoAccounts(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	one, two := w.account(), w.account()
	x, y := w.another(), w.another()
	m.SignIn(someone("alice", "alice@example.test"))
	b, c := one.signedIn(), two.signedIn()
	first := b.send(b.comeBack(one.linkBegun(b, providerID))).told(backWithCode)
	second := c.send(c.comeBack(two.linkBegun(c, providerID))).told(backWithCode)
	x.warm()
	y.warm()
	const read = "SELECT family, action, epoch, expires_at FROM opened"
	meet(t, x.past(read), y.past(read))
	oneOf(t, winners(t, func() answer { return b.on(x).redeem(first) }, func() answer { return c.on(y).redeem(second) }))
	if n := w.count("links"); n != 1 || one.user().Epoch+two.user().Epoch != 3 {
		t.Fatalf("%d links, and the epochs are %d and %d", n, one.user().Epoch, two.user().Epoch)
	}
}

// Another change since the step-up refuses the link: a reset is how the owner throws somebody
// out, and a link that lands after it would let them in again.
func TestLink_EpochMovedRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	m.SignIn(someone("of somebody else", "x@example.test"))
	b := a.signedIn()
	code := b.send(b.comeBack(a.linkBegun(b, providerID))).told(backWithCode)
	a.bump(w)
	// The session does not outlive the change by itself. This one was moved to the new state, as
	// by a change that its owner made in another tab.
	b.jar[sessionCookie] = a.reauthenticated(b)
	b.redeem(code).refused(http.StatusConflict, "moved")
	if len(a.links()) != 0 || a.user().Epoch != 2 {
		t.Fatal("a link went through that was allowed on another state")
	}
}

// reauthenticated moves the session of a browser to the present state of the account and
// returns its new cookie.
func (a *account) reauthenticated(b *browser) string {
	a.w.t.Helper()
	l, err := a.w.app.sessions.List(a.w.t.Context(), a.w.app.sessionStore, a.id, a.w.now())
	if err != nil || len(l) != 1 {
		a.w.t.Fatalf("%d sessions, %v", len(l), err)
	}
	known := amr.Proof{ID: a.holdings().state.Password.IDs()[0]}
	known.Kind = amr.PasswordInput
	methods := []amr.Method{amr.PWD}
	s := sessionWith(methods, []amr.Proof{known})
	s.Subject, s.Family, s.AuthTime = a.id, l[0].Family, l[0].AuthTime
	rec := httptest.NewRecorder()
	if !a.w.app.reauthenticate(a.w.t.Context(), rec, b.request(http.MethodGet, "/me", nil), s, kept{}) {
		a.w.t.Fatal("the session could not be moved")
	}
	for _, c := range rec.Result().Cookies() { //nolint:bodyclose // a recorder
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	a.w.t.Fatal("no cookie")
	return ""
}

// What a flow is for is decided when it begins. The code of a sign-in links nothing in a
// session, and the code of a link signs nobody in.
func TestLink_SignInCodeNeverLinks(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	m.SignIn(someone("alice", "alice@example.test"))
	b := a.signedIn()
	b.redeem(b.codeFrom(providerID)).want(http.StatusOK)
	if len(a.links()) != 0 || b.me().Address != "alice@example.test" {
		t.Fatal("a sign-in linked an identity to the account that was signed in")
	}
	m.SignIn(someone("bob", a.address))
	c := a.signedIn()
	got := a.link(c, providerID).want(http.StatusOK)
	if strings.Contains(string(got.body), "signed_in") || !slices.Equal(c.me().Methods, []amr.Method{amr.PWD}) {
		t.Fatalf("a link answers %s and the session proves %q", got.body, c.me().Methods)
	}
}

// The change waits as long as the way to the provider and the hand-off may take together, and
// not longer.
func TestLink_WaitsForTheWholeWay(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	b := a.signedIn()
	m.SignIn(someone("alice", ""))
	to := a.linkBegun(b, providerID)
	w.shared.clock.advance(ttlFederation - 10*time.Second)
	code := b.send(b.comeBack(to)).told(backWithCode)
	w.shared.clock.advance(ttlHandoff - 10*time.Second)
	b.redeem(code).want(http.StatusOK)
	if len(a.links()) != 1 {
		t.Fatal("nothing was linked")
	}
	var last int64
	a.linkBegun(b, providerID)
	if err := w.app.db.QueryRowContext(t.Context(), `SELECT expires_at FROM opened`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if left := time.UnixMicro(last).Sub(w.now()); left > ttlFederation+ttlHandoff {
		t.Errorf("the change waits for %v", left)
	}
}

func TestLink_CapIsKept(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	for i := range maxLinks - 1 {
		a.linked(providerID, fmt.Sprint(i))
	}
	b := a.signedIn()
	m.SignIn(someone("the last", ""))
	a.link(b, providerID).want(http.StatusOK)
	m.SignIn(someone("one more", ""))
	a.link(b, providerID).refused(http.StatusConflict, "too_many_identities")
}

// --- unlinking

func TestOnlyWayIn_Table(t *testing.T) {
	t.Parallel()
	key := func(id string, uv bool) webauthn.Credential {
		return webauthn.Credential{ID: []byte(id), Confirmation: webauthn.Confirmed, UVInitialized: uv}
	}
	saved := key("x", true)
	saved.Confirmation = webauthn.Unconfirmed
	for name, tc := range map[string]struct {
		h    holdings
		id   string
		want bool
	}{
		"the one link":                     {holdings{links: []link{{ID: "a"}}}, "a", false},
		"another link":                     {holdings{links: []link{{ID: "a"}, {ID: "b"}}}, "a", true},
		"something to type":                {holdings{user: user{Encoded: "x"}, links: []link{{ID: "a"}}}, "a", true},
		"a passkey that verifies":          {holdings{keys: []webauthn.Credential{key("k", true)}, links: []link{{ID: "a"}}}, "a", true},
		"a passkey that shows presence":    {holdings{keys: []webauthn.Credential{key("k", false)}, links: []link{{ID: "a"}}}, "a", false},
		"a passkey nobody confirmed":       {holdings{keys: []webauthn.Credential{saved}, links: []link{{ID: "a"}}}, "a", false},
		"the one passkey":                  {holdings{keys: []webauthn.Credential{key("k", true)}}, "k", false},
		"the one passkey, beside a link":   {holdings{keys: []webauthn.Credential{key("k", true)}, links: []link{{ID: "a"}}}, "k", true},
		"nothing":                          {holdings{}, "", false},
		"nothing removed, and a link held": {holdings{links: []link{{ID: "a"}}}, "", true},
	} {
		if got := tc.h.otherWayIn([]byte(tc.id)); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
}

// The last way to sign in stays. An account that has nothing but a provider proves nothing
// here, so it is told to set a password first. The rule stands behind that all the same, for
// an account whose password goes while the request is under way.
func TestUnlink_OnlyWayInRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a, b := w.joined(m, "alice", "alice@example.test")
	l := a.links()[0]
	b.post("/account/identities/remove", unlinkBody{Identity: l.ID, Proofs: proofs{Typed: "anything"}}).refused(http.StatusForbidden, "set_password_first")
	if len(a.links()) != 1 || !b.signedIn() {
		t.Fatal("the only way in is gone")
	}

	c := w.account(func(a *account) { a.linked(providerID, "carol") })
	d := c.signedIn()
	p := c.prove(d, actionUnlink, "")
	rival := &account{w: w.another(), id: c.id}
	id := c.firstLink()
	w.after("UPDATE goauth_challenge_counters SET used = used - 1", func() { rival.set("password", "") }) // with no change of the epoch
	d.post("/account/identities/remove", unlinkBody{Identity: id, Proofs: p}).refused(http.StatusConflict, "only_way_in")
	if len(c.links()) != 1 {
		t.Fatal("the only way in is gone")
	}
}

// A linked identity is a way in when something else goes.
func TestRemove_LinkIsAWayIn(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withPasskey)
	a.linked(providerID, "alice")
	b := a.signedIn()
	b.post("/account/password/remove", stepUpBody{Proofs: a.prove(b, actionDropPhrase, "")}).want(http.StatusOK)
	a.typed = ""
	c := a.signedIn()
	a.removeKey(c, a.keys[0], a.keyProof(c, actionRemoveKey, a.keys[0].id, a.keys[0])).want(http.StatusOK)
	a.byProvider(m, "alice")

	d := w.account()
	d.linked(providerID, "dave")
	e := d.signedIn()
	e.post("/account/password/remove", stepUpBody{Proofs: proofs{Typed: d.typed}}).want(http.StatusOK)
	d.byProvider(m, "dave")
}

func TestUnlink_EndsWhatRestedOnIt(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	l := a.linked(providerID, "alice")
	byProvider, acting := a.byProvider(m, "alice"), a.byProvider(m, "alice")
	out := into[outcome](a.unlink(acting, l.ID).want(http.StatusOK))
	if byProvider.signedIn() {
		t.Error("a session that rests on the removed identity goes on")
	}
	// The acting session goes on with what this request proved, and without the provider.
	if out.SignInAgain || !slices.Equal(acting.me().Methods, []amr.Method{amr.PWD}) {
		t.Errorf("%+v: the acting session proves %q", out, acting.me().Methods)
	}
	if sent := titles(w.mails()); !slices.Equal(sent, []string{noticeUnlinked.Title}) {
		t.Errorf("the owner was sent %q", sent)
	}
	// The identity is a stranger's now, and its address is that of an account.
	m.SignIn(someone("alice", a.address))
	w.browser().signInWithProvider().refused(http.StatusConflict, "address_taken")
}

func TestUnlink_AnotherAccountsLinkRefused(t *testing.T) {
	t.Parallel()
	w, _ := federated(t)
	a, victim := w.account(), w.account()
	mine, theirs := a.linked(providerID, "alice"), victim.linked(providerID, "bob")
	b := a.signedIn()
	for _, id := range []string{theirs.ID, "", "unknown", mine.ID + "x"} {
		a.unlink(b, id).refused(http.StatusNotFound, "none")
	}
	if len(victim.links()) != 1 || len(a.links()) != 1 || a.user().Epoch != 1 {
		t.Fatal("something changed")
	}
}

func TestRelink_InputIDIsNew(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	b := a.signedIn()
	m.SignIn(someone("alice", ""))
	a.link(b, providerID).want(http.StatusOK)
	first := a.links()[0]
	stale := a.byProvider(m, "alice")
	a.unlink(b, first.ID).want(http.StatusOK)
	m.SignIn(someone("alice", ""))
	a.link(b, providerID).want(http.StatusOK)
	second := a.links()[0]
	if second.ID == first.ID || second.Identity != first.Identity {
		t.Fatalf("the link is %+v, and was %+v", second, first)
	}
	if ids := a.holdings().state.Federated.IDs(); len(ids) != 1 || string(ids[0]) != second.ID {
		t.Errorf("the reader answers %q", ids)
	}
	if stale.signedIn() {
		t.Error("a session of the first link goes on with the second")
	}
}

// Somebody who knew the password and read the mail linked an identity of their own. The owner
// resets the password, is shown the identity, and removes it.
func TestReset_PlantedLinkShownAndRemovable(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	thief := a.signedIn()
	m.SignIn(someone("the thief", "thief@example.test"))
	a.link(thief, providerID).want(http.StatusOK)
	w.mails()
	c := w.browser()
	c.post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
	a.typed = nextInput
	if thief.signedIn() {
		t.Fatal("the session of the thief outlives the reset")
	}
	b := a.signedIn()
	shown := b.me()
	if !shown.Review || len(shown.Identities) != 1 {
		t.Fatalf("the owner is shown %+v", shown)
	}
	a.unlink(b, shown.Identities[0].ID).want(http.StatusOK)
	m.SignIn(someone("the thief", "thief@example.test"))
	d := w.browser()
	d.signInWithProvider().want(http.StatusOK)
	if d.me().Address == a.address {
		t.Fatal("the identity still opens the account")
	}
}

// The erasure takes the links, and the identity can join again as somebody new.
func TestDeleteAccount_TakesItsLinks(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	b := a.byProvider(m, "alice")
	code := w.browser()
	pending := code.codeFrom(providerID) // seen by the callback before the erasure
	b.post("/account/delete", stepUpBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
	if n := w.count("links"); n != 0 {
		t.Fatalf("%d links are left", n)
	}
	code.redeem(pending).want(http.StatusOK)
	if u, err := userByAddress(t.Context(), w.app.db, a.address); err != nil || u.ID == a.id {
		t.Fatalf("the identity came back to the erased account: %v", err)
	}
}

// The recovery of an operator ends every way in that the owner did not just prove. A linked
// identity that stayed would sign in alone to an account that asked for two factors.
func TestMigration_OperatorRecoveryEndsLinkedIdentities(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t, opts...)
			a, other := w.account(carriedFactor), w.account()
			a.linked(providerID, "alice")
			a.linked(providerID, "alice at work")
			other.linked(providerID, "bob")
			a.second(w.browser(), m, "alice") // the account asks for a second factor
			b := w.browser()
			code := b.codeFrom(providerID) // seen by the callback before the recovery
			if err := w.app.operate(t.Context(), []string{"recover", a.address}, http.NoBody); err != nil {
				t.Fatal(err)
			}
			if n := len(a.links()); n != 0 || len(other.links()) != 1 {
				t.Fatalf("%d links are left, and %d of another account", n, len(other.links()))
			}
			b.redeem(code).refused(http.StatusConflict, "address_taken")
			w.browser().signInWithProvider().refused(http.StatusConflict, "address_taken")
			if a.sessionsLeft() != 0 || a.holdings().state.Federated.Any() {
				t.Fatal("the identity still opens the account")
			}
			// The owner comes back through the mailbox, and links it again.
			w.mails()
			c := w.browser()
			c.post("/reset", resetBody{Link: a.resetLink(), Next: nextInput}).want(http.StatusOK)
			a.typed = nextInput
			a.signInTo(c)
			w.mails()
			a.link(c, providerID).want(http.StatusOK)
			a.byProvider(m, "alice")
		})
	}
}
