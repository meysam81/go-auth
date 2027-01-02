package main

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
)

// lowCeiling lets a test reach the ceiling and the stop in a few attempts.
func lowCeiling(l *limits) {
	l.Identifier = attempt.Thresholds{Friction: 1, Ceiling: 2, Stop: 100, Window: 24 * time.Hour}
}

func lowStop(l *limits) {
	l.Identifier = attempt.Thresholds{Friction: 1, Ceiling: 2, Stop: 3, Window: 24 * time.Hour}
}

// climb spends attempts on an address until the next one is the first past n, each from an
// address of its own, and answers nothing about them.
func (w *world) climb(address string, n int) {
	w.t.Helper()
	for range n {
		if _, err := w.app.guard.Begin(w.t.Context(), w.app.unbound.counters, w.app.unbound.counters, address, someClient(w.t), w.now()); err != nil {
			w.t.Fatal(err)
		}
	}
}

func TestSignIn_SpellingsShareABudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.Pair = attempt.Limit{Max: 3, Window: time.Hour} }))
	a := w.account()
	b := w.browser()
	for _, spelling := range []string{a.address, strings.ToUpper(a.address), "  " + a.address + "\t"} {
		b.post("/signin", signInBody{Address: spelling, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong")
	}
	b.post("/signin", signInBody{Address: " " + strings.ToUpper(a.address), Typed: a.typed}).refused(http.StatusTooManyRequests, "too_many")
	if n := w.count("goauth_attempts"); n != 3 { // the pair, the identifier and the network
		t.Errorf("three spellings of one address have %d counters, want 3", n)
	}
}

// Every route that takes an address finds the account by the final-dot spelling of it.
func TestExample_EveryRouteTakesOneSpelling(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, open := w.account(), w.account(unverified)
	b := w.browser()
	b.post("/signin", signInBody{Address: a.address + ".", Typed: a.typed}).want(http.StatusOK)
	if got := b.me().Address; got != a.address {
		t.Errorf("signed in as %q", got)
	}
	b.post("/reset/request", addressBody{Address: a.address + "."}).want(http.StatusAccepted)
	w.mailed("reset")
	b.post("/verify-address/request", addressBody{Address: open.address + "."}).want(http.StatusAccepted)
	w.mailed("verify")
	if err := w.app.operate(t.Context(), []string{"invalidate-password", a.address + "."}, stdin("")); err != nil || !a.user().Invalidated {
		t.Errorf("an operator's command: %v", err)
	}
	outside := "owner@b\u00fccher.test"
	b.post("/signin", signInBody{Address: outside, Typed: a.typed}).want(http.StatusUnauthorized)
	if err := w.app.operate(t.Context(), []string{"invalidate-password", outside}, stdin("")); err == nil {
		t.Error("an operator's command takes a domain outside ASCII")
	}
}

func TestSignIn_UnresolvedClientIsAServerError(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account()
	pol.take()
	b := w.browser()
	b.client = "no address"
	var got answer
	ran := w.statements(func() { got = a.password(b) })
	got.refused(http.StatusInternalServerError, "fault")
	if len(ran) != 0 || len(pol.take()) != 0 {
		t.Fatalf("without a client address the sign-in ran %q", ran)
	}
}

// The one connection of this instance is taken, so the sign-in waits for it, and nothing but
// the deadline of the request ends that. How long it is does not decide the result.
func TestSignIn_WaitEndsWithTheRequestDeadline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	short := w.anotherWith(withLimits(func(l *limits) { l.Request = 50 * time.Millisecond }))
	taken, err := short.app.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := started(func() answer { return a.password(short.browser()) })
	got := r.join(t)
	if err = taken.Close(); err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		return
	}
	got.refused(http.StatusInternalServerError, "fault")
	if got.session() != "" || a.sessionsLeft() != 0 {
		t.Fatal("a sign-in that ran out of time left a session")
	}
	a.password(w.browser()).want(http.StatusOK)
}

func TestSignIn_BlockedIsAnsweredWithoutALookup(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(func(l *limits) { l.Pair = attempt.Limit{Max: 1, Window: time.Hour} }))
	a := w.account()
	b := w.browser()
	a.password(b).want(http.StatusOK)
	// The success gave the budget back: use it up.
	b.post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong")
	pol.take()
	var got answer
	ran := w.statements(func() { got = a.password(b) })
	got.refused(http.StatusTooManyRequests, "too_many")
	if again := into[refusalBody](got).Again; again == nil || !again.After(w.now()) {
		t.Errorf("the answer says to come back at %v", again)
	}
	for _, text := range ran {
		if !strings.Contains(text, "goauth_attempt") {
			t.Errorf("a blocked attempt runs %q", text)
		}
	}
	if policy := pol.take(); len(policy) != 0 {
		t.Errorf("a blocked attempt compares: %q", policy)
	}
}

// CWE-204, CWE-208: neither the work nor the statements tell which account there is.
func TestSignIn_SameStoreCallsForUnknownPasswordlessAndWrong(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	known, without := w.account(), w.account(noPassword)
	pol.take()
	var first []string
	for i, address := range []string{known.address, without.address, "nobody@example.test"} {
		b := w.browser()
		var got answer
		ran := w.statements(func() { got = b.post("/signin", signInBody{Address: address, Typed: "wrong"}) })
		got.refused(http.StatusUnauthorized, "wrong")
		if i == 0 {
			first = ran
		} else if !slices.Equal(ran, first) {
			t.Errorf("%d: ran %q, a wrong password %q", i, ran, first)
		}
	}
	if ran := pol.take(); !slices.Equal(ran, []string{"verify", "equalize", "equalize"}) {
		t.Errorf("the policy ran %q, want one derivation for each", ran)
	}
}

func TestSignIn_UnknownIdentifierAnswersAsAWrongPassword(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := w.browser()
	alike(t, "sign-in", b.post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong"),
		b.post("/signin", signInBody{Address: "nobody@example.test", Typed: "wrong"}))
}

func TestSignIn_StringAndVersionAreOneRead(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(), w.another()
	const read = "SELECT password, password_version, password_invalidated FROM users"
	ran := w.statements(func() { a.password(w.browser()).want(http.StatusOK) })
	if n := len(slices.DeleteFunc(slices.Clone(ran), func(s string) bool { return !strings.HasPrefix(s, read) })); n != 1 {
		t.Fatalf("the string and its version are read %d times together", n)
	}
	// The password changes between the fingerprint and that read. The new one is typed, so the
	// compare matches, and the fingerprint is what refuses.
	next := "another long passphrase"
	w.before(read, func() { a.replacePassword(rival, next) })
	a.typed = next
	b := w.browser()
	a.password(b).refused(http.StatusUnauthorized, "wrong")
	if a.sessionsLeft() != 0 {
		t.Fatal("a session was minted against a state that had passed")
	}
}

// replacePassword is what a reset by the owner does to the account, made on another
// instance.
func (a *account) replacePassword(w *world, next string) {
	w.t.Helper()
	u := w.user(a.id)
	if err := w.app.operatorSet(w.t.Context(), &u, next); err != nil {
		w.t.Errorf("replace the password: %v", err)
	}
}

func TestSignIn_InvalidatedPasswordAnswersAsMismatch(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(lowCeiling))
	a, plain := w.account(), w.account()
	older, err := seedRow("unused@example.test", []byte(a.typed), "")
	if err != nil {
		t.Fatal(err)
	}
	a.set("password", older.Encoded) // it would be rehashed
	a.set("password_invalidated", 1)
	before := a.user()
	pol.take()
	b := w.browser()
	wrong := b.post("/signin", signInBody{Address: plain.address, Typed: "wrong"})
	alike(t, "at Proceed", wrong, a.password(b))
	if ran := pol.take(); !slices.Equal(ran, []string{"verify", "verify"}) {
		t.Errorf("the policy ran %q", ran)
	}
	if n := w.events(audit.KindPasswordSucceeded); n != 0 {
		t.Errorf("%d successes were counted", n)
	}
	if n := w.events(audit.KindPasswordRefused); n != 2 {
		t.Errorf("the sources were charged %d times, want 2", n)
	}
	w.climb(a.address, 2)
	b2 := w.browser()
	b2.client = "192.0.2.99:1"
	if got := into[signedIn](a.password(b2).want(http.StatusOK)); got.CheckMail == "" {
		t.Fatal("the attempt was not past the ceiling")
	}
	if n := w.count("mail_queue WHERE kind = 'step-up' AND send = 0"); n != 1 {
		t.Error("the row of an ended password is flagged to be sent")
	}
	if sent := w.mails(); len(sent) != 0 {
		t.Errorf("%q was mailed", titles(sent))
	}
	if a.user() != before {
		t.Error("the row of the account changed: an ended password was rehashed")
	}
}

func TestSignIn_RefusalOnlyAfterVerify(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a, b := w.account(disabled), w.browser()
	alike(t, "disabled", b.post("/signin", signInBody{Address: "nobody@example.test", Typed: "wrong"}),
		b.post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong"))
	a.password(b).refused(http.StatusForbidden, codeDisabled)
}

// The right password of an account whose address is not verified is a mismatch: in the answer,
// in what is counted and charged, and in the row of the account. What is more goes to the
// mailbox, within the budget of the address.
func TestSignIn_UnverifiedAnswersAsMismatch_CWE204(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(func(l *limits) { l.LinkRecipient = attempt.Limit{Max: 1, Window: time.Hour} }))
	older, err := seedRow("unused@example.test", []byte(newInput), "")
	if err != nil {
		t.Fatal(err)
	}
	a := w.account(unverified)
	a.typed = newInput
	a.set("password", older.Encoded) // it would be rehashed
	before := a.user()
	from := func() *browser { b := w.browser(); b.client = someClient(t).String() + ":1"; return b }
	counted := func() int { return w.count("goauth_attempts WHERE n = 1") }

	wrong := from().post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong")
	if !strings.Contains(string(wrong.body), "verified first") {
		t.Errorf("the answer to everybody does not say that a new address is verified first: %s", wrong.body)
	}
	if n := w.count("mail_queue"); n != 0 {
		t.Errorf("a wrong password queued %d letters", n)
	}
	refusals, counters := w.events(audit.KindPasswordRefused), counted()
	alike(t, "the right password", wrong, a.password(from()))
	if n := w.events(audit.KindPasswordRefused); n != 2*refusals || refusals != 1 {
		t.Errorf("the sources were charged %d times and then %d, want once for each", refusals, n-refusals)
	}
	if n := w.events(audit.KindPasswordSucceeded); n != 0 {
		t.Errorf("%d successes were counted", n)
	}
	// The pair and the network of the other client, less the identifier, which stands at two
	// now, and the budget of the address for the letter. That of the network stays as it is.
	if n := counted(); n != counters+1+1 {
		t.Errorf("%d counters stand at one, want %d", n, counters+2)
	}
	if text := w.shared.log.String(); strings.Count(text, "matched=true") != 1 || strings.Count(text, "matched=false") != 1 {
		t.Errorf("the log does not tell the right password from the wrong one: %s", text)
	}
	if a.user() != before || a.sessionsLeft() != 0 {
		t.Error("the row of the account changed, or a session was minted")
	}
	if _, action := w.mailed("verify"); action != "" {
		t.Errorf("the link names the action %q", action)
	}
	alike(t, "over the budget of the address", wrong, a.password(from()))
	if sent := w.mails(); len(sent) != 0 {
		t.Errorf("over the budget of the address %q was mailed", titles(sent))
	}
}

func TestSignIn_RefusedAccountIsNotRehashed(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account(disabled)
	older, err := seedRow("unused@example.test", []byte(a.typed), "")
	if err != nil {
		t.Fatal(err)
	}
	a.set("password", older.Encoded)
	b := w.browser()
	b.post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong")
	a.password(b).refused(http.StatusForbidden, codeDisabled)
	if a.user().Encoded != older.Encoded {
		t.Error("a refused account was rehashed")
	}
	if n := w.events(audit.KindPasswordSucceeded); n != 0 {
		t.Error("the budgets were told of a success")
	}
	if n := w.count("goauth_attempts WHERE n = 2"); n != 2 { // the pair and the identifier
		t.Errorf("%d counters stand at two attempts, want 2", n)
	}
}

func TestSignIn_RehashesABcryptRow(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a := w.account()
	older, err := seedRow("unused@example.test", []byte(a.typed), "")
	if err != nil {
		t.Fatal(err)
	}
	a.set("password", older.Encoded)
	before := a.user()
	b := w.browser()
	a.password(b).want(http.StatusOK)
	after := a.user()
	if !strings.HasPrefix(after.Encoded, "$argon2id$") || after.Version != before.Version || after.Epoch != before.Epoch {
		t.Fatalf("the row is %.12s at version %d and epoch %d", after.Encoded, after.Version, after.Epoch)
	}
	if !b.signedIn() {
		t.Fatal("the rehash ended the session it was made for")
	}
	a.password(w.browser()).want(http.StatusOK)
}

func TestSignIn_RehashLosesToReset(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol))
	a, rival := w.account(), w.another()
	older, err := seedRow("unused@example.test", []byte(a.typed), "")
	if err != nil {
		t.Fatal(err)
	}
	a.set("password", older.Encoded)
	var reset string
	w.before("UPDATE users SET password = ? WHERE id = ? AND password = ?", func() {
		a.replacePassword(rival, "another long passphrase")
		reset = rival.user(a.id).Encoded
	})
	b := w.browser()
	a.password(b).refused(http.StatusConflict, "moved")
	if reset == "" || a.user().Encoded != reset {
		t.Fatal("a rehash of the old password overwrote the new one")
	}
	if a.sessionsLeft() != 0 {
		t.Fatal("a session was minted")
	}

	// The same password set again is another version: what the compare proved is gone.
	d := w.account()
	if older, err = seedRow("unused@example.test", []byte(d.typed), ""); err != nil {
		t.Fatal(err)
	}
	d.set("password", older.Encoded)
	w.before("UPDATE users SET password = ? WHERE id = ? AND password = ?", func() { d.replacePassword(rival, d.typed) })
	d.password(w.browser()).refused(http.StatusConflict, "moved")

	// Beside a rehash of the same password by another request the sign-in goes on.
	c := w.account()
	if older, err = seedRow("unused@example.test", []byte(c.typed), ""); err != nil {
		t.Fatal(err)
	}
	c.set("password", older.Encoded)
	w.before("UPDATE users SET password = ? WHERE id = ? AND password = ?", func() { c.password(rival.browser()).want(http.StatusOK) })
	c.password(w.browser()).want(http.StatusOK)
}

// A stranger signed up with a free address, and the account was blocked before anybody
// verified it. Its password is the stranger's, so it is a mismatch as well: that the account is
// closed would tell them that the address had none before (CWE-204).
func TestSignIn_BlockedAndUnverifiedAnswersAsMismatch_CWE204(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(unverified, disabled)
	b := w.browser()
	wrong := b.post("/signin", signInBody{Address: a.address, Typed: "wrong"}).refused(http.StatusUnauthorized, "wrong")
	charged := w.events(audit.KindPasswordRefused)
	alike(t, "the right password", wrong, a.password(b))
	if n := w.events(audit.KindPasswordRefused) - charged; n != 1 {
		t.Errorf("the right password charged the sources %d times, want once", n)
	}
	if sent := w.mails(); len(sent) != 0 {
		t.Errorf("a blocked account is mailed %q", titles(sent))
	}
}

func TestSignIn_CeilingWritesNothing(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(lowCeiling))
	a := w.account()
	older, err := seedRow("unused@example.test", []byte(a.typed), "")
	if err != nil {
		t.Fatal(err)
	}
	a.set("password", older.Encoded)
	before := a.user()
	w.climb(a.address, 2)
	ran := w.statements(func() { a.password(w.browser()).want(http.StatusOK) })
	var wrote []string
	for _, text := range ran {
		if s := (&step{text: text}); !s.control() && !strings.HasPrefix(text, "SELECT") && !strings.Contains(text, "goauth_attempt") {
			wrote = append(wrote, text)
		}
	}
	if len(wrote) != 1 || !strings.HasPrefix(wrote[0], "INSERT INTO mail_queue") {
		t.Fatalf("a right password past the ceiling writes %q, want one row of the queue", wrote)
	}
	if a.user() != before || a.sessionsLeft() != 0 {
		t.Fatal("the account changed")
	}
}

func TestSignIn_CeilingSameWritesForMatchWrongAndUnknown(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(lowCeiling))
	right, wrong := w.account(), w.account()
	pol.take()
	var first []string
	for i, in := range []signInBody{{right.address, right.typed}, {wrong.address, "wrong"}, {"nobody@example.test", "wrong"}} {
		w.climb(in.Address, 2)
		ran := w.statements(func() { w.browser().post("/signin", in).want(http.StatusOK) })
		if i == 0 {
			first = ran
		} else if !slices.Equal(ran, first) {
			t.Errorf("%d: ran %q, a right password %q", i, ran, first)
		}
	}
	if n := w.count("mail_queue WHERE send = 1"); n != 1 || w.count("mail_queue") != 3 {
		t.Errorf("%d of %d rows are to be sent, want 1 of 3", n, w.count("mail_queue"))
	}
	if ran := pol.take(); len(ran) != 3 {
		t.Errorf("the policy ran %q, want one derivation for each", ran)
	}
}

// Past the ceiling one sentence goes to everybody, so it promises no link: each of these
// gives the right password and is mailed nothing.
func TestSignIn_CeilingPromisesNoLink(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling), withLimits(func(l *limits) { l.StepUpMail = attempt.Limit{Max: 1, Window: time.Hour} }))
	mailed := w.account()
	mailed.mailedStepUp(w.browser())
	stopped := w.account()
	w.climb(stopped.address, w.app.cfg.Limits.Identifier.Stop)
	open, closed := w.account(unverified), w.account(disabled)
	w.climb(open.address, 2)
	w.climb(closed.address, 2)
	for what, a := range map[string]*account{
		"an address that is not verified": open, "a blocked account": closed, "an account past the stop": stopped,
		"an account over the budget of its letters": mailed,
	} {
		b := w.browser()
		b.client = someClient(t).String() + ":1"
		got := into[signedIn](a.password(b).want(http.StatusOK))
		if sent := w.mails(); len(sent) != 0 {
			t.Errorf("%s is mailed %q", what, titles(sent))
		}
		if got.CheckMail == "" || strings.Contains(got.CheckMail, "is on its way") {
			t.Errorf("%s is mailed nothing and told %q", what, got.CheckMail)
		}
	}
}

func TestSignIn_CeilingAnswersAreIdentical(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(lowCeiling))
	right, wrong, closed := w.account(), w.account(), w.account(disabled)
	var got [4]answer
	for i, in := range [len(got)]signInBody{
		{right.address, right.typed}, {wrong.address, "wrong"}, {"nobody@example.test", "wrong"}, {closed.address, closed.typed},
	} {
		w.climb(in.Address, 2)
		got[i] = w.browser().post("/signin", in)
	}
	if got[0].status != http.StatusOK || !slices.ContainsFunc(got[0].cookies, func(c *http.Cookie) bool {
		return c.Name == browserCookie && c.HttpOnly && c.SameSite == http.SameSiteStrictMode
	}) {
		t.Fatalf("past the ceiling the answer is %d with %q", got[0].status, cookieShapes(got[0]))
	}
	for i := range got {
		alike(t, "past the ceiling", got[0], got[i])
	}
}

func TestSignIn_ClosedRunsEqualise(t *testing.T) {
	t.Parallel()
	pol := realHashing(t)
	w := newWorld(t, withHashing(pol), withLimits(lowStop))
	a := w.account()
	pol.take()
	for _, in := range []signInBody{{a.address, a.typed}, {"nobody@example.test", "wrong"}} {
		w.climb(in.Address, 3)
		if got := into[signedIn](w.browser().post("/signin", in).want(http.StatusOK)); got.CheckMail == "" {
			t.Errorf("past the stop the answer is %+v", got)
		}
		if ran := pol.take(); !slices.Equal(ran, []string{"equalize"}) {
			t.Errorf("past the stop the policy ran %q, want one dummy run", ran)
		}
	}
	if n := w.count("mail_queue WHERE send = 1"); n != 0 {
		t.Error("a password that was not compared is taken for right")
	}
}

func TestSignIn_RolledBackRequestKeepsItsHits(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, other := w.account(), w.another()
	undo := w.fail("FROM users WHERE address", errInjected)
	for range 2 {
		a.password(w.browser()).refused(http.StatusInternalServerError, "fault")
	}
	undo()
	if n := other.count("goauth_attempts WHERE n = 2"); n != 2 {
		t.Fatalf("%d counters stand at two attempts: a request that failed gave its guess back", n)
	}
}

// replaces signs in on top of a session, once of the same account and once of another, and
// asserts that the earlier session is over. RFC 6265 section 8.4, CWE-384.
func replaces(t *testing.T, w *world, a *account, how func(b *browser)) {
	t.Helper()
	for name, before := range map[string]*account{"the same account": a, "another account": w.account()} {
		b := before.signedIn()
		captured := b.copied()
		if !captured.signedIn() {
			t.Fatalf("%s: the session is not live to begin with", name)
		}
		how(b)
		if got := b.me(); got.Address != a.address {
			t.Errorf("%s: signed in as %s", name, got.Address)
		}
		if b.jar[sessionCookie] == captured.jar[sessionCookie] {
			t.Errorf("%s: the sign-in kept the token that was there before it", name)
		}
		if captured.signedIn() {
			t.Errorf("%s: the session the request arrived with goes on", name)
		}
		if left := before.sessionsLeft(); before != a && left != 0 {
			t.Errorf("%s: %d sessions are left", name, left)
		}
	}
}

func TestSignIn_ReplacesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	replaces(t, w, a, func(b *browser) { a.signIn(b) })
}

func TestSignIn_ChangeBeforeTheMintRefuses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(), w.another()
	// The session is written and not active yet.
	w.after("INSERT INTO goauth_families", func() {
		// Without the revoke that goes with a change: what must refuse here is the second look
		// of the mint.
		u := rival.user(a.id)
		if ok, err := writePassword(t.Context(), rival.app.db, u.ID, u.Address, u.Version, "another"); err != nil || !ok {
			t.Errorf("write a password: %t, %v", ok, err)
		}
		a.bump(rival)
	})
	b := w.browser()
	a.password(b).refused(http.StatusUnauthorized, "wrong")
	if a.sessionsLeft() != 0 || b.jar[sessionCookie] != "" {
		t.Fatal("a session outlived the password it was minted for")
	}
}

func TestSignOut_EndsAStaleSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	a.bump(w) // the stamp is stale: a request with this cookie is refused
	if b.signedIn() {
		t.Fatal("a stale session verifies")
	}
	if a.sessionsLeft() != 1 {
		t.Fatal("the family is gone before the sign-out")
	}
	got := b.post("/signout", struct{}{}).want(http.StatusOK)
	if a.sessionsLeft() != 0 {
		t.Error("signing out left the session of a stale cookie")
	}
	if len(got.cookies) != 1 || got.cookies[0].Name != sessionCookie || got.cookies[0].MaxAge >= 0 {
		t.Errorf("the cookie was not cleared: %q", cookieShapes(got))
	}
	w.browser().post("/signout", struct{}{}).want(http.StatusOK) // without a cookie there is nothing to end
}

// A rehash that finds another string under the same version signs in only when that string
// takes the password (hash, keepRehash). Fails when the comparison is passed over.
func TestSignIn_RehashFindsAnotherPasswordRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	u := a.user()
	a.set("password", quickEncode(quickPrefix, []byte("not the one that was typed")))
	err := w.app.keepRehash(t.Context(), &u, []byte(a.typed), "never written")
	if err == nil {
		t.Fatal("a sign-in goes on although the stored string takes another password")
	}
}

// A sign-out that could not end the session says so and keeps the cookie. Fails when the
// error of End is passed over.
func TestSignOut_FailedEndIsNotDone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	stop := w.w.on(func(s *step) error {
		if s.phase == starting && strings.HasPrefix(s.text, "UPDATE goauth_session") {
			return errInjected
		}
		return nil
	})
	got := b.post("/signout", struct{}{})
	stop()
	if got.status != http.StatusInternalServerError || b.jar[sessionCookie] == "" {
		t.Fatalf("a sign-out that ended nothing answers %d, cookie kept %t", got.status, b.jar[sessionCookie] != "")
	}
	b.post("/signout", struct{}{}).want(http.StatusOK)
	if a.sessionsLeft() != 0 {
		t.Fatal("the repeated sign-out ended nothing")
	}
}

// A password of eight characters is enough beside a second factor. Once the last one is
// dropped it is the only factor, and the application learns its length only when it is next
// typed (NIST SP 800-63B-4, section 3.1.1.2).
func TestSignIn_ShortPasswordAfterLastFactorDropped(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	a := w.account(withCode)
	b := a.signedIn()
	short := rand.Text()[:minOneOfTwo]
	b.post("/account/password", passwordBody{Next: short, Proofs: a.prove(b, actionNewPhrase, "")}).want(http.StatusOK)
	a.typed = short
	b = w.browser()
	if first := into[signedIn](a.password(b).want(http.StatusOK)); first.Longer {
		t.Error("beside a second factor the password is called short")
	}
	b = a.signedIn()
	w.shared.clock.advance(30 * time.Second)
	b.post("/account/totp/remove", stepUpBody{Proofs: a.prove(b, actionRemoveCode, "")}).want(http.StatusOK)
	if got := into[signedIn](a.password(w.browser()).want(http.StatusOK)); !got.SignedIn || !got.Longer {
		t.Errorf("a password of %d characters is now the only factor, and its sign-in answers %+v", minOneOfTwo, got)
	}
	// Past the ceiling the password is typed here and the session comes with the link.
	c := w.browser()
	link := a.mailedStepUp(c)
	if got := into[signedIn](c.post("/signin/step-up", linkBody{Link: link}).want(http.StatusOK)); !got.SignedIn || !got.Longer {
		t.Errorf("the mailed step-up answers %+v", got)
	}
}

// Code points are counted, not bytes, and the boundary is that of a new password.
func TestSignIn_LengthOfALonePassword(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for given, short := range map[string]bool{
		strings.Repeat("a", minAlone-1): true, strings.Repeat("a", minAlone): false,
		strings.Repeat("\u00e4", minAlone-1): true, strings.Repeat("\u00e4", minAlone): false,
	} {
		a := w.account()
		a.typed = given
		a.set("password", quickEncode(quickPrefix, []byte(given)))
		if got := into[signedIn](a.password(w.browser()).want(http.StatusOK)); !got.SignedIn || got.Longer != short {
			t.Errorf("%d code points answer %+v", len([]rune(given)), got)
		}
	}
}

// Past the ceiling the binding says whether the typed password was short, right or wrong, so
// it differs in nothing between the two. Only the flag beside it knows, and the worker reads it.
func TestSignIn_CeilingMarksAShortPasswordRightOrWrong(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(lowCeiling))
	brief, long := strings.Repeat("a", minAlone-1), strings.Repeat("a", minAlone)
	for _, tc := range []struct {
		name, held, typed string
		short, matches    bool
	}{
		{"short and right", brief, brief, true, true},
		{"short and wrong", long, brief, true, false},
		{"long and right", long, long, false, true},
		{"long and wrong", brief, long, false, false},
	} {
		a := w.account()
		a.set("password", quickEncode(quickPrefix, []byte(tc.held)))
		w.climb(a.address, 2)
		w.browser().post("/signin", signInBody{Address: a.address, Typed: tc.typed}).want(http.StatusOK)
		var raw string
		var send int
		if err := w.app.db.QueryRowContext(t.Context(), `SELECT facts, send FROM mail_queue WHERE subject = $1`, a.id).Scan(&raw, &send); err != nil {
			t.Fatal(err)
		}
		var f facts
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			t.Fatal(err)
		}
		if f.Binding.Short != tc.short || (send == 1) != tc.matches {
			t.Errorf("%s: the row says short %t and send %d", tc.name, f.Binding.Short, send)
		}
	}
	// Nobody has this address, and the row says the same.
	w.climb("nobody@example.test", 2)
	w.browser().post("/signin", signInBody{Address: "nobody@example.test", Typed: brief}).want(http.StatusOK)
	if n := w.count("mail_queue WHERE facts LIKE '%\"short\":true%'"); n != 3 {
		t.Errorf("%d rows say short, want 3", n)
	}
}
