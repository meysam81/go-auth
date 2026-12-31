package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

// The other provider of a world with two.
const otherProvider = "other"

// federated is a world whose provider is the mock, and the mock.
func federated(t *testing.T, opts ...option) (*world, *oidcrptest.IdP) {
	t.Helper()
	m := oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
	w := newWorld(t, append([]option{withMock(m, m.Provider(providerID, testOrigin+callbackPath+providerID))}, opts...)...)
	m.SetNow(w.shared.clock.now)
	return w, m
}

// twoProviders is a world with two issuers.
func twoProviders(t *testing.T, opts ...option) (w *world, one, two *oidcrptest.IdP) {
	t.Helper()
	one = oidcrptest.NewIdP(t, oidcrptest.GenericOIDC)
	two = one.Peer("two", oidcrptest.GenericOIDC)
	w = newWorld(t, append([]option{withMock(one,
		one.Provider(providerID, testOrigin+callbackPath+providerID), two.Provider(otherProvider, testOrigin+callbackPath+otherProvider))}, opts...)...)
	one.SetNow(w.shared.clock.now)
	two.SetNow(w.shared.clock.now)
	return w, one, two
}

func withMock(m *oidcrptest.IdP, offered ...oidcrp.Provider) option {
	return func(o *options) {
		o.idp = &otherIDP{outbound: m.Client(), offered: offered, visit: func(to string) string {
			r, err := m.Authorize(to)
			if err != nil {
				panic(err) // the mock refuses a request of this program
			}
			return r.URL.String()
		}}
	}
}

// someone is an identity at the mock whose address the provider vouches for.
func someone(subject, address string) oidcrptest.Identity {
	return oidcrptest.Identity{Subject: subject, Email: address, EmailVerified: oidcrptest.True}
}

// beginAt starts a sign-in through a provider and returns where the page sends the browser.
func (b *browser) beginAt(provider string) string {
	b.w.t.Helper()
	return into[goTo](b.post("/federated/begin", providerBody{Provider: provider}).want(http.StatusOK)).URL
}

// comeBack visits the provider and returns the request with which the browser comes back.
func (b *browser) comeBack(to string) *http.Request {
	b.w.t.Helper()
	visit := func(to string) string { return b.w.shared.own.visit(b.w.t, to) }
	if b.w.opts.idp != nil {
		visit = b.w.opts.idp.visit
	}
	back := visit(to)
	path, ok := strings.CutPrefix(back, testOrigin)
	if !ok {
		b.w.t.Fatalf("the provider sends the browser to %s", back)
	}
	return b.request(http.MethodGet, path, nil)
}

// told is what the callback puts into the fragment.
func (a answer) told(name string) string {
	a.t.Helper()
	a.want(http.StatusSeeOther)
	if a.session() != "" {
		a.t.Fatal("the callback sets a session")
	}
	fragment, ok := strings.CutPrefix(a.header.Get("Location"), testOrigin+"/#")
	q, err := url.ParseQuery(fragment)
	if !ok || err != nil || len(q) != 1 || q.Get(name) == "" {
		a.t.Fatalf("the callback sends the browser to %q, want %q in the fragment", a.header.Get("Location"), name)
	}
	return q.Get(name)
}

// codeFrom goes to the provider and back, and returns the hand-off code.
func (b *browser) codeFrom(provider string) string {
	b.w.t.Helper()
	return b.send(b.comeBack(b.beginAt(provider))).told(backWithCode)
}

func (b *browser) redeem(code string) answer {
	return b.post("/federated/redeem", redeemBody{Code: code})
}

func (b *browser) signInWithProvider() answer {
	b.w.t.Helper()
	return b.redeem(b.codeFrom(providerID))
}

// linked gives an account the identity with that subject at a provider.
func (a *account) linked(provider, subject string) *link {
	a.w.t.Helper()
	p, err := a.w.app.providers.Resolve(a.w.t.Context(), provider)
	if err != nil {
		a.w.t.Fatal(err)
	}
	l := link{ID: rand.Text(), Subject: a.id, Provider: provider, Issuer: p.Issuer, Identity: subject, CreatedAt: a.w.now()}
	if ok, addErr := addLink(a.w.t.Context(), a.w.app.db, &l); addErr != nil || !ok {
		a.w.t.Fatalf("link an identity: %t, %v", ok, addErr)
	}
	return &l
}

// withLink links the one identity of the program's own provider.
func withLink(a *account) { a.w.t.Helper(); a.linked(providerID, a.w.shared.own.identity.Subject) }

func (a *account) links() []link {
	a.w.t.Helper()
	out, err := linksOf(a.w.t.Context(), a.w.app.db, a.id)
	if err != nil {
		a.w.t.Fatal(err)
	}
	return out
}

// byProvider signs the identity with that subject in and returns the browser.
func (a *account) byProvider(m *oidcrptest.IdP, subject string) *browser {
	a.w.t.Helper()
	m.SignIn(someone(subject, a.address))
	b := a.w.browser()
	if got := into[signedIn](b.signInWithProvider().want(http.StatusOK)); !got.SignedIn {
		a.w.t.Fatalf("the sign-in answers %+v", got)
	}
	return b
}

// joined is the account that a first sign-in through the provider makes.
func (w *world) joined(m *oidcrptest.IdP, subject, address string) (*account, *browser) {
	w.t.Helper()
	m.SignIn(someone(subject, address))
	b := w.browser()
	b.signInWithProvider().want(http.StatusOK)
	u, err := userByAddress(w.t.Context(), w.app.db, address)
	if err != nil {
		w.t.Fatal(err)
	}
	return &account{w: w, id: u.ID, address: address}, b
}

// --- signing in

func TestWalk_Federated(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]option{"one database": nil, "two databases": {splitSessions}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t, opts...)
			a, b := w.joined(m, "alice", "alice@example.test")
			if got := b.me(); !slices.Equal(got.Methods, []amr.Method{amr.FED}) || got.Password || len(got.Identities) != 1 {
				t.Fatalf("the settings show %+v", got)
			}
			if sent := w.mails(); !slices.Equal(titles(sent), []string{noticeJoined.Title}) {
				t.Errorf("the owner was sent %q", titles(sent))
			}
			b.post("/signout", struct{}{}).want(http.StatusOK)
			// The same person again, in another browser.
			c := a.byProvider(m, "alice")
			if n := w.count("users"); n != 1 || c.me().Address != a.address {
				t.Fatalf("%d accounts after the second sign-in", n)
			}
			// A password through the mailbox, then a second identity behind it, and the first one goes.
			c.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
			mailed, _ := w.mailed("reset")
			a.typed = nextInput
			c.post("/reset", resetBody{Link: mailed, Next: a.typed}).want(http.StatusOK)
			if c.signedIn() {
				t.Fatal("a reset leaves a session")
			}
			a.signInTo(c)
			first := c.me().Identities[0].ID
			m.SignIn(someone("alice at work", "work@example.test"))
			out := into[outcome](a.link(c, providerID).want(http.StatusOK))
			if !out.Done || out.SignInAgain || !c.signedIn() {
				t.Fatalf("the link answers %+v", out)
			}
			c.post("/account/identities/remove", unlinkBody{Identity: first, Proofs: proofs{Typed: a.typed}}).want(http.StatusOK)
			if got := c.me(); len(got.Identities) != 1 || got.Identities[0].ID == first {
				t.Fatalf("the settings show %+v", got.Identities)
			}
			if d := a.byProvider(m, "alice at work"); d.me().Address != a.address {
				t.Fatal("the second identity signs in to another account")
			}
		})
	}
}

func TestFederatedSignIn_LinkCommittedBeforeFingerprint(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	code := b.codeFrom(providerID)
	undo := w.fail("INSERT INTO links", errInjected)
	b.redeem(code).refused(http.StatusInternalServerError, "fault")
	undo()
	if n := w.count("users") + w.count("links") + w.count("goauth_families"); n != 0 {
		t.Fatalf("%d rows are left of an account whose link was not written", n)
	}
	code = b.codeFrom(providerID)
	written, read := -1, -1
	inserted := false
	for i, text := range w.statements(func() { b.redeem(code).want(http.StatusOK) }) {
		switch {
		case strings.HasPrefix(text, "INSERT INTO links"):
			inserted = true
		case text == "COMMIT" && inserted && written < 0:
			written = i
		case strings.HasPrefix(text, "SELECT id, subject, provider, issuer, identity, created_at FROM links WHERE subject") && read < 0:
			read = i // the reader, whose answer the fingerprint is made of
		default:
		}
	}
	if written < 0 || read < written {
		t.Fatalf("the link is committed by statement %d and read by %d", written, read)
	}
}

func TestFederatedSignIn_NewAccountTakesOnlyAVerifiedAddress(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	for name, id := range map[string]oidcrptest.Identity{
		"an address nobody has shown to be theirs": {Subject: "1", Email: "victim@example.test", EmailVerified: oidcrptest.False},
		"an address without a word about it":       {Subject: "2", Email: "victim@example.test"},
		"no address":                               {Subject: "3"},
		"a name that looks like one":               {Subject: "4", PreferredUsername: "victim@example.test"},
		"one that no account can have":             someone("5", "a b@example.test"),
	} {
		m.SignIn(id)
		w.browser().signInWithProvider().refused(http.StatusForbidden, "no_address")
		if n := w.count("users") + w.count("links") + w.count("mail_queue"); n != 0 {
			t.Errorf("%s: %d rows were written", name, n)
		}
	}
	m.SignIn(someone("6", "Victim@Example.test"))
	w.browser().signInWithProvider().want(http.StatusOK)
	if u, err := userByAddress(t.Context(), w.app.db, "victim@example.test"); err != nil || !u.Verified || u.Encoded != "" {
		t.Errorf("the account is %+v, %v", u, err)
	}
}

// A provider vouches for one mailbox, and the spelling that is stored is never that of another
// one. Some characters lowercase to a letter that they are no capital of: U+212A, the Kelvin
// sign, becomes "k". Whoever holds the look-alike would otherwise own the account of the other
// address before its owner signs up (CWE-178, CWE-287).
func TestFederatedSignIn_AddressIsNotFoldedIntoAnother(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ vouched, other string }{
		"the Kelvin sign in the local part":  {"\u212Aevin@example.test", "kevin@example.test"},
		"a dotted capital I in the domain":   {"victim@\u0130nbox.test", "victim@inbox.test"},
		"a dotted capital I before the sign": {"\u0130van@example.test", "ivan@example.test"},
		"the ohm sign":                       {"\u2126@example.test", "\u03c9@example.test"},
		"the angstrom sign":                  {"\u212Bke@example.test", "\u00e5ke@example.test"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			m.SignIn(someone("mallory", tc.vouched))
			got := w.browser().signInWithProvider()
			if u, err := userByAddress(t.Context(), w.app.db, tc.other); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("the provider vouched for %+q, and the account of %+q is %+v, %v", tc.vouched, tc.other, u, err)
			}
			got.refused(http.StatusForbidden, "no_address")
			if n := w.count("users") + w.count("links") + w.count("mail_queue"); n != 0 {
				t.Errorf("%d rows were written", n)
			}
		})
	}
}

// The mailbox has an account. The provider vouches for it with the final dot of its domain,
// which is no second account, and one outside ASCII is no address here (CWE-178).
func TestFederatedSignIn_SpellingOfATakenAddressIsRefused_CWE178(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	m.SignIn(someone("mallory", a.address+"."))
	w.browser().signInWithProvider().refused(http.StatusConflict, "address_taken")
	m.SignIn(someone("mallory", "owner@b\u00fccher.test"))
	w.browser().signInWithProvider().refused(http.StatusForbidden, "no_address")
	if users, links := w.count("users"), w.count("links"); users != 1 || links != 0 {
		t.Errorf("one mailbox has %d accounts and %d links", users, links)
	}
}

// The address of a provider never leads to an account, whoever holds it and whatever state it
// is in (CWE-287). In no order of the two does a stranger get in.
func TestFederatedSignIn_CollidingAddressRefused(t *testing.T) {
	t.Parallel()
	for name, has := range map[string][]credential{
		"verified": nil, "not verified": {unverified}, "disabled": {disabled}, "with a second factor": {withCode},
		"nothing to type": {noPassword},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			a := w.account(has...)
			before := a.user()
			m.SignIn(someone("a stranger", strings.ToUpper(a.address)))
			w.browser().signInWithProvider().refused(http.StatusConflict, "address_taken")
			if a.user() != before || len(a.links()) != 0 || a.sessionsLeft() != 0 || w.count("users") != 1 {
				t.Fatal("a colliding address changed the account")
			}
		})
	}
}

func TestFederatedSignIn_KeyedByProviderIssuerAndSubject(t *testing.T) {
	t.Parallel()
	w, one, two := twoProviders(t)
	a, b := w.account(), w.account()
	a.linked(providerID, "same")
	b.linked(otherProvider, "same")
	at := func(provider string) *browser {
		c := w.browser()
		c.redeem(c.codeFrom(provider)).want(http.StatusOK)
		return c
	}
	one.SignIn(someone("same", "one@example.test"))
	two.SignIn(someone("same", "two@example.test"))
	if x, y := at(providerID).me().Address, at(otherProvider).me().Address; x != a.address || y != b.address {
		t.Fatalf("one subject at two providers signs in to %s and %s", x, y)
	}
	// The same subject under another issuer of the same provider id is another person, and so it
	// is at the same issuer under another provider id.
	for column, address := range map[string]string{"issuer": "one@example.test", "provider": "two@example.test"} {
		of, provider, m := a, providerID, one
		if column == "provider" {
			of, provider, m = b, otherProvider, two
		}
		if _, err := w.app.db.ExecContext(t.Context(), `UPDATE links SET `+column+` = 'https://former.example.test' WHERE subject = $1`, of.id); err != nil { //nolint:gosec // G202: a column of the test
			t.Fatal(err)
		}
		m.SignIn(someone("same", address))
		if got := at(provider).me().Address; got != address {
			t.Fatalf("a link of another %s signs in to %s", column, got)
		}
	}
}

// What a provider says later about the address changes nothing: neither whose account it is,
// nor the address that mail goes to.
func TestFederatedSignIn_ProviderChangesTheAddress(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a, _ := w.joined(m, "alice", "alice@example.test")
	victim := w.account()
	m.SignIn(someone("alice", victim.address))
	b := w.browser()
	b.signInWithProvider().want(http.StatusOK)
	if got := b.me().Address; got != a.address || a.user().Address != "alice@example.test" || len(victim.links()) != 0 {
		t.Fatalf("a changed address signs in to %s", got)
	}
	m.SignIn(oidcrptest.Identity{Subject: "alice"})
	w.browser().signInWithProvider().want(http.StatusOK) // no address is needed for a link that is there
}

// The owner takes the identity off the account while somebody signs in with it. That lands in
// turn after the statements that leave no transaction and no rows open, and nobody is signed in
// by it afterwards.
func TestFederatedSignIn_UnlinkedMeanwhileRefused(t *testing.T) {
	t.Parallel()
	// land has the unlink land after the statement with that index and reports whether it did.
	land := func(t *testing.T, index int) (landed bool, ran int) {
		t.Helper()
		w, m := federated(t)
		a := w.account()
		l := a.linked(providerID, "alice")
		m.SignIn(someone("alice", a.address))
		owner, rival := a.signedIn(), w.another()
		in := unlinkBody{Identity: l.ID, Proofs: a.prove(owner, actionUnlink, l.ID)}
		b := w.browser()
		code := b.codeFrom(providerID)
		w.w.on(func(s *step) error {
			if s.phase != ended {
				return nil
			}
			ran++
			// A write that returns rows holds SQLite until they are closed.
			between := !s.inTx && !s.control() && !strings.Contains(s.text, "RETURNING") || s.text == "COMMIT" || s.text == "ROLLBACK"
			if ran == index+1 && between {
				landed = true
				owner.on(rival).post("/account/identities/remove", in).want(http.StatusOK)
			}
			return nil
		})
		got := b.redeem(code)
		if landed && (b.signedIn() || a.sessionsLeft() != 1) {
			t.Errorf("after statement %d: %d %s, and %d sessions are left, want that of the owner", index, got.status, got.body, a.sessionsLeft())
		}
		return landed, ran
	}
	// Each world is a subtest of its own, so that its connections are closed when it ends.
	all := 0
	var places atomic.Int64
	t.Run("nothing lands", func(t *testing.T) { _, all = land(t, -1) }) //nolint:paralleltest // the others need its answer
	t.Run("after statement", func(t *testing.T) {                       //nolint:paralleltest // its own subtests are
		for i := range all {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				if landed, _ := land(t, i); landed {
					places.Add(1)
				}
			})
		}
	})
	if places.Load() < 7 {
		t.Fatalf("the unlink landed in %d places", places.Load())
	}
}

func TestFederatedSignIn_ClosedAccountRefused(t *testing.T) {
	t.Parallel()
	for code, shut := range map[string]credential{codeDisabled: disabled, codeUnverified: unverified} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			for _, a := range []*account{w.account(), w.account(withCode)} {
				a.linked(providerID, a.id)
				m.SignIn(someone(a.id, a.address))
				shut(a)
				w.browser().signInWithProvider().refused(http.StatusForbidden, code)
				if a.sessionsLeft() != 0 || w.count("goauth_challenges") != 0 {
					t.Error("a closed account has a session or a second step")
				}
			}
		})
	}
}

func TestFederatedSignIn_ReplacesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a, other := w.account(), w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	b, c := a.signedIn(), other.signedIn()
	was, theirs := b.copied(), c.copied()
	b.signInWithProvider().want(http.StatusOK)
	c.signInWithProvider().want(http.StatusOK)
	if was.signedIn() || theirs.signedIn() || other.sessionsLeft() != 0 || a.sessionsLeft() != 2 {
		t.Fatalf("a session of the browser from before goes on: %d and %d are left", a.sessionsLeft(), other.sessionsLeft())
	}
}

// Begin writes a flow and may fetch a document for anybody who asks (CWE-770).
func TestFederatedSignIn_BeginsAreLimited(t *testing.T) {
	t.Parallel()
	w, m := federated(t, withLimits(func(l *limits) { l.Federations = attempt.Limit{Max: 2, Window: time.Hour} }))
	b := w.browser()
	b.beginAt(providerID)
	b.beginAt(providerID)
	flows, asked := w.count("goauth_flows"), len(m.Requests())
	b.post("/federated/begin", providerBody{Provider: providerID}).refused(http.StatusTooManyRequests, "too_many")
	if w.count("goauth_flows") != flows || len(m.Requests()) != asked {
		t.Error("over the budget a flow was written or the provider was asked")
	}
	c := w.browser()
	c.client = "198.51.100.7:1"
	c.beginAt(providerID)
}

func TestFederatedBegin_UnknownProviderRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	for _, name := range []string{"", "unknown", "../example", strings.Repeat("a", 65), "a\x00b"} {
		w.browser().post("/federated/begin", providerBody{Provider: name}).refused(http.StatusNotFound, "provider")
	}
	if w.count("goauth_flows") != 0 || len(m.Requests()) != 0 {
		t.Error("a refused begin wrote or asked something")
	}
}

// --- the second step

// withUV sets the flag that says the user was verified.
func withUV(c *webauthntest.Ceremony) { c.Flags |= 0x04 }

// second signs the identity in and returns the challenge of the second step.
func (a *account) second(b *browser, m *oidcrptest.IdP, subject string) string {
	a.w.t.Helper()
	m.SignIn(someone(subject, a.address))
	got := into[signedIn](b.signInWithProvider().want(http.StatusOK))
	if got.SignedIn || got.Challenge == "" || b.jar[sessionCookie] != "" {
		a.w.t.Fatalf("a provider signs in alone although a second factor is held: %+v", got)
	}
	return got.Challenge
}

func TestSecondStep_FederatedThenFactor(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		has  []credential
		send func(a *account, b *browser, first string) answer
		want []amr.Method
	}{
		"code": {[]credential{withCode}, func(a *account, b *browser, first string) answer {
			return b.post("/signin/totp", codeBody{Challenge: first, Code: a.code()})
		}, []amr.Method{amr.FED, amr.OTP}},
		"recovery code": {[]credential{withCode, withSheet}, func(a *account, b *browser, first string) answer {
			return b.post("/signin/recovery", codeBody{Challenge: first, Code: a.recoveryCode()})
		}, []amr.Method{amr.FED, methodRecovery}},
		"security key": {[]credential{withSecurityKey}, func(a *account, b *browser, first string) answer {
			return a.keyAfterPassword(b, first, a.keys[0])
		}, []amr.Method{amr.FED, amr.HWK}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			a := w.account(tc.has...)
			a.linked(providerID, "alice")
			b := w.browser()
			first := a.second(b, m, "alice")
			if a.sessionsLeft() != 0 {
				t.Fatal("a session exists before the second step")
			}
			tc.send(a, b, first).want(http.StatusOK)
			if got := b.me().Methods; !slices.Equal(got, tc.want) {
				t.Fatalf("the session proves %q, want %q", got, tc.want)
			}
		})
	}
}

// A security key that answers with "user verified" after a provider signed the person in does
// not become a key that verifies its user: whoever holds the key alone would then hold two
// factors.
func TestSecondStep_FederatedNeverInitialisesUV(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withSecurityKey)
	a.linked(providerID, "alice")
	verified := func(first string, b *browser) answer {
		g := into[begun](b.post("/signin/factor/begin", factorBeginBody{Challenge: first}).want(http.StatusOK))
		raw, err := a.keys[0].auth.Assert(g.Options, testOrigin, withUV)
		if err != nil {
			t.Fatal(err)
		}
		return b.post("/signin/factor/finish", factorFinishBody{Challenge: first, FlowID: g.FlowID, Response: raw})
	}
	b := w.browser()
	verified(a.second(b, m, "alice"), b).want(http.StatusOK)
	if a.holdings().keys[0].UVInitialized || slices.Contains(b.me().Methods, amr.MFA) {
		t.Fatal("a second step after a provider establishes user verification")
	}
	// The same assertion after the password does, so the test sees what it looks for.
	c := w.browser()
	verified(a.challenged(c), c).want(http.StatusOK)
	if !a.holdings().keys[0].UVInitialized {
		t.Fatal("the assertion of this test does not say that the user was verified")
	}
}

// What the provider proved must still be held when the second factor arrives.
func TestSecondStep_FederatedUnlinkedMeanwhileRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withCode)
	l := a.linked(providerID, "alice")
	b := w.browser()
	first := a.second(b, m, "alice")
	if _, err := w.app.db.ExecContext(t.Context(), `DELETE FROM links WHERE id = $1`, l.ID); err != nil {
		t.Fatal(err)
	}
	b.post("/signin/totp", codeBody{Challenge: first, Code: a.wrongCode()}).refused(http.StatusUnauthorized, "second_step")
	if f := a.holdings().code.Failures; f != 0 {
		t.Errorf("%d failures are counted for somebody whose first proof is gone", f)
	}
	if a.sessionsLeft() != 0 {
		t.Error("a session rests on an identity that was removed")
	}
}

// Going to the provider again does not give new guesses (CWE-307).
func TestSecondStep_FederatedRestartsShareOneBudget(t *testing.T) {
	t.Parallel()
	w, m := federated(t, withLimits(func(l *limits) {
		l.Federated = challenge.Budget{PerChallenge: 2, PerSubject: 4, Window: time.Hour}
		l.Recovery = challenge.Budget{PerChallenge: 2, PerSubject: 4, Window: time.Hour}
		l.Challenge = challenge.Budget{PerChallenge: 2, PerSubject: 4, Window: time.Hour}
	}))
	a := w.account(withCode, withSheet)
	a.linked(providerID, "alice")
	b := w.browser()
	looked := 0
	for range 8 {
		first := a.second(b, m, "alice")
		for range 2 {
			if b.post("/signin/totp", codeBody{Challenge: first, Code: a.wrongCode()}).status == http.StatusUnauthorized {
				looked++
			}
			b.post("/signin/recovery", codeBody{Challenge: first, Code: "0000-0000-0000-0000"})
		}
	}
	if f := a.holdings().code.Failures; f > 4 || f == 0 {
		t.Fatalf("%d wrong codes were compared, %d answered as wrong, with a budget of 4", f, looked)
	}
	// The budget of the password sign-in is another one: a provider cannot use it up.
	c := w.browser()
	c.post("/signin/totp", codeBody{Challenge: a.challenged(c), Code: a.code()}).want(http.StatusOK)
}

// Both first steps lead to the same authenticator. Somebody who has both guesses its codes on
// both ways, and one window of that stays below what turns it off (CWE-307, CWE-645). The
// budgets are those of the program.
func TestSecondStep_GuessesOfBothWaysStayBelowTheLimit(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account(withCode)
	a.linked(providerID, "alice")
	ways := []func(b *browser) string{a.challenged, func(b *browser) string { return a.second(b, m, "alice") }}
	for range 4 { // in turn, and more than either budget has
		for _, start := range ways {
			b := w.browser()
			first := start(b)
			for range 5 {
				b.post("/signin/totp", codeBody{Challenge: first, Code: a.wrongCode()})
			}
		}
	}
	l := defaultLimits()
	compared := a.holdings().code.Failures
	if want := l.Challenge.PerSubject + l.Federated.PerSubject; compared != want || compared >= l.CodeFailures {
		t.Errorf("%d wrong codes were compared in one window, want %d and less than %d", compared, want, l.CodeFailures)
	}
	if !a.holdings().enabledCode() {
		t.Error("one window of guesses turned the authenticator off")
	}
}

// --- the callback

func TestCallback_SetsNoSession(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	b := w.browser()
	got := b.send(b.comeBack(b.beginAt(providerID)))
	got.told(backWithCode)
	if a.sessionsLeft() != 0 || b.jar[sessionCookie] != "" {
		t.Fatal("the callback signed somebody in")
	}
	if got.header.Get("Cache-Control") != "no-store" || got.header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("the headers are %v", got.header)
	}
}

// Login CSRF (CWE-352, RFC 9700 section 4.7): an answer of the provider works in the browser
// that asked, and nowhere else.
func TestCallback_OtherBrowserRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("the attacker", "attacker@example.test"))
	attacker, victim := w.browser(), w.account().signedIn()
	back := attacker.comeBack(attacker.beginAt(providerID))
	stolen := victim.request(http.MethodGet, back.URL.RequestURI(), nil)
	victim.send(stolen).told(backRefused)
	victim.beginAt(providerID) // one of its own, whose cookie is of another flow
	victim.send(victim.request(http.MethodGet, back.URL.RequestURI(), nil)).told(backRefused)
	// It spent nothing, and the attacker goes on alone.
	code := attacker.send(attacker.request(http.MethodGet, back.URL.RequestURI(), nil)).told(backWithCode)
	victim.redeem(code).refused(http.StatusUnauthorized, "federated")
	if !victim.signedIn() || w.count("users") != 1 {
		t.Fatal("the victim is signed in to the account of the attacker")
	}
	attacker.redeem(code).want(http.StatusOK)
}

func TestCallback_ReplayedRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID)).URL.RequestURI()
	jar := b.copied()
	b.send(b.request(http.MethodGet, back, nil)).told(backWithCode)
	jar.send(jar.request(http.MethodGet, back, nil)).told(backRefused)
}

func TestCallback_AttacksRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	w.browser().signInWithProvider().want(http.StatusOK) // it works when nobody attacks
	before := a.sessionsLeft()
	for name, attack := range map[string]oidcrptest.Attack{
		"wrong nonce": oidcrptest.WrongNonce, "missing nonce": oidcrptest.MissingNonce, "wrong issuer": oidcrptest.WrongIssuer,
		"wrong audience": oidcrptest.WrongAudience, "another party": oidcrptest.WrongAuthorizedParty, "expired": oidcrptest.ExpiredIDToken,
		"unsigned": oidcrptest.AlgorithmNone, "signed with the public key": oidcrptest.HMACWithPublicKey, "unknown key": oidcrptest.UnknownKeyID,
		"swapped key": oidcrptest.SwappedKeyID, "encryption key": oidcrptest.EncryptionKey, "from before": oidcrptest.StaleIssuedAt,
		"no subject": oidcrptest.MissingSubject, "mixed up": oidcrptest.ResponseIssuerMixUp,
		"nothing signed": oidcrptest.MissingIDToken,

		"no issuer in the answer": oidcrptest.MissingResponseIssuer, "two of one parameter": oidcrptest.DuplicatedParameter,
		"a code and an error": oidcrptest.CodeAndError, "a bad code": oidcrptest.BadGrant,
	} {
		m.Arm(attack)
		b := w.browser()
		b.send(b.comeBack(b.beginAt(providerID))).told(backRefused)
		if a.sessionsLeft() != before || w.count("users") != 1 {
			t.Fatalf("%s: somebody is signed in", name)
		}
	}
	m.Arm(oidcrptest.NoAttack)
	w.browser().signInWithProvider().want(http.StatusOK)
}

func TestCallback_DeniedAtTheProvider(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	m.Arm(oidcrptest.ProviderDenied)
	b := w.browser()
	b.send(b.comeBack(b.beginAt(providerID))).told(backDenied)
	if len(b.jar) != 0 {
		t.Errorf("the cookie of the flow is left: %v", b.jar)
	}
}

// Another provider's answer on this provider's address, and the other way round (RFC 9700,
// section 4.4).
func TestCallback_WrongRouteRefused(t *testing.T) {
	t.Parallel()
	w, one, _ := twoProviders(t)
	one.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID)).URL
	b.send(b.request(http.MethodGet, callbackPath+otherProvider+"?"+back.RawQuery, nil)).told(backRefused)
	b.send(b.request(http.MethodGet, callbackPath+"unknown?"+back.RawQuery, nil)).told(backRefused)
}

// A provider that is down is no answer about the person: never a refusal, never a session.
func TestCallback_OutageIsAFault(t *testing.T) {
	t.Parallel()
	for name, when := range map[string]func(m *oidcrptest.IdP){
		"an answer without end": func(m *oidcrptest.IdP) {
			m.ArmAt(
				oidcrptest.TokenFetch,
				oidcrptest.OversizeResponse,
			)
		},
		"a redirect": func(m *oidcrptest.IdP) { m.ArmAt(oidcrptest.KeysFetch, oidcrptest.RedirectingResponse) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, m := federated(t)
			a := w.account()
			a.linked(providerID, "alice")
			m.SignIn(someone("alice", a.address))
			b := w.browser()
			to := b.beginAt(providerID)
			when(m)
			b.send(b.comeBack(to)).refused(http.StatusInternalServerError, "fault")
			if a.sessionsLeft() != 0 {
				t.Error("a session exists")
			}
			if n := w.events(audit.KindFederationRefused); n != 0 {
				t.Errorf("the log says %d times that a sign-in was refused", n)
			}
			m.Arm(oidcrptest.NoAttack)
			b.signInWithProvider().want(http.StatusOK)
		})
	}
	t.Run("nobody listens", func(t *testing.T) {
		t.Parallel()
		w, m := federated(t)
		m.SignIn(someone("alice", "alice@example.test"))
		gone, err := newIDP("127.0.0.1:1", testOrigin, w.now)
		if err != nil {
			t.Fatal(err)
		}
		nowhere, err := gone.outbound()
		if err != nil {
			t.Fatal(err)
		}
		// An instance that has read nothing of the provider yet, and cannot reach it now.
		cut := w.anotherWith(func(o *options) { o.idp = &otherIDP{outbound: nowhere, offered: o.idp.offered, visit: o.idp.visit} })
		b := w.browser()
		back := b.comeBack(b.beginAt(providerID))
		b.on(cut).send(back).refused(http.StatusInternalServerError, "fault")
		b.on(cut).post("/federated/begin", providerBody{Provider: providerID}).refused(http.StatusInternalServerError, "fault")
		if w.count("users") != 0 || w.events(audit.KindFederationRefused) != 0 {
			t.Error("an outage made an account, or reads as a refusal in the log")
		}
	})
	t.Run("before the begin", func(t *testing.T) {
		t.Parallel()
		w, m := federated(t)
		m.ArmAt(oidcrptest.DiscoveryFetch, oidcrptest.RedirectingResponse)
		b := w.browser()
		b.post("/federated/begin", providerBody{Provider: providerID}).refused(http.StatusInternalServerError, "fault")
		if w.count("goauth_flows") != 0 || len(b.jar) != 0 {
			t.Error("a begin that failed left something")
		}
	})
}

// The provider changes its key while the person is there.
func TestCallback_KeysRotatedMidFlow(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	w.browser().signInWithProvider().want(http.StatusOK) // the first keys are held now
	b := w.browser()
	to := b.beginAt(providerID)
	m.Arm(oidcrptest.RotatedKeys)
	b.redeem(b.send(b.comeBack(to)).told(backWithCode)).want(http.StatusOK)
	// A key that is withdrawn signs nobody in.
	w.shared.clock.advance(2 * time.Minute)
	c := w.browser()
	to = c.beginAt(providerID)
	m.Arm(oidcrptest.UnknownKeyID)
	c.send(c.comeBack(to)).told(backRefused)
}

// The callback shows the code of the provider and that of the hand-off to nobody.
func TestCallback_LogHoldsNoCode(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID))
	hidden := []string{back.URL.Query().Get("code"), back.URL.Query().Get("state")}
	code := b.send(back).told(backWithCode)
	b.redeem(code).want(http.StatusOK)
	b.redeem(code)
	b.send(b.request(http.MethodGet, back.URL.RequestURI(), nil)).told(backRefused)
	for _, text := range append(hidden, code) {
		if text == "" || strings.Contains(w.shared.log.String(), text) {
			t.Errorf("%q is empty, or in the log", text)
		}
	}
	if left := w.tablesWith(false, code); len(left) != 0 {
		t.Errorf("the code of the hand-off is in %q", left)
	}
}

// --- the hand-off

func TestRedeem_ReplayedCodeRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	b := w.browser()
	code := b.codeFrom(providerID)
	again := b.copied()
	b.redeem(code).want(http.StatusOK)
	if len(b.jar) != 1 || b.jar[sessionCookie] == "" {
		t.Errorf("the browser is left with the cookies %v, want the session alone", b.jar)
	}
	again.redeem(code).refused(http.StatusUnauthorized, "federated")
	if a.sessionsLeft() != 1 {
		t.Fatalf("%d sessions from one code", a.sessionsLeft())
	}
}

// The database takes the flow and its answer is lost. That is a fault and no refusal, and what
// was spent stays spent: the person starts again.
func TestFederated_LostAnswerIsAFaultAndSpent(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	lose := func() func() {
		var lost atomic.Bool
		stop := w.w.on(func(s *step) error {
			if s.phase == ended && strings.Contains(s.text, "goauth_flows") && !strings.HasPrefix(s.text, "INSERT") && lost.CompareAndSwap(false, true) {
				return errInjected
			}
			return nil
		})
		return func() {
			stop()
			if !lost.Load() {
				t.Error("no flow was taken")
			}
		}
	}
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID))
	stop := lose()
	b.send(back).refused(http.StatusInternalServerError, "fault")
	stop()
	b.send(b.request(http.MethodGet, back.URL.RequestURI(), nil)).told(backRefused)

	code := b.codeFrom(providerID)
	stop = lose()
	b.copied().redeem(code).refused(http.StatusInternalServerError, "fault")
	stop()
	b.redeem(code).refused(http.StatusUnauthorized, "federated")
	if a.sessionsLeft() != 0 {
		t.Error("a session exists")
	}
	b.signInWithProvider().want(http.StatusOK)
}

func TestRedeem_OtherBrowserOrOriginRefused(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	code := b.codeFrom(providerID)
	w.browser().redeem(code).refused(http.StatusUnauthorized, "federated")
	evil := b.copied()
	evil.origin = "https://evil.example"
	evil.redeem(code).refused(http.StatusForbidden, "origin")
	for _, given := range []string{"", "x", strings.Repeat("A", 43), code + "A", code[1:], strings.ToLower(code), "\x00"} {
		b.copied().redeem(given).refused(http.StatusUnauthorized, "federated")
	}
	b.redeem(code).want(http.StatusOK) // none of them spent it
}

func TestRedeem_ExpiredRefused(t *testing.T) {
	t.Parallel()
	for name, late := range map[string]time.Duration{"in time": ttlHandoff - 10*time.Second, "too late": ttlHandoff + time.Second} {
		w, m := federated(t)
		m.SignIn(someone("alice", "alice@example.test"))
		b := w.browser()
		code := b.codeFrom(providerID)
		w.shared.clock.advance(late)
		if got := b.redeem(code); (got.status == http.StatusOK) != (name == "in time") {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID))
	w.shared.clock.advance(ttlFederation + time.Second)
	b.send(back).told(backRefused)
}

func TestConcurrent_OneHandoff(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	a := w.account()
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	b := w.browser()
	code := b.codeFrom(providerID)
	const n = 8
	at, sends := make([]point, n), make([]func() answer, n)
	for i := range n {
		rival := w.another()
		rival.user(a.id)
		at[i] = rival.past()
		sends[i] = func() answer { return b.copied().on(rival).redeem(code) }
	}
	meet(t, at...)
	oneOf(t, winners(t, sends...))
	if a.sessionsLeft() != 1 {
		t.Fatalf("%d sessions from one code", a.sessionsLeft())
	}
}

// Two tabs of one person who is here for the first time: one account, and both are in it.
func TestConcurrent_TwoTabsJoinOnce(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	x, y := w.another(), w.another()
	m.SignIn(someone("alice", "alice@example.test"))
	b, c := w.browser(), w.browser()
	first, second := b.codeFrom(providerID), c.codeFrom(providerID)
	x.warm()
	y.warm()
	const found = "FROM links WHERE provider = ? AND issuer = ? AND identity = ?"
	meet(t, x.past(found), y.past(found))
	for _, got := range winners(t, func() answer { return b.on(x).redeem(first) }, func() answer { return c.on(y).redeem(second) }) {
		if got.status != http.StatusOK || !into[signedIn](got).SignedIn {
			t.Errorf("a tab is answered %d %s", got.status, got.body)
		}
	}
	if users, links := w.count("users"), w.count("links"); users != 1 || links != 1 {
		t.Fatalf("%d accounts and %d links of one person", users, links)
	}
}

// warm opens the connection of an instance before a race.
func (w *world) warm() { w.t.Helper(); w.count("users") }

// --- faults, clocks and keys

func TestCallback_EveryStatementInTurn(t *testing.T) {
	t.Parallel()
	arrive := func(t *testing.T) (*world, *account, *browser, *http.Request) {
		t.Helper()
		w, m := federated(t)
		a := w.account()
		a.linked(providerID, "alice")
		m.SignIn(someone("alice", a.address))
		b := a.signedIn() // so that the callback reads a session too
		back := b.comeBack(b.beginAt(providerID))
		return w, a, b, back
	}
	w, _, b, back := arrive(t)
	ran := w.statements(func() { b.send(back).told(backWithCode) })
	if len(ran) < 5 {
		t.Fatalf("the callback ran %d statements", len(ran))
	}
	for i, text := range ran {
		if text == "ROLLBACK" {
			continue // of a transaction that read
		}
		t.Run(fmt.Sprintf("%02d %.40s", i, text), func(t *testing.T) {
			t.Parallel()
			w, a, b, back := arrive(t)
			failed, stop := w.failNth(i)
			got := b.send(back)
			stop()
			if !failed() || got.status != http.StatusInternalServerError || a.sessionsLeft() != 1 {
				t.Errorf("%d %s", got.status, got.header.Get("Location"))
			}
		})
	}
}

func TestCallback_ZeroClockGrantsNothing(t *testing.T) {
	t.Parallel()
	w, m := federated(t)
	m.SignIn(someone("alice", "alice@example.test"))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID))
	zero := w.anotherWith(func(o *options) { o.now = func() time.Time { return time.Time{} } })
	if got := b.on(zero).send(back); got.status != http.StatusInternalServerError {
		t.Fatalf("a callback under a zero clock answers %d %s", got.status, got.header.Get("Location"))
	}
}

// The ring of the program is rotated while the person is at the provider.
func TestKeys_FederatedPromotionInFlight(t *testing.T) {
	t.Parallel()
	k1, k2 := rings(t)
	w, m := federated(t, ringOf(t, k1))
	a := w.account(withCode)
	a.linked(providerID, "alice")
	m.SignIn(someone("alice", a.address))
	behind, promoted := w.anotherWith(ringOf(t, k1, k2)), w.anotherWith(ringOf(t, k2, k1))
	b := w.browser()
	back := b.comeBack(b.beginAt(providerID))
	c := b.on(promoted)
	code := c.send(back).told(backWithCode)
	first := into[signedIn](b.redeem(code).want(http.StatusOK)).Challenge
	c.post("/signin/totp", codeBody{Challenge: first, Code: a.code()}).want(http.StatusOK)
	if !b.on(behind).signedIn() || !c.signedIn() {
		t.Error("an instance refuses the session")
	}
}

// Anything at all at the callback, with and without the cookie of a flow: no fault, no
// session, and no change to an account.
func FuzzCallback_NeverGrants(f *testing.F) {
	w := newWorld(f, withLimits(func(l *limits) { l.Federations = attempt.Limit{Max: 1_000_000, Window: time.Hour} }))
	a := w.account(withLink)
	before := a.user()
	b := w.browser()
	honest := b.comeBack(b.beginAt(providerID)).URL
	f.Add(providerID, honest.RawQuery, false)
	f.Add(providerID, strings.Replace(honest.RawQuery, "code=", "code=x", 1), false)
	f.Add("other", honest.RawQuery, true)
	f.Add(providerID, "error=access_denied&"+honest.RawQuery, false)
	f.Add(providerID, "state=%00&code=%00&iss=%ff", true)
	f.Add(providerID, "state="+strings.Repeat("A", 43), true)
	f.Fuzz(func(t *testing.T, provider, query string, bound bool) {
		c := w.browser()
		if bound {
			c = b.copied()
		}
		if bound && query == honest.RawQuery {
			return // that one is the honest answer
		}
		r := c.request(http.MethodGet, callbackPath+"x", nil)
		r.URL.Path, r.URL.RawPath, r.URL.RawQuery = callbackPath+provider, "", query
		got := c.send(r)
		if got.session() != "" || strings.Contains(got.header.Get("Location"), backWithCode+"=") {
			t.Fatalf("%q %q grants something", provider, query)
		}
		if got.status >= http.StatusInternalServerError {
			t.Fatalf("%q %q answers %d", provider, query, got.status)
		}
		if to := got.header.Get("Location"); got.status == http.StatusSeeOther && !strings.HasPrefix(to, testOrigin+"/#") {
			t.Fatalf("the browser is sent to %q", to)
		}
		if after, err := userByID(t.Context(), w.app.db, a.id); err != nil || after != before {
			t.Fatalf("an account changed: %v", err)
		}
	})
}

func BenchmarkFederatedSignIn(b *testing.B) {
	w := newWorld(b, withLimits(func(l *limits) { l.Federations = attempt.Limit{Max: 1_000_000, Window: time.Hour} }))
	w.account(withLink)
	b.ReportAllocs()
	for b.Loop() {
		w.browser().signInWithProvider().want(http.StatusOK)
	}
}

// The payload of a hand-off is written and read by this program alone, so a field that one of
// them forgets is found here.
func TestHandedOver_RoundTrip(t *testing.T) {
	t.Parallel()
	given := handedOver{
		Purpose: oidcrp.Link, Provider: "p", Issuer: "i", Identity: "s", Address: "a", StandsIn: true, Subject: "u", Family: "f", Opening: "o",
	}
	raw, err := json.Marshal(given)
	if err != nil {
		t.Fatal(err)
	}
	var got handedOver
	if err = json.Unmarshal(raw, &got); err != nil || got != given || bytes.Count(raw, []byte(`":`)) != 9 {
		t.Fatalf("%s reads as %+v, %v", raw, got, err)
	}
}
