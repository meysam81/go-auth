package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/keyring"
)

// CWE-640: a link that names the host of the request hands the owner's token to whoever
// wrote the header.
func TestExample_LinkOriginIgnoresHostHeader(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := w.browser()
	raw, err := json.Marshal(addressBody{Address: a.address})
	if err != nil {
		t.Fatal(err)
	}
	r := b.request(http.MethodPost, "/reset/request", raw)
	r.Host = "evil.example"
	r.Header.Set("X-Forwarded-Host", "evil.example")
	r.Header.Set("Forwarded", "host=evil.example")
	b.send(r).want(http.StatusAccepted)
	sent := w.mails()
	if len(sent) != 1 || strings.Contains(sent[0].Text, "evil.example") || !strings.Contains(sent[0].Text, testOrigin+"/#reset=") {
		t.Fatalf("the message is %q, want a link of the configured origin with the token in its fragment", sent)
	}
	link, _ := sent[0].link(t, "reset")
	b.post("/reset", resetBody{Link: link, Next: "another long passphrase"}).want(http.StatusOK)
}

// alike asserts that two answers tell a stranger the same.
func alike(t *testing.T, name string, x, y answer) {
	t.Helper()
	if x.status != y.status || !bytes.Equal(x.body, y.body) {
		t.Errorf("%s: %d %s, and %d %s", name, x.status, x.body, y.status, y.body)
	}
	h, g := maps.Clone(x.header), maps.Clone(y.header)
	h.Del("Set-Cookie")
	g.Del("Set-Cookie")
	if !maps.EqualFunc(h, g, slices.Equal) {
		t.Errorf("%s: headers %v and %v", name, h, g)
	}
	if !slices.Equal(cookieShapes(x), cookieShapes(y)) {
		t.Errorf("%s: cookies %q and %q", name, cookieShapes(x), cookieShapes(y))
	}
}

// cookieShapes is every cookie without its value.
func cookieShapes(a answer) []string {
	out := make([]string, 0, len(a.cookies))
	for _, c := range a.cookies {
		s := *c //nolint:gosec // G124: it is compared and sent nowhere
		s.Value = strings.Repeat("x", len(c.Value))
		out = append(out, s.String())
	}
	return out
}

// CWE-204.
func TestExample_UnknownAddressAnsweredAlike(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	known, open := w.account(), w.account(unverified)
	for path, addresses := range map[string][2]string{
		"/reset/request":          {known.address, "nobody@example.test"},
		"/verify-address/request": {open.address, "nobody-else@example.test"},
	} {
		b := w.browser()
		var got [2]answer
		var ran [2][]string
		for i, address := range addresses {
			ran[i] = w.statements(func() { got[i] = b.post(path, addressBody{Address: address}) })
		}
		got[0].want(http.StatusAccepted)
		alike(t, path, got[0], got[1])
		if !slices.Equal(ran[0], ran[1]) {
			t.Errorf("%s: an account runs %q, nobody runs %q", path, ran[0], ran[1])
		}
	}
	for _, m := range w.mails() {
		if m.To != known.address && m.To != open.address {
			t.Errorf("mail went to %s, who has no account", m.To)
		}
	}
}

func TestExample_RefusedBudgetSpendsNothing(t *testing.T) {
	t.Parallel()
	for name, limit := range map[string]func(l *limits){
		"recipient": func(l *limits) { l.LinkRecipient = attempt.Limit{Max: 1, Window: time.Hour} },
		"source":    func(l *limits) { l.LinkSource = attempt.Limit{Max: 1, Window: time.Hour} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, withLimits(limit))
			a := w.account()
			b := w.browser()
			first := b.post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
			link, _ := w.mailed("reset")
			alike(t, "over the budget", first, b.post("/reset/request", addressBody{Address: a.address}))
			if n := w.count("mail_queue"); n != 0 {
				t.Errorf("%d rows are queued over the budget", n)
			}
			if sent := w.mails(); len(sent) != 0 {
				t.Errorf("%q was sent over the budget", titles(sent))
			}
			b.post("/reset", resetBody{Link: link, Next: "another long passphrase"}).want(http.StatusOK)
		})
	}
}

// count is the number of rows of a table, or of what follows its name.
func (w *world) count(from string) int {
	w.t.Helper()
	var n int
	if err := w.app.db.QueryRowContext(w.t.Context(), `SELECT count(*) FROM `+from).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func TestExample_AddressChangedWhileIssuing(t *testing.T) {
	t.Parallel()
	// A live link in a mailbox the account has left is an account taken over.
	check := func(t *testing.T, w *world, a *account, old string) {
		t.Helper()
		for _, m := range w.shared.out.take() {
			if m.To != old {
				t.Errorf("mail went to %s", m.To)
			}
			link, _ := m.link(t, "reset")
			if got := w.browser().post("/reset", resetBody{Link: link, Next: "another long passphrase"}); got.status == http.StatusOK {
				t.Error("a link in the mailbox the account has left sets a password")
			}
		}
		if a.user().Version != 1 {
			t.Error("the password changed")
		}
	}
	t.Run("before the token exists", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		old := a.address
		w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		// The worker has read the account and stands before its transaction.
		w.after("FROM users WHERE address", func() { a.move(rival) })
		if err := w.app.work(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := w.count("mail_queue"); n != 0 {
			t.Errorf("%d rows stay queued", n)
		}
		if sent := w.shared.out.take(); len(sent) != 0 {
			t.Errorf("%q was mailed to %s", titles(sent), old)
		}
	})
	t.Run("while the token is issued", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		a, rival := w.account(), w.another()
		old := a.address
		w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
		h := w.hold("INSERT INTO goauth_tokens")
		worker := started(func() answer { return answered(w.app.work(t.Context())) })
		h.wait(t)
		moving := w.blocked(h, rival, func() answer { a.move(rival); return answer{status: http.StatusOK} })
		h.release()
		moving.join(t)
		if got := worker.join(t); got.status != http.StatusOK {
			t.Fatal("the worker failed")
		}
		check(t, w, a, old)
	})
}

func answered(err error) answer {
	if err != nil {
		return answer{status: http.StatusInternalServerError, body: []byte(err.Error())}
	}
	return answer{status: http.StatusOK}
}

func TestExample_AddressChangedWhileVerifying(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(unverified), w.another()
	b := w.browser()
	b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	link, _ := w.mailed("verify")
	w.after("FROM users WHERE id", func() {
		// Without ending the link: that is the other half of the application's duty, and this
		// half must hold alone.
		if _, err := rival.app.db.ExecContext(t.Context(), `UPDATE users SET address = 'moved@example.test' WHERE id = $1`, a.id); err != nil {
			t.Error(err)
		}
	})
	b.post("/verify-address", verifyBody{Link: link, Typed: a.typed}).refused(http.StatusUnauthorized, "link")
	if u := a.user(); u.Verified || u.Address != "moved@example.test" {
		t.Fatalf("the account is %+v: an address nobody proved is verified", u)
	}
}

// each binding is one that a link of this program carries.
func bindings(t testing.TB) map[string]binding {
	t.Helper()
	ring := testRing(t)
	at, err := ring.Digest(purposeAddress, []byte("somebody@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]binding{
		"address": {Address: at},
		"mailbox": {Address: at, Action: actionAddCode, Family: "family", Epoch: 7},
		"link":    {Address: at, Action: actionLink, Provider: providerID, Family: "family", Epoch: 7},
		"step-up": {Address: at, Cookie: digestOf("cookie"), Version: 3, Compared: time.Now().UTC(), Since: "v1.stamp", Short: true},
	}
}

func TestBinding_RoundTrip(t *testing.T) {
	t.Parallel()
	for name, b := range bindings(t) {
		raw, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeBinding(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		again, err := got.encode()
		if err != nil || !bytes.Equal(raw, again) || !got.Compared.Equal(b.Compared) {
			t.Errorf("%s: %s became %s, %v", name, raw, again, err)
		}
	}
	// A link of another version of the program, or one somebody wrote into the table, is a
	// fault and never a grant without its conditions.
	for _, raw := range []string{``, `null`, `{}`, `[]`, `{"address":"AA=="} `, `{"address":"AA==","other":1}`, `{"address":"AA==","address":"AA=="}`, `{"Address":"AA=="}`} {
		if _, err := decodeBinding([]byte(raw)); !errors.Is(err, errBinding) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

func FuzzBinding(f *testing.F) {
	for _, b := range bindings(f) { //nolint:gocritic // rangeValCopy: a handful of seeds
		raw, err := b.encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
		f.Add(raw[:len(raw)/2])
	}
	f.Add([]byte(`{"address":"AA==","other":1}`))
	f.Add([]byte(`{"address":"AA==","address":"AA=="}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := decodeBinding(raw)
		if err != nil {
			return
		}
		if again, encodeErr := b.encode(); encodeErr != nil || !bytes.Equal(again, raw) {
			t.Fatalf("%q was accepted and encodes to %q, %v", raw, again, encodeErr)
		}
	})
}

// A message that could not be sent is sent later, with a link that works.
func TestMail_FailedSendIsRepeated(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	w.shared.out.err = errInjected
	if err := w.app.work(t.Context()); !errors.Is(err, errInjected) {
		t.Fatalf("work: %v", err)
	}
	w.shared.out.err = nil
	w.shared.clock.advance(w.app.cfg.Limits.SendRetry)
	link, _ := w.mailed("reset")
	if _, err := w.app.resets.Check(t.Context(), w.app.unbound.tokens, keyring.NewSecret(link), w.now()); err != nil {
		t.Fatalf("the link of the second try: %v", err)
	}
	if n := w.count("goauth_tokens WHERE used_at IS NULL"); n != 1 {
		t.Fatalf("%d live links, want 1", n)
	}
	// Two workers with one message: it is sent once.
	w.browser().post("/reset/request", addressBody{Address: a.address}).want(http.StatusAccepted)
	l, err := w.app.letters(t.Context())
	if err != nil || len(l) != 1 {
		t.Fatalf("%d letters, %v", len(l), err)
	}
	for range 2 {
		as := l[0] // each worker has read it for itself
		if err = w.app.deliver(t.Context(), &as); err != nil {
			t.Fatal(err)
		}
	}
	if sent := w.shared.out.take(); len(sent) != 1 {
		t.Fatalf("one message was sent %d times", len(sent))
	}
}

// The worker drops what has no recipient any more: a request for an address the account has
// left, and a link of a step-up or of the mailbox proof for an address nobody has verified.
func TestWorker_DropsWhatHasNoRecipient(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kind  string
		shape func(a *account)
	}{
		"mailbox proof, address moved":     {mailFactor, func(a *account) { a.set("address", "moved@example.test") }},
		"step-up, address moved":           {mailStepUp, func(a *account) { a.set("address", "moved@example.test") }},
		"mailbox proof, address unproved":  {mailFactor, unverified},
		"step-up, address unproved":        {mailStepUp, unverified},
		"mailbox proof, account is closed": {mailFactor, disabled},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account()
			l := letter{Kind: c.kind, Address: a.address, Subject: a.id, Send: true}
			if err := w.app.enqueue(t.Context(), w.app.db, l, facts{Binding: binding{Action: actionAddCode, Family: "family", Epoch: 1}}); err != nil {
				t.Fatal(err)
			}
			c.shape(a)
			if sent := w.mails(); len(sent) != 0 {
				t.Errorf("%q was mailed to %s", titles(sent), sent[0].To)
			}
			if w.count("mail_queue") != 0 || w.count("goauth_tokens") != 0 {
				t.Error("the row stays, or made a token")
			}
		})
	}
}

// A stranger can have one address mailed only so often, by signing up with it too.
func TestSignUp_MailToOneAddressHasABudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t, withLimits(func(l *limits) { l.LinkRecipient = attempt.Limit{Max: 1, Window: time.Hour} }))
	b := w.browser()
	first := b.post("/signup", signUpBody{Address: "one@example.test", Typed: newInput}).want(http.StatusAccepted)
	w.mailed("verify")
	alike(t, "over the budget", first, b.post("/signup", signUpBody{Address: "one@example.test", Typed: newInput}))
	if sent := w.mails(); len(sent) != 0 {
		t.Fatalf("over the budget %q was sent", titles(sent))
	}
}

// An operator's command prints its mail on the operator's screen, so it sends no link that
// somebody else has asked for (CWE-532).
func TestOperator_SendsNoLinkOfAnotherAccount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, other := w.account(), w.account()
	w.browser().post("/reset/request", addressBody{Address: other.address}).want(http.StatusAccepted)
	if err := w.app.operate(t.Context(), []string{"invalidate-password", a.address}, stdin("")); err != nil {
		t.Fatal(err)
	}
	if err := w.app.sendNotices(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sent := w.shared.out.take(); len(sent) != 1 || sent[0].To != a.address || sent[0].Title != noticeInvalidated.Title {
		t.Fatalf("the command sent %+v", sent)
	}
	w.mailed("reset") // by the running program
}
