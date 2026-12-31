package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

// CWE-352. The table is read from the program, so a new route is covered.
func TestRoutes_CrossOriginPostRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	b := w.account().signedIn()
	for _, e := range w.app.posts() {
		for _, origin := range []string{"https://evil.example", "http://localhost:8081", "http://localhost", "null", ""} {
			evil := b.copied()
			evil.origin = origin
			ran := w.statements(func() { evil.post(e.path, struct{}{}).refused(http.StatusForbidden, "origin") })
			if len(ran) != 0 {
				t.Errorf("%s from %q ran %q", e.path, origin, ran)
			}
		}
		r := b.request(http.MethodPost, e.path, []byte(`{}`))
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		b.send(r).refused(http.StatusForbidden, "origin")
		if got := b.get(e.path); got.status != http.StatusMethodNotAllowed {
			t.Errorf("GET %s answers %d", e.path, got.status)
		}
	}
}

func TestRoutes_NeedASession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	b := w.account().signedIn()
	dead := w.browser()
	dead.jar[sessionCookie] = strings.Repeat("A", 43)
	for _, e := range append(w.app.posts(), endpoint{path: "/me", session: true}) {
		if !e.session {
			continue
		}
		method := http.MethodPost
		if e.path == "/me" {
			method = http.MethodGet
		}
		for name, r := range map[string]*http.Request{
			"no cookie":   w.browser().request(method, e.path, []byte(`{}`)),
			"a dead one":  dead.request(method, e.path, []byte(`{}`)),
			"two of them": b.request(method, e.path, []byte(`{}`)),
		} {
			if name == "two of them" {
				r.Header.Add("Cookie", sessionCookie+"="+strings.Repeat("A", 43))
			}
			if got := w.browser().send(r); got.status != http.StatusUnauthorized || into[refusalBody](got).Code != "signed_out" {
				t.Errorf("%s with %s answers %d %s", e.path, name, got.status, got.body)
			}
		}
	}
	if !b.signedIn() {
		t.Error("a request with two cookies ended the session")
	}
}

// A route of a signed-in person that changes a credential and asks for no proof is found
// here, whoever adds it.
func TestRoutes_ChangeNothingWithoutAProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode, withSheet, withLink)
	for _, e := range w.app.posts() {
		if !e.session {
			continue
		}
		b := a.signedIn()
		before, version := a.holdings(), a.user()
		b.post(e.path, struct{}{})
		after := a.holdings()
		if a.user() != version || after.state.Epoch != before.state.Epoch || len(after.keys) != 1 || after.code == nil || after.sheet == nil || len(after.links) != 1 {
			t.Fatalf("%s changed the account without a proof", e.path)
		}
		if n := w.count("goauth_totp WHERE slot = 1") + w.count("opened WHERE action LIKE '"+actionLink+"%'"); n != 0 {
			t.Fatalf("%s began a change without a proof", e.path)
		}
	}
}

func TestRequests_OversizedAndMalformedRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account()
	b := a.signedIn()
	before := a.user()
	send := func(path, body, kind string) answer {
		r := b.request(http.MethodPost, path, []byte(body))
		r.Header.Set("Content-Type", kind)
		return b.send(r)
	}
	const kind = "application/json"
	large := `"` + strings.Repeat("a", maxBody) + `"`
	for _, e := range w.app.posts() {
		for name, tc := range map[string]struct {
			body, kind string
			status     int
		}{
			"a second value":   {`{}{}`, kind, http.StatusBadRequest},
			"trailing text":    {`{} x`, kind, http.StatusBadRequest},
			"an unknown field": {`{"no_such_field":1}`, kind, http.StatusBadRequest},
			"an array":         {`[]`, kind, http.StatusBadRequest},
			"cut off":          {`{"address":"`, kind, http.StatusBadRequest},
			"nothing":          {``, kind, http.StatusBadRequest},
			"a form":           {`address=a`, "application/x-www-form-urlencoded", http.StatusUnsupportedMediaType},
			"no type":          {`{}`, "", http.StatusUnsupportedMediaType},
		} {
			if got := send(e.path, tc.body, tc.kind); got.status != tc.status {
				t.Errorf("%s, %s: %d %s, want %d", e.path, name, got.status, got.body, tc.status)
			}
		}
	}
	send("/signin", `{"address":`+large+`}`, kind).refused(http.StatusRequestEntityTooLarge, "too_large")
	send("/account/totp/confirm", `{"code":`+large+`}`, kind).refused(http.StatusRequestEntityTooLarge, "too_large")
	send("/signin", `{"address":1}`, kind).want(http.StatusBadRequest)
	// PostgreSQL holds no NUL byte: an id with one must be refused before it gets there.
	const flow = `"flow_id":"\u0000","response":{}}`
	send("/account/passkeys/finish", `{`+flow, kind).refused(http.StatusUnauthorized, "passkey")
	send("/account/passkeys/conditional/confirm", `{"key":"AAAA",`+flow, kind).refused(http.StatusUnauthorized, "passkey")
	send("/signin/passkey/finish", `{`+flow, kind).refused(http.StatusUnauthorized, "passkey")
	// Encoded twice, a value is another value.
	quoted, err := json.Marshal(`{"password":"` + a.typed + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	send("/account/password", `{"next":"`+nextInput+`","proofs":`+string(quoted)+`}`, kind).want(http.StatusBadRequest)
	if a.user() != before || w.count("users") != 1 {
		t.Fatal("a request that cannot be read changed something")
	}
}

// validBodies is one body for each route that reads one.
func validBodies() map[string]any {
	out := map[string]any{
		"/signup": signUpBody{Address: "new@example.test", Typed: newInput}, "/verify-address/request": addressBody{Address: "new@example.test"},
		"/verify-address": verifyBody{Link: strings.Repeat("A", 43), Typed: newInput}, "/signin": signInBody{Address: "known@example.test", Typed: "wrong"},
		"/signin/step-up": linkBody{Link: strings.Repeat("A", 43)}, "/signin/totp": codeBody{Challenge: strings.Repeat("A", 43), Code: "123456"},
		"/signin/recovery": codeBody{Challenge: strings.Repeat("A", 43), Code: "0000-0000-0000-0000"}, "/signin/factor/begin": factorBeginBody{Challenge: strings.Repeat("A", 43)},
		"/signin/factor/finish": factorFinishBody{Challenge: strings.Repeat("A", 43), FlowID: strings.Repeat("A", 43), Response: []byte(`{}`)},
		"/signin/passkey/begin": keyBeginBody{Autofill: true}, "/signin/passkey/finish": keyFinishBody{FlowID: strings.Repeat("A", 43), Response: []byte(`{"id":"AAAA"}`)},
		"/reset/request": addressBody{Address: "known@example.test"}, "/reset": resetBody{Link: strings.Repeat("A", 43), Next: nextInput},
		"/step-up/passkey/begin": stepUpKeyBody{Action: actionDelete}, "/account/mailbox": mailboxBody{Link: strings.Repeat("A", 43), Action: actionAddCode},
		"/account/totp/confirm": confirmCodeBody{Code: "123456"}, "/account/passkeys/begin": addKeyBody{SecurityKey: true, Proofs: proofs{Typed: "wrong"}},
		"/account/passkeys/finish": keyFinishBody{FlowID: strings.Repeat("A", 43), Response: []byte(`{}`)}, "/account/passkeys/confirm": assertionBody{Response: []byte(`{}`)},
		"/federated/begin": providerBody{Provider: providerID}, "/federated/redeem": redeemBody{Code: strings.Repeat("A", 43)},
		"/account/identities/begin":  linkBeginBody{Provider: providerID, Proofs: proofs{Typed: "wrong"}},
		"/account/identities/remove": unlinkBody{Identity: "AAAA", Proofs: proofs{Typed: "wrong"}},
		"/account/passkeys/remove":   keyBody{Key: "AAAA", Proofs: proofs{Typed: "wrong", Code: "123456"}}, "/account/password": passwordBody{Next: nextInput, Proofs: proofs{Recovery: "0000"}},
	}
	return out
}

// Anything at all from somebody without a credential: no panic, no fault, no session, and no
// change to an account.
func FuzzRequests_NeverGrant(f *testing.F) {
	never := attempt.Limit{Max: 1_000_000, Window: time.Hour}
	w := newWorld(f, withLimits(func(l *limits) { // no budget hides what stands behind it
		l.Pair, l.SourceNarrow, l.SourceWide, l.SignUps, l.LinkSource, l.LinkRecipient, l.Begins, l.Federations = never, never, never, never, never, never, never, never
	}))
	a := w.account(withPasskey, withCode, withSheet)
	a.set("address", "known@example.test")
	before := a.user()
	posts := w.app.posts()
	bodies := validBodies()
	for i, e := range posts {
		body, ok := bodies[e.path]
		if !ok {
			body = struct{}{}
		}
		raw, err := json.Marshal(body)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), raw, "")
		f.Add(uint8(i), bytes.Replace(raw, []byte(`"`), []byte(`\"`), 1), strings.Repeat("A", 43))
		// PostgreSQL holds no NUL byte, and answers one with an error.
		f.Add(uint8(i), bytes.ReplaceAll(raw, []byte(`":"`), []byte(`":"\u0000`)), "")
	}
	f.Fuzz(func(t *testing.T, which uint8, body []byte, cookie string) {
		e := posts[int(which)%len(posts)]
		b := w.browser()
		if cookie != "" {
			b.jar[sessionCookie], b.jar[browserCookie] = cookie, cookie
		}
		got := b.send(b.request(http.MethodPost, e.path, body))
		if got.status >= http.StatusInternalServerError {
			t.Fatalf("%s answers %d", e.path, got.status)
		}
		if got.session() != "" {
			t.Fatalf("%s hands out a session", e.path)
		}
		if after, err := userByID(t.Context(), w.app.db, a.id); err != nil || after != before {
			t.Fatalf("%s changed an account: %v", e.path, err)
		}
	})
}

func TestPage_RunsItsOwnScriptAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	got := w.browser().get("/").want(http.StatusOK)
	if !bytes.Equal(got.body, indexHTML) {
		t.Fatal("the page is another one")
	}
	policy := got.header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'sha256-" + inlineHash("script") + "'", "frame-ancestors 'none'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("the policy %q lacks %q", policy, want)
		}
	}
	// The token of a mailed link is in the address of the page.
	if got.header.Get("Referrer-Policy") != "no-referrer" || got.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("the headers are %v", got.header)
	}
	if n := bytes.Count(indexHTML, []byte("<script")); n != 1 || !bytes.Contains(indexHTML, []byte("<script>")) {
		t.Errorf("%d scripts, and the policy allows the one", n)
	}
	// The page names every route that it calls, and none that is not there.
	for _, e := range w.app.posts() {
		if !bytes.Contains(indexHTML, []byte(`"`+e.path+`"`)) {
			t.Errorf("the page never calls %s", e.path)
		}
	}
	if other := w.browser().get("/no-such-page"); other.status != http.StatusNotFound {
		t.Errorf("an unknown path answers %d", other.status)
	}
}
