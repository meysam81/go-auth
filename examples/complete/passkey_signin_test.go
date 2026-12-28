package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// A security key registered without a PIN can be given one by a thief. Its word that it
// verified the user counts only once it was used beside the password.
func TestPasskeySignIn_WithoutEstablishedUVIsSecondFactorOnly(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withSecurityKey)
	k := a.keys[0]
	withPIN := func(c *webauthntest.Ceremony) { c.Flags |= 0x04 }
	alone := func() answer {
		b := w.browser()
		g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
		raw, err := k.auth.Assert(g.Options, testOrigin, withPIN)
		if err != nil {
			t.Fatal(err)
		}
		return b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: raw})
	}
	if got := into[refusalBody](alone().refused(http.StatusUnauthorized, "password_first")); got.Error != textKeySecond {
		t.Errorf("the answer is %q, which does not name the password", got.Error)
	}
	b := w.browser()
	first := a.challenged(b)
	g := into[begun](b.post("/signin/factor/begin", factorBeginBody{Challenge: first}).want(http.StatusOK))
	raw, err := k.auth.Assert(g.Options, testOrigin, withPIN)
	if err != nil {
		t.Fatal(err)
	}
	b.post("/signin/factor/finish", factorFinishBody{Challenge: first, FlowID: g.FlowID, Response: raw}).want(http.StatusOK)
	alone().want(http.StatusOK)
}

// CWE-352: another site must not finish its own sign-in in the visitor's browser, nor the
// visitor's enrolment.
func TestPasskeyFinish_CrossOriginRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	b := w.browser()
	g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
	signed := a.keys[0].assert(t, g.Options)
	const used = "goauth_flows WHERE used_at IS NOT NULL"
	n := w.count(used)
	for _, origin := range []string{"https://evil.example", "null", ""} {
		evil := b.copied()
		evil.origin = origin
		evil.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: signed}).refused(http.StatusForbidden, "origin")
	}
	if w.count(used) != n {
		t.Fatal("a foreign site consumed the flow")
	}
	b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: signed}).want(http.StatusOK)

	c := w.account(withSheet)
	first := c.signedIn()
	confirm := c.firstKey(first)
	n = w.count(used)
	evil := first.copied()
	evil.origin = "https://evil.example"
	evil.post("/account/passkeys/confirm", assertionBody{Response: confirm}).refused(http.StatusForbidden, "origin")
	if w.count(used) != n {
		t.Fatal("a foreign site consumed the flow of a confirmation")
	}
	first.post("/account/passkeys/confirm", assertionBody{Response: confirm}).want(http.StatusOK)
}

// firstKey adds the account's first passkey through the routes, up to the confirming
// assertion, which it returns.
func (a *account) firstKey(b *browser) json.RawMessage {
	a.w.t.Helper()
	out, k := a.firstKeyFinish(b)
	if out.Confirm == nil {
		a.w.t.Fatalf("the first passkey answers %+v, want the options of a confirmation", out)
	}
	return k.assert(a.w.t, out.Confirm.Options)
}

func (a *account) firstKeyFinish(b *browser) (outcome, *key) {
	a.w.t.Helper()
	b.post("/account/passkeys/begin", addKeyBody{Proofs: proofs{Typed: a.typed}}).want(http.StatusAccepted)
	link, action := a.w.mailed("factor")
	started := into[enrolled](b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK))
	k := newKey(a.w.t, passkeyConfig)
	got := b.post("/account/passkeys/finish", keyFinishBody{FlowID: started.Passkey.FlowID, Response: k.create(a.w.t, started.Passkey.Options)})
	a.keys = append(a.keys, k)
	return into[outcome](got.want(http.StatusOK)), k
}

func TestPasskeySignIn_RemovedBeforeTheMintRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, rival := w.account(withPasskey), w.another()
	w.after("UPDATE goauth_webauthn_credentials SET sign_count", func() {
		if err := rival.app.unbound.passkeys.Delete(t.Context(), a.id, a.keys[0].auth.CredentialID()); err != nil {
			t.Error(err)
		}
		a.bump(rival)
	})
	b := w.browser()
	a.signInWithKey(b, a.keys[0]).refused(http.StatusUnauthorized, "password_first")
	w.wantLog(t, audit.KindPasskeySignedIn, "reason=credential_changed")
	if a.sessionsLeft() != 0 {
		t.Fatal("a removed passkey signs in")
	}
}

func TestPasskeySignIn_ReplacesTheSessionOfTheRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	replaces(t, w, a, func(b *browser) { a.signInWithKey(b, a.keys[0]).want(http.StatusOK) })
}

func TestPasskeySignIn_UnknownCredentialIsSignalled(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode)
	k := a.keys[0]
	if err := w.app.unbound.passkeys.Delete(t.Context(), a.id, k.auth.CredentialID()); err != nil {
		t.Fatal(err)
	}
	got := into[refusalBody](a.signInWithKey(w.browser(), k).refused(http.StatusUnauthorized, "passkey"))
	if got.Signal == nil || got.Signal.RPID != "localhost" || got.Signal.CredentialID != k.id {
		t.Fatalf("the answer carries %+v, want what signalUnknownCredential takes", got.Signal)
	}
	// Any other failure must not make the browser drop a passkey that works.
	b := w.browser()
	g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
	raw, err := newKeyOf(t, a).auth.Assert(g.Options, testOrigin, func(c *webauthntest.Ceremony) { c.CorruptSignature = true })
	if err != nil {
		t.Fatal(err)
	}
	if got = into[refusalBody](b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: raw}).refused(http.StatusUnauthorized, "passkey")); got.Signal != nil {
		t.Fatal("a wrong signature signals an unknown passkey")
	}
}

func newKeyOf(t *testing.T, a *account) *key {
	t.Helper()
	withPasskey(a)
	return a.keys[len(a.keys)-1]
}

// Example_takeFirst shows a ceremony that writes in the application's transaction. The flow
// is taken before it and outside, so that it stays consumed when the transaction rolls back
// and the response cannot be sent again.
func Example_takeFirst() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:take-first?mode=memory&cache=shared&_txlock=immediate")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer db.Close() //nolint:errcheck // an example
	db.SetMaxOpenConns(1)
	if err = sqlstore.Migrate(ctx, db, sqlstore.SQLite); err != nil {
		fmt.Println(err)
		return
	}
	h, err := sqlstore.New(db, sqlstore.SQLite)
	if err != nil {
		fmt.Println(err)
		return
	}
	flows, err := sqlstore.NewFlowStore(h)
	if err != nil {
		fmt.Println(err)
		return
	}
	events, err := audit.NewSlog(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		fmt.Println(err)
		return
	}
	rp, err := webauthn.New(webauthn.Config{RPID: "localhost", RPName: "example", Origins: []string{testOrigin}, Audit: events})
	if err != nil {
		fmt.Println(err)
		return
	}
	begun, err := rp.BeginPasskey(ctx, flows, webauthn.PasskeyOptions{Purpose: purposeSignIn})
	if err != nil {
		fmt.Println(err)
		return
	}

	taken := store.TakeFirst(ctx, flows, begun.FlowID, webauthn.KindPasskey, time.Now())
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	// The ceremony finds the flow in taken. Here something after it fails.
	if _, err = taken.Take(ctx, begun.FlowID, webauthn.KindPasskey, time.Now()); err != nil {
		fmt.Println(err)
	}
	if err = tx.Rollback(); err != nil {
		fmt.Println(err)
	}

	_, err = flows.Take(ctx, begun.FlowID, webauthn.KindPasskey, time.Now())
	fmt.Println("consumed after the rollback:", errors.Is(err, store.ErrNotFound))
	// Output: consumed after the rollback: true
}

// Both begins are open to whoever asks and write a flow (CWE-770).
func TestPasskeyBegin_HasABudget(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey, withCode)
	c := w.browser()
	first := a.challenged(c)
	limit := w.app.cfg.Limits.Begins.Max
	for range limit {
		c.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK)
	}
	c.post("/signin/passkey/begin", keyBeginBody{}).refused(http.StatusTooManyRequests, "too_many")
	c.post("/signin/factor/begin", factorBeginBody{Challenge: first}).refused(http.StatusTooManyRequests, "too_many")
}

// A mint of a passkey sign-in that fails is a fault and never reads as signed in.
func TestPasskeySignIn_MintFaultIsAFault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withPasskey)
	stop := w.w.on(func(s *step) error {
		if s.phase == starting && strings.HasPrefix(s.text, "INSERT INTO goauth_session") {
			return errInjected
		}
		return nil
	})
	got := a.signInWithKey(w.browser(), a.keys[0])
	stop()
	got.refused(http.StatusInternalServerError, "fault")
}

// The passkey sign-in of a closed account says that it is closed, not that a password is
// needed first.
func TestPasskeySignIn_ClosedAccountIsNamed(t *testing.T) {
	t.Parallel()
	for code, shut := range map[string]func(a *account){codeDisabled: disabled, codeUnverified: unverified} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.account(withPasskey)
			shut(a)
			a.signInWithKey(w.browser(), a.keys[0]).refused(http.StatusForbidden, code)
		})
	}
}
