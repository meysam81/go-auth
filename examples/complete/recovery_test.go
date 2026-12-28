package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
)

func TestSheetChange_NeedsAFreshProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	send := func(path string) func(b *browser, p proofs) answer {
		return func(b *browser, p proofs) answer { return b.post(path, stepUpBody{Proofs: p}) }
	}
	needsFreshProof(t, w.account(), send("/account/recovery/generate"))
	needsFreshProof(t, w.account(withCode, withSheet), send("/account/recovery/generate"))
	needsFreshProof(t, w.account(withCode, withSheet), send("/account/recovery/remove"))
}

func TestGenerateSheet_ResponseIsNotCached(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode)
	b := a.signedIn()
	got := b.post("/account/recovery/generate", stepUpBody{Proofs: a.prove(b, actionNewSheet, "")}).want(http.StatusOK)
	if h := got.header.Get("Cache-Control"); h != "no-store" {
		t.Errorf("Cache-Control is %q", h)
	}
	codes := into[outcome](got).Codes
	if len(codes) != 10 {
		t.Fatalf("%d codes", len(codes))
	}
	for _, c := range codes {
		if strings.Contains(w.shared.log.String(), c) {
			t.Fatal("the log holds a recovery code")
		}
	}
}

func TestReplaceSheet_ActingSessionReauthenticatesWithoutIt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.account(withCode, withSheet)
	withCodeOfTheSheet := func() *browser {
		b := w.browser()
		b.post("/signin/recovery", codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}).want(http.StatusOK)
		return b
	}
	b := withCodeOfTheSheet()
	if m := b.me().Methods; !slices.Contains(m, methodRecovery) {
		t.Fatalf("the session proves %q", m)
	}
	out := into[outcome](b.post("/account/recovery/generate", stepUpBody{Proofs: proofs{Typed: a.typed, Code: a.code()}}).want(http.StatusOK))
	if out.SignInAgain || !b.signedIn() {
		t.Fatal("the owner proved an authenticator and is signed out")
	}
	if m := b.me().Methods; slices.Contains(m, methodRecovery) || !slices.Contains(m, amr.OTP) {
		t.Errorf("the session goes on with %q, and rests on a sheet that is gone", m)
	}

	a.codes = out.Codes
	c := withCodeOfTheSheet()
	got := c.post("/account/recovery/generate", stepUpBody{Proofs: proofs{Typed: a.typed, Recovery: a.recoveryCode()}}).want(http.StatusOK)
	if out = into[outcome](got); len(out.Codes) != 10 || !out.SignInAgain {
		t.Errorf("the answer has %d codes and says to sign in again: %t", len(out.Codes), out.SignInAgain)
	}
	if c.signedIn() || c.jar[sessionCookie] != "" {
		t.Error("a session goes on that rests on the replaced sheet")
	}
}
