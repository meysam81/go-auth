package main

import (
	"net/http"
	"testing"
)

// Nine requests that TestFault_EveryStatementInTurn leaves out, and its changes with the sessions
// in a second database.
func TestFault_NineMoreInTurn(t *testing.T) {
	t.Parallel()
	more := map[string]faulty{
		"mailed step-up": {nil, func(a *account, b *browser) func() answer {
			in := linkBody{Link: a.mailedStepUp(b)}
			return func() answer { return b.post("/signin/step-up", in) }
		}, nil},
		"recovery second step": {[]credential{withCode, withSheet}, func(a *account, b *browser) func() answer {
			in := codeBody{Challenge: a.challenged(b), Code: a.recoveryCode()}
			return func() answer { return b.post("/signin/recovery", in) }
		}, nil},
		"passkey second step": {[]credential{withPasskey}, func(a *account, b *browser) func() answer {
			ch := a.challenged(b)
			g := into[begun](b.post("/signin/factor/begin", factorBeginBody{Challenge: ch}).want(http.StatusOK))
			in := factorFinishBody{Challenge: ch, FlowID: g.FlowID, Response: a.keys[0].assert(a.w.t, g.Options)}
			return func() answer { return b.post("/signin/factor/finish", in) }
		}, nil},
		"first passkey": {nil, func(a *account, b *browser) func() answer {
			a.signIn(b)
			b.post("/account/passkeys/begin", addKeyBody{Proofs: a.prove(b, actionAddKey, "")}).want(http.StatusAccepted)
			link, action := a.w.mailed("factor")
			got := b.post("/account/mailbox", mailboxBody{Link: link, Action: action}).want(http.StatusOK)
			g := into[enrolled](got).Passkey
			k := newKey(a.w.t, passkeyConfig)
			in := keyFinishBody{FlowID: g.FlowID, Response: k.create(a.w.t, g.Options)}
			return func() answer { return b.post("/account/passkeys/finish", in) }
		}, nil},
		"remove authenticator": {[]credential{withCode, withSheet}, func(a *account, b *browser) func() answer {
			a.signIn(b)
			p := a.prove(b, actionRemoveCode, "")
			return func() answer { return b.post("/account/totp/remove", stepUpBody{Proofs: p}) }
		}, nil},
		"remove passkey": {[]credential{withPasskey, withSheet}, func(a *account, b *browser) func() answer {
			a.signIn(b)
			p := a.prove(b, actionRemoveKey, a.keys[0].id)
			return func() answer { return b.post("/account/passkeys/remove", keyBody{Key: a.keys[0].id, Proofs: p}) }
		}, nil},
		"new sheet": {[]credential{withCode, withSheet}, func(a *account, b *browser) func() answer {
			a.signIn(b)
			p := a.prove(b, actionNewSheet, "")
			return func() answer { return b.post("/account/recovery/generate", stepUpBody{Proofs: p}) }
		}, nil},
		"remove sheet": {[]credential{withCode, withSheet}, func(a *account, b *browser) func() answer {
			a.signIn(b)
			p := a.prove(b, actionRemoveSheet, "")
			return func() answer { return b.post("/account/recovery/remove", stepUpBody{Proofs: p}) }
		}, nil},
		"verify address": {[]credential{unverified}, func(a *account, b *browser) func() answer {
			b.post("/verify-address/request", addressBody{Address: a.address}).want(http.StatusAccepted)
			link, _ := a.w.mailed("verify")
			return func() answer { return b.post("/verify-address", verifyBody{Link: link, Typed: a.typed}) }
		}, nil},
	}
	for name, r := range more {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r.inTurn(t, withLimits(lowCeiling))
		})
	}
	for name, r := range faultyRequests() {
		if r.done == nil {
			continue // no change, so nothing of it is owed
		}
		t.Run(name+", two databases", func(t *testing.T) { t.Parallel(); r.inTurn(t, splitSessions) })
	}
}
