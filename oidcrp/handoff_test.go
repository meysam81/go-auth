package oidcrp_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

// handed runs a flow up to its hand-off and returns the code and the browser.
func handed(t *testing.T, w *wire, payload []byte) (keyring.Secret, *http.Request) {
	t.Helper()
	b := w.begin()
	w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
	request := w.back(b)
	res, err := w.finish(request)
	if err != nil {
		t.Fatal(err)
	}
	code, err := w.client.Handoff(t.Context(), w.flows, res, payload, w.clock.read())
	if err != nil {
		t.Fatal(err)
	}
	w.log.take()
	return code, request
}

func (c *core) redeem(code keyring.Secret, r *http.Request) ([]byte, *http.Cookie, error) {
	return c.client.Redeem(c.t.Context(), c.flows, code, r, c.clock.read())
}

func (c *core) notRedeemed(t *testing.T, code keyring.Secret, r *http.Request, reason audit.Reason) {
	t.Helper()
	got, cleared, err := c.redeem(code, r)
	if got != nil || cleared != nil {
		t.Errorf("a refused hand-off returned %q and %v", got, cleared)
	}
	c.invalid(t, oidcrp.Result{}, err, reason)
}

func TestHandoff_OtherBrowserComposedReplayed(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		hand := func(payload string) (keyring.Secret, *http.Request) {
			request := r.visit(r.begin())
			res, err := r.finish(request)
			if err != nil {
				t.Fatal(err)
			}
			code, err := r.client.Handoff(t.Context(), r.flows, res, []byte(payload), r.clock.read())
			if err != nil {
				t.Fatal(err)
			}
			r.log.take()
			return code, request
		}
		first, browser := hand("first")
		second, other := hand("second")
		r.notRedeemed(t, first, other, audit.ReasonBinding)
		state, random, _ := strings.Cut(first.Reveal(), ".")
		state2, random2, _ := strings.Cut(second.Reveal(), ".")
		r.notRedeemed(t, keyring.NewSecret(state+"."+random2), browser, audit.ReasonFlow)
		r.notRedeemed(t, keyring.NewSecret(state2+"."+random), other, audit.ReasonFlow)
		for code, at := range map[*keyring.Secret]*http.Request{&first: browser, &second: other} {
			got, cleared, err := r.redeem(*code, at)
			if err != nil || len(got) == 0 || cleared == nil {
				t.Errorf("the browser of the flow: %q, %v, %v", got, cleared, err)
			}
			if events := r.log.take(); len(events) != 0 {
				t.Errorf("a hand-off recorded %+v", events)
			}
			r.notRedeemed(t, *code, at, audit.ReasonFlow)
		}
	})
}

// CWE-312: whoever reads the store, or a backup of it, reads no session.
func TestHandoff_StoredPayloadIsSealed(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	payload := []byte("a freshly minted session " + random(t))
	code, _ := handed(t, w, payload)
	record := w.flows.last()
	state, part, _ := strings.Cut(code.Reveal(), ".")
	if record.flow.Kind != handoffKind || !record.flow.ExpiresAt.Equal(start.Add(time.Minute)) || !store.ValidFlowID(record.id) {
		t.Errorf("record %s of kind %s until %v", record.id, record.flow.Kind, record.flow.ExpiresAt)
	}
	for name, hidden := range map[string]string{"payload": string(payload), "code": part, "state": state} {
		if strings.Contains(string(record.flow.Payload)+record.id, hidden) ||
			bytes.Contains(record.flow.Payload, []byte(base64.RawURLEncoding.EncodeToString([]byte(hidden)))) {
			t.Errorf("the record holds the %s", name)
		}
	}
	if len(record.flow.Payload) != 12+len(payload)+16 {
		t.Errorf("a record of %d bytes for a payload of %d", len(record.flow.Payload), len(payload))
	}
	// Two hand-offs of one payload share nothing.
	again, _ := handed(t, w, payload)
	if bytes.Equal(w.flows.last().flow.Payload[12:], record.flow.Payload[12:]) || again.Reveal() == code.Reveal() {
		t.Error("two hand-offs are alike")
	}
}

func TestHandoff_Refusals(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	if err != nil {
		t.Fatal(err)
	}
	w.log.take()
	puts := len(w.flows.puts)
	made := oidcrp.Result{Verified: res.Verified, Purpose: res.Purpose, Clear: res.Clear}
	for name, tc := range map[string]struct {
		res     oidcrp.Result
		payload []byte
	}{"a zero result": {oidcrp.Result{}, nil}, "a result of the caller": {made, nil}, "8193 bytes": {res, make([]byte, 8193)}} {
		code, err := w.client.Handoff(t.Context(), w.flows, tc.res, tc.payload, w.clock.read())
		if !errors.Is(err, oidcrp.ErrInvalidCallback) || !code.IsZero() || len(w.log.take()) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(w.flows.puts) != puts {
		t.Error("a refused hand-off was stored")
	}
	for _, size := range []int{0, 1, 8192} {
		payload := bytes.Repeat([]byte{7}, size)
		code, request := handed(t, w, payload)
		if got, _, err := w.redeem(code, request); err != nil || !bytes.Equal(got, payload) {
			t.Errorf("a payload of %d bytes: %d, %v", size, len(got), err)
		}
	}
}

func TestRedeem_CodeGrammar(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	code, request := handed(t, w, nil)
	state, part, _ := strings.Cut(code.Reveal(), ".")
	before := w.flows.calls()
	for name, given := range map[string]string{
		"empty": "", "no dot": state + part, "two dots": code.Reveal() + ".", "a dot first": "." + code.Reveal(), "a state of 42": state[:42] + "." + part,
		"a state of 44": state + "A." + part, "a second part of 42": state + "." + part[:42], "a second part of 44": code.Reveal() + "A",
		"no state": "." + part, "no second part": state + ".", "a space": state + ". " + part[1:], "a final newline": code.Reveal() + "\n",
	} {
		t.Log(name)
		w.notRedeemed(t, keyring.NewSecret(given), request, audit.ReasonInput)
	}
	w.notRedeemed(t, code, nil, audit.ReasonInput)
	if w.flows.calls() != before {
		t.Error("the store was called")
	}
	if _, _, err := w.redeem(code, request); err != nil {
		t.Errorf("the code after all of it: %v", err)
	}
}

// CWE-353: a record that was changed, or moved to another code, does not open.
func TestRedeem_TamperedRecord(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	_, _ = handed(t, w, []byte("of another code"))
	foreign := w.flows.last().flow.Payload
	flip := func(at int) func([]byte) []byte {
		return func(b []byte) []byte {
			out := bytes.Clone(b)
			out[(at+len(out))%len(out)] ^= 1
			return out
		}
	}
	for name, edit := range map[string]func([]byte) []byte{
		"the nonce": flip(0), "the text": flip(12), "the tag": flip(-1), "cut": func(b []byte) []byte { return b[:len(b)-1] },
		"a nonce alone": func(b []byte) []byte { return b[:12] }, "less than a nonce": func(b []byte) []byte { return b[:11] },
		"empty": func([]byte) []byte { return nil }, "of another code": func([]byte) []byte { return foreign },
	} {
		t.Log(name)
		w.flows.set(func() { w.flows.answer = nil })
		code, request := handed(t, w, []byte("payload"))
		w.flows.set(func() {
			w.flows.answer = func(f store.Flow, err error) (store.Flow, error) {
				f.Payload = edit(f.Payload)
				return f, err
			}
		})
		w.notRedeemed(t, code, request, audit.ReasonFlow)
	}
}

func TestRedeem_ConcurrentOneWinner(t *testing.T) {
	t.Parallel()
	const callers = 16
	w := newWire(t, oidcrp.OIDC)
	code, request := handed(t, w, []byte("payload"))
	w.flows.set(func() { w.flows.meeting = newMeeting(t, callers) })
	won := make(chan bool, callers)
	for range callers {
		go func() {
			got, _, err := w.client.Redeem(t.Context(), w.flows, code, request, start)
			if err != nil && !errors.Is(err, oidcrp.ErrInvalidCallback) {
				t.Errorf("a losing hand-off: %v", err)
			}
			won <- err == nil && string(got) == "payload"
		}()
	}
	n := 0
	for range callers {
		if <-won {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d browsers redeemed one code", n)
	}
}

func TestRedeem_ExpiryBoundary(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	code, request := handed(t, w, []byte("payload"))
	w.clock.move(time.Minute)
	w.notRedeemed(t, code, request, audit.ReasonFlow)
	w.clock.move(-time.Microsecond)
	if got, _, err := w.redeem(code, request); err != nil || string(got) != "payload" {
		t.Errorf("a microsecond before its end: %q, %v", got, err)
	}
}
