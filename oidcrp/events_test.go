package oidcrp_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// CWE-778: whoever hangs up after a guess does not erase it.
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OAuth2)
	w.prepare(w.honest(nil), "", nil)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	req := oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}
	b, err := w.client.Begin(gone, w.flows, w.catalog, req, start)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	req.Purpose = 0
	if _, err = w.client.Begin(gone, w.flows, w.catalog, req, start); !errors.Is(err, oidcrp.ErrRefused) {
		t.Errorf("a refused Begin: %v", err)
	}
	// The exchange of Complete needs a live context, so the caller goes after it.
	leaving, leave := context.WithCancel(t.Context())
	w.log.set(func() { w.log.before = leave })
	if _, err = w.client.Complete(leaving, w.flows, w.catalog, oidcrp.Callback{Request: w.back(b), Route: providerID}, start); err != nil {
		t.Errorf("Complete: %v", err)
	}
	if _, err = w.client.Complete(gone, w.flows, w.catalog, oidcrp.Callback{Request: w.back(b), Route: providerID}, start); !errors.Is(err, oidcrp.ErrInvalidCallback) {
		t.Errorf("a refused Complete: %v", err)
	}
	if _, _, err = w.client.Redeem(gone, w.flows, keyring.NewSecret("x"), w.back(b), start); !errors.Is(err, oidcrp.ErrInvalidCallback) {
		t.Errorf("a refused Redeem: %v", err)
	}
	want := []audit.Event{
		audit.FederationStarted{Provider: providerID, Purpose: "sign_in"}, audit.FederationRefused{Reason: audit.ReasonInput},
		audit.FederationVerified{Provider: providerID, Purpose: "sign_in"}, audit.FederationRefused{Reason: audit.ReasonFlow},
		audit.FederationRefused{Reason: audit.ReasonInput},
	}
	if got := w.log.take(); !slices.Equal(got, want) {
		t.Errorf("recorded %+v\nwant     %+v", got, want)
	}
}

// What was spent stays spent: a flow that comes back is a replay.
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		w.prepare(w.honest(nil), "", nil)
		request := w.back(w.begin())
		w.log.fail(errFault)
		res, err := w.finish(request)
		w.broken(t, res, err)
		w.log.fail(nil)
		res, err = w.finish(request)
		w.invalid(t, res, err, audit.ReasonFlow)
		if w.seen("/token") != 1 {
			t.Errorf("the code was presented %d times", w.seen("/token"))
		}
	})
}

func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		w.prepare(w.honest(nil), "", nil)
		request := w.back(w.begin())
		w.log.fail(errFault)
		res, err := w.finish(request)
		if !errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("Complete: %v", err)
		}
		w.broken(t, res, err)
		b, err := w.tryBegin()
		if b.RedirectURL != "" || b.Binding != nil || !errors.Is(err, audit.ErrNotRecorded) || errors.Is(err, oidcrp.ErrRefused) {
			t.Errorf("Begin: %+v, %v", b, err)
		}
	})
}

func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	denied := w.begin()
	w.log.fail(errFault)
	_, begin := w.tryBegin(func(r *oidcrp.BeginRequest) { r.Purpose = 0 })
	_, complete := w.finish(nil)
	_, provider := w.finish(back(t, "error=access_denied&state="+asked(t, denied).Get("state"), denied.Binding))
	_, _, redeem := w.redeem(keyring.Secret{}, back(t, ""))
	for name, tc := range map[string]struct{ err, sentinel error }{
		"Begin": {begin, oidcrp.ErrRefused}, "Complete": {complete, oidcrp.ErrInvalidCallback},
		"a provider error": {provider, oidcrp.ErrInvalidCallback}, "Redeem": {redeem, oidcrp.ErrInvalidCallback},
	} {
		if !errors.Is(tc.err, tc.sentinel) || !errors.Is(tc.err, audit.ErrNotRecorded) || errors.Is(tc.err, errFault) {
			t.Errorf("%s: %v", name, tc.err)
		}
	}
	if pe := providerError(t, provider); pe.Code != "access_denied" || pe.Clear == nil {
		t.Errorf("provider error %+v", pe)
	}
}

// The event names the provider once the resolver or the flow did, and never what
// a client sent.
func TestEvents_ReasonPerRefusal(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	held := w.catalog.held[providerID]
	callback := func(edit func(oidcrp.Begun, url.Values)) func() error {
		return func() error {
			b := w.begin()
			w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
			q := url.Values{"state": {asked(t, b).Get("state")}, "code": {"c"}}
			edit(b, q)
			w.log.take()
			_, err := w.finish(back(t, q.Encode(), b.Binding))
			return err
		}
	}
	begin := func(edits ...editRequest) func() error {
		return func() error { _, err := w.tryBegin(edits...); return err }
	}
	claiming := func(change map[string]string) func() error {
		return func() error { _, err := w.signIn(change); return err }
	}
	for name, tc := range map[string]struct {
		run      func() error
		provider string
		reason   audit.Reason
	}{
		"Begin, intent":            {begin(func(r *oidcrp.BeginRequest) { r.Intent = 0 }), "", audit.ReasonInput},
		"Begin, unknown provider":  {begin(func(r *oidcrp.BeginRequest) { r.ProviderID = "canary" }), "", audit.ReasonProvider},
		"Begin, external entry":    {begin(external), providerID, audit.ReasonInput},
		"Complete, no request":     {func() error { _, err := w.finish(nil); return err }, "", audit.ReasonInput},
		"Complete, state":          {callback(func(_ oidcrp.Begun, q url.Values) { q.Set("state", "x") }), "", audit.ReasonInput},
		"Complete, binding":        {callback(func(b oidcrp.Begun, _ url.Values) { b.Binding.Value = random(t) }), "", audit.ReasonBinding}, //nolint:gosec // G124: a cookie of a client
		"Complete, taken":          {callback(func(_ oidcrp.Begun, q url.Values) { takeIt(t, w, q.Get("state")) }), "", audit.ReasonFlow},
		"Complete, provider error": {callback(func(_ oidcrp.Begun, q url.Values) { q.Del("code"); q.Set("error", "a") }), providerID, audit.ReasonProvider},
		"Complete, no code":        {callback(func(_ oidcrp.Begun, q url.Values) { q.Del("code") }), providerID, audit.ReasonInput},
		"Complete, response iss":   {callback(func(_ oidcrp.Begun, q url.Values) { q.Set("iss", "x") }), providerID, audit.ReasonProvider},
		"Complete, removed":        {callback(func(oidcrp.Begun, url.Values) { w.catalog.set(func() { delete(w.catalog.held, providerID) }) }), providerID, audit.ReasonProvider},
		"Complete, edited": {callback(func(oidcrp.Begun, url.Values) {
			w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.ClientID = "x" })
		}), providerID, audit.ReasonFlow},
		"Complete, link":                     {func() error { _, err := w.finish(w.back(w.begin(linking))); return err }, providerID, audit.ReasonSubject},
		"Complete, claims":                   {claiming(map[string]string{"aud": `"x"`}), providerID, audit.ReasonClaims},
		"Complete, a claim no library reads": {claiming(map[string]string{"aud": `1`}), providerID, audit.ReasonClaims},
		"Complete, signature": {func() error {
			_, err := w.present(func(nonce string) string { return signES256(t, newKey(t), headerES256, w.claims(nonce, nil)) })
			return err
		}, providerID, audit.ReasonSignature},
		"Redeem, code": {func() error { _, _, err := w.redeem(keyring.NewSecret("canary"), back(t, "")); return err }, "", audit.ReasonInput},
		"Redeem, binding": {func() error {
			_, _, err := w.redeem(keyring.NewSecret(random(t)+"."+random(t)), back(t, ""))
			return err
		}, "", audit.ReasonBinding},
	} {
		w.add(held)
		w.log.take()
		err := tc.run()
		var refusals []audit.Event
		for _, e := range w.log.take() {
			if e.Refusal() {
				refusals = append(refusals, e)
			}
		}
		if want := (audit.FederationRefused{Provider: tc.provider, Reason: tc.reason}); err == nil || len(refusals) != 1 || refusals[0] != want {
			t.Errorf("%s: recorded %+v, want %+v (%v)", name, refusals, want, err)
		}
	}
}

func takeIt(t *testing.T, w *wire, state string) {
	t.Helper()
	if _, err := w.flows.next.Take(t.Context(), state, flowKind, start); err != nil {
		t.Fatal(err)
	}
}

// chain is every error in err, printed in the ways a log prints one.
func chain(err error) string {
	if err == nil {
		return ""
	}
	out := fmt.Sprintf("%v %+v %#v\n", err, err, err)
	switch e := err.(type) { //nolint:errorlint // the chain is walked by hand
	case interface{ Unwrap() error }:
		out += chain(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, one := range e.Unwrap() {
			out += chain(one)
		}
	}
	return out
}

// CWE-532: nothing secret, and nothing the provider wrote, is in an error or an
// event.
func TestErrors_NoSecretInAnyText(t *testing.T) {
	t.Parallel()
	said := "said-" + random(t) // in every answer of the provider
	proof := random(t)
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol, func(p *oidcrp.Provider) { p.ClientSecret = keyring.NewSecret(proof); p.ReturnTokens = true })
		var texts []string
		note := func(err error) {
			if err == nil {
				t.Error("a run that must fail did not")
			}
			texts = append(texts, chain(err), fmt.Sprintf("%+v", w.log.take()))
		}
		canaries := []string{said, proof}
		quoted := strconv.Quote(said)
		// name of the path, status, body
		bodies := map[string][]string{
			wellKnown: {said, `{"issuer":` + quoted + `}`, w.discovery(map[string]string{"issuer": quoted}), w.discovery(map[string]string{"token_endpoint": quoted})},
			"/keys":   {said, `{"keys":[` + quoted + `]}`, `{"keys":` + quoted + `}`},
			"/token": {said, `{"error":` + quoted + `,"error_description":` + quoted + `}`, `{"error":"invalid_grant","error_description":` + quoted + `}`,
				`{"access_token":` + quoted + `,"token_type":` + quoted + `,"id_token":` + quoted + `}`},
			"/user":   {said, `{"message":` + quoted + `}`, `{"id":"a\n` + said + `"}`},
			"/emails": {said, `{"message":` + quoted + `}`, `[` + quoted + `]`},
		}
		for path, list := range bodies {
			if (protocol == oidcrp.OAuth2) == (path == wellKnown || path == "/keys") && path != "/token" {
				continue
			}
			for _, body := range list {
				for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusInternalServerError} {
					w.prepare(w.honest(nil), "", nil)
					w.reply(path, status, body, "X-Said", said)
					w.clock.move(2 * 3600e9)
					b, err := w.tryBegin()
					if err != nil {
						note(err)
						continue
					}
					canaries = append(canaries, b.Binding.Value, asked(t, b).Get("nonce"))
					request := w.back(b)
					code := "code-" + random(t)
					request.URL.RawQuery = url.Values{"state": {asked(t, b).Get("state")}, "code": {code}}.Encode()
					canaries = append(canaries, code)
					_, err = w.finish(request)
					if w.posted != nil {
						canaries = append(canaries, w.posted.Get("code_verifier"))
					}
					if path == "/emails" && status == http.StatusBadRequest && err == nil {
						continue
					}
					note(err)
				}
			}
		}
		if protocol == oidcrp.OIDC {
			for _, change := range []map[string]string{{"iss": quoted}, {"aud": quoted}, {"nonce": quoted}, {"sub": `"\n` + said + `"`}, {"_claim_names": `{"a":` + quoted + `}`}} {
				w.prepare(w.honest(nil), "", nil)
				_, err := w.signIn(change)
				note(err)
			}
		}
		// The store and the hand-off.
		w.prepare(w.honest(nil), "", nil)
		res, err := w.whole()
		if err != nil {
			t.Fatal(err)
		}
		w.log.take()
		payload := "payload-" + random(t)
		code, err := w.client.Handoff(t.Context(), w.flows, res, []byte(payload), w.clock.read())
		if err != nil {
			t.Fatal(err)
		}
		canaries = append(canaries, payload, code.Reveal(), strings.Split(code.Reveal(), ".")[1])
		_, _, err = w.redeem(code, back(t, ""))
		note(err)
		w.flows.failing["put"] = errFault
		_, err = w.client.Handoff(t.Context(), w.flows, res, []byte(payload), w.clock.read())
		note(err)
		_, err = w.tryBegin(func(r *oidcrp.BeginRequest) { r.AppData, r.LoginHint = []byte(payload), said })
		note(err)

		all := strings.Join(texts, "\n")
		for i, canary := range canaries {
			if canary == "" {
				continue
			}
			for _, form := range []string{canary, base64.StdEncoding.EncodeToString([]byte(canary)), base64.RawURLEncoding.EncodeToString([]byte(canary)), url.QueryEscape(canary)} {
				if at := strings.Index(all, form); at >= 0 {
					t.Fatalf("canary %d is in a text: ...%.300s", i, all[max(0, at-200):])
				}
			}
		}
	})
}

// Rule 7 of the audit package.
func TestAudit_NoSubjectOrAddress(t *testing.T) {
	t.Parallel()
	each(t, profiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.finish(r.visit(r.begin()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = r.finish(r.visit(r.begin()), route("other")); err == nil {
			t.Fatal("a wrong route is accepted")
		}
		who := account(p)
		printed := fmt.Sprintf("%+v", r.log.take())
		for _, canary := range []string{who.Subject, who.Email, who.Name, tenant, res.Verified.Issuer} {
			if strings.Contains(printed, canary) {
				t.Errorf("an event holds %q: %s", canary, printed)
			}
		}
		if strings.Count(printed, providerID) != 4 {
			t.Errorf("recorded %s", printed)
		}
	})
}
