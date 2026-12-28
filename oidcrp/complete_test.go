package oidcrp_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

func providerError(t *testing.T, err error) *oidcrp.ProviderError {
	t.Helper()
	var pe *oidcrp.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("error %v, want a *ProviderError", err)
	}
	return pe
}

// RFC 6749 section 3.1: no parameter occurs twice. A form_post answer is a POST.
func TestComplete_RequestShape(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		honest := r.visit(b)
		before := r.flows.calls()
		query := honest.URL.RawQuery
		state := asked(t, b).Get("state")
		bad := map[string]*http.Request{
			"nil": nil, "no URL": {Method: http.MethodGet}, "no method": {URL: honest.URL},
			"POST":         httptest.NewRequest(http.MethodPost, callbackURI+"?"+query, http.NoBody),
			"HEAD":         httptest.NewRequest(http.MethodHead, callbackURI+"?"+query, http.NoBody),
			"state twice":  back(t, query+"&%73tate="+state),
			"code twice":   back(t, query+"&c%6fde=x"),
			"iss twice":    back(t, query+"&i%73s=x&iss=x"),
			"error twice":  back(t, "state="+state+"&error=a&%65rror=b"),
			"an empty one": back(t, query+"&state="),
		}
		for name, request := range bad {
			if request != nil && request.Header != nil {
				request.AddCookie(b.Binding)
			}
			r.log.take()
			res, err := r.finish(request)
			r.invalid(t, res, err, audit.ReasonInput)
			if r.flows.calls() != before {
				t.Fatalf("%s: the store was called", name)
			}
		}
		for _, attack := range []oidcrptest.Attack{oidcrptest.DuplicatedParameter, oidcrptest.FormPostResponse} {
			r.idp.Arm(attack)
			b := r.begin()
			request := r.visit(b)
			before := r.flows.calls()
			r.log.take()
			res, err := r.finish(request)
			r.invalid(t, res, err, audit.ReasonInput)
			if r.flows.calls() != before {
				t.Errorf("attack %d: the store was called", attack)
			}
		}
		res, err := r.finish(honest)
		r.accepted(t, res, err)
	})
}

// RFC 9207 section 2.4: net/url drops a pair it cannot read, which would turn a
// wrong iss into a missing one.
func TestComplete_MalformedQueryRefused(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	b := w.begin()
	before := w.flows.calls()
	w.log.take()
	for _, extra := range []string{"&iss=%zz", "&iss=a;b", "&%", "&iss=%", ";iss=a"} {
		res, err := w.finish(back(t, "code=c&state="+asked(t, b).Get("state")+extra, b.Binding))
		w.invalid(t, res, err, audit.ReasonInput)
	}
	if w.flows.calls() != before {
		t.Error("the store was called")
	}
}

// RFC 6749 section 10.12. The binding refuses each of these too, with another
// reason: the reason is what this test rests on.
func TestComplete_StateGrammar(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin()
		state := asked(t, b).Get("state")
		r.log.take()
		before := r.flows.calls()
		for name, query := range map[string]string{
			"absent": "code=c", "absent beside an error": "error=access_denied", "empty": "code=c&state=",
			"42 characters": "code=c&state=" + state[:42], "44 characters": "code=c&state=" + state + "A",
			"padding": "code=c&state=" + state[:42] + "%3D", "plus": "code=c&state=" + state[:42] + "%2B",
			"final newline": "code=c&state=" + state + "%0A", "newline for the last": "code=c&state=" + state[:42] + "%0A",
		} {
			res, err := r.finish(back(t, query, b.Binding))
			var pe *oidcrp.ProviderError
			if errors.As(err, &pe) {
				t.Errorf("%s: a *ProviderError", name)
			}
			if !zero(res) || !errors.Is(err, oidcrp.ErrInvalidCallback) {
				t.Errorf("%s: %+v, %v", name, res, err)
			}
			if got := r.log.take(); len(got) != 1 || got[0] != (audit.FederationRefused{Reason: audit.ReasonInput}) {
				t.Errorf("%s: recorded %+v", name, got)
			}
		}
		if r.flows.calls() != before {
			t.Error("the store was called")
		}
	})
}

// spent checks that a refused callback cost its flow, and that nothing was asked
// of the provider.
func (w *wire) spent(t *testing.T, name string, b oidcrp.Begun, fetched int) {
	t.Helper()
	if _, err := w.flows.next.Take(t.Context(), asked(t, b).Get("state"), flowKind, w.clock.read()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("%s: the flow is still there (%v)", name, err)
	}
	if got := w.fetched(); got != fetched {
		t.Errorf("%s: %d requests after Begin", name, got-fetched)
	}
}

func (w *wire) fetched() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, hits := range w.hits {
		n += hits
	}
	return n
}

func wires(t *testing.T, body func(*testing.T, oidcrp.Protocol)) {
	t.Helper()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		if p == oidcrptest.GitHubProfile {
			body(t, oidcrp.OAuth2)
			return
		}
		body(t, oidcrp.OIDC)
	})
}

func sharing(p *oidcrp.Provider) {
	chosen(p)
	p.SharedRedirect = true
}

// RFC 9700 section 4.4.2.2: the answer of one provider at the route of another.
func TestComplete_RouteMixUp(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		for _, shared := range []bool{false, true} {
			edit := func(*oidcrp.Provider) {}
			if shared {
				edit = func(p *oidcrp.Provider) {
					sharing(p)
					p.ResponseIssuer = oidcrp.ResponseIssuerRequired
					p.Endpoints.Emails = strings.ReplaceAll(p.Endpoints.Emails, "?per_page=100", "")
				}
			}
			r := newRig(t, p, edit)
			r.adopt(r.idp.Peer("second", p), "second", callbackURI, p, edit)
			for _, at := range []string{"second", "unknown", "", providerID} {
				request := r.visit(r.begin())
				before := exchanges(r.idp)
				r.log.take()
				res, err := r.finish(request, route(at))
				if at == providerID || (shared && at == "") {
					r.accepted(t, res, err)
					continue
				}
				r.invalid(t, res, err, audit.ReasonFlow)
				if exchanges(r.idp) != before {
					t.Errorf("shared %v, route %q: the code was exchanged", shared, at)
				}
			}
		}
	})
}

// RFC 9700 section 4.4.2: a connection pointed elsewhere while a flow runs. The
// issuer alone does not say where the code and the secret go.
func TestComplete_ProviderEdited(t *testing.T) {
	t.Parallel()
	const other = "https://evil.example.test"
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		edits := map[string]func(*oidcrp.Provider){
			"source":       chosen,
			"issuer":       func(p *oidcrp.Provider) { p.Issuer += "/x" },
			"client id":    func(p *oidcrp.Provider) { p.ClientID = "other" },
			"redirect URI": func(p *oidcrp.Provider) { p.RedirectURI += "/x" },
		}
		if protocol == oidcrp.OAuth2 {
			edits["authorization"] = func(p *oidcrp.Provider) { p.Endpoints.Authorization += "/x" }
			edits["token"] = func(p *oidcrp.Provider) { p.Endpoints.Token += "/x" }
			edits["user"] = func(p *oidcrp.Provider) { p.Endpoints.User = other }
			edits["emails"] = func(p *oidcrp.Provider) { p.Endpoints.Emails = other }
			edits["protocol"] = func(p *oidcrp.Provider) {
				p.Protocol, p.Endpoints, p.EmailProof = oidcrp.OIDC, oidcrp.Endpoints{}, oidcrp.NeverProven
				p.Scopes, p.Algorithms = []string{"openid"}, []string{"ES256"}
			}
		} else {
			edits["alias"] = func(p *oidcrp.Provider) { p.IssuerAliases = []string{"alias"} }
			edits["template"] = func(p *oidcrp.Provider) {
				p.IssuerRule, p.Issuer, p.DiscoveryURL = oidcrp.TenantTemplate, p.Issuer+"/{tenantid}", p.Issuer+"/d"
			}
		}
		for name, edit := range edits {
			w := newWire(t, protocol)
			b := w.begin()
			fetched := w.fetched()
			w.catalog.edit(providerID, edit)
			w.log.take()
			res, err := w.finish(w.back(b))
			w.invalid(t, res, err, audit.ReasonFlow)
			w.spent(t, name, b, fetched)
		}
	})
	// The rule and the discovery URL of a template by themselves.
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) {
		p.IssuerRule, p.DiscoveryURL, p.Issuer = oidcrp.TenantTemplate, p.Issuer+"/d", p.Issuer+"/{tenantid}"
	})
	w.reply("/d", http.StatusOK, w.discovery(map[string]string{"issuer": `"` + w.server.URL + `/{tenantid}"`}))
	for name, edit := range map[string]func(*oidcrp.Provider){
		"discovery URL": func(p *oidcrp.Provider) { p.DiscoveryURL += "2" },
		"issuer rule":   func(p *oidcrp.Provider) { p.IssuerRule, p.DiscoveryURL = oidcrp.ExactIssuer, "" },
	} {
		b := w.begin()
		held := w.catalog.held[providerID]
		w.catalog.edit(providerID, edit)
		fetched := w.fetched()
		w.log.take()
		res, err := w.finish(w.back(b))
		w.invalid(t, res, err, audit.ReasonFlow)
		w.spent(t, name, b, fetched)
		w.add(held)
	}
}

// Algorithms is not in the digest, so only the validation can refuse this one.
func TestComplete_ProviderBecameInvalid(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	b := w.begin()
	fetched := w.fetched()
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Algorithms = append(p.Algorithms, "none") })
	w.log.take()
	res, err := w.finish(w.back(b))
	w.invalid(t, res, err, audit.ReasonProvider)
	w.spent(t, "an invalid provider", b, fetched)
}

func TestComplete_ProviderRemoved(t *testing.T) {
	t.Parallel()
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		b := w.begin()
		fetched := w.fetched()
		w.catalog.set(func() { delete(w.catalog.held, providerID) })
		w.log.take()
		res, err := w.finish(w.back(b))
		w.invalid(t, res, err, audit.ReasonProvider)
		w.spent(t, "a provider that is gone", b, fetched)
	})
}

// CWE-639: an identity is attached to the account that asked for it, or to none.
func TestComplete_LinkMismatch(t *testing.T) {
	t.Parallel()
	as := func(subject, session string) func(*oidcrp.Callback) {
		return func(cb *oidcrp.Callback) { cb.Subject, cb.Session = subject, session }
	}
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		w := newWire(t, protocol)
		for name, who := range map[string]func(*oidcrp.Callback){
			"no session": as("", ""), "another subject": as("subject-8", "family-9"), "another family": as("subject-9", "family-8"),
			"no family": as("subject-9", ""), "no subject": as("", "family-9"),
		} {
			b := w.begin(linking)
			fetched := w.fetched()
			w.log.take()
			res, err := w.finish(w.back(b), who)
			w.invalid(t, res, err, audit.ReasonSubject)
			w.spent(t, name, b, fetched)
		}
	})
	r := newRig(t, oidcrptest.GenericOIDC)
	res, err := r.finish(r.visit(r.begin(linking)), as("subject-9", "family-9"))
	if err != nil || res.Purpose != oidcrp.Link || res.Subject != "subject-9" || res.Session != "family-9" {
		t.Errorf("the session that asked: %+v, %v", res, err)
	}
	// A sign-in does not look at the session of the request.
	res, err = r.finish(r.visit(r.begin()), as("subject-9", "family-9"))
	if err != nil || res.Purpose != oidcrp.SignIn || res.Subject != "" || res.Session != "" {
		t.Errorf("a sign-in beside a session: %+v, %v", res, err)
	}
}

func TestProviderError_Codes(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.Arm(oidcrptest.ProviderDenied)
		b := r.begin(func(q *oidcrp.BeginRequest) { q.AppData = []byte("tab-1") })
		request := r.visit(b)
		r.log.take()
		res, err := r.finish(request)
		pe := providerError(t, err)
		r.invalid(t, res, err, audit.ReasonProvider)
		if pe.Code != "access_denied" || pe.Purpose != oidcrp.SignIn || string(pe.AppData) != "tab-1" || pe.Clear == nil {
			t.Errorf("provider error %+v", pe)
		}
		if exchanges(r.idp) != 0 {
			t.Error("the token endpoint was asked")
		}
		if strings.Contains(err.Error(), "never repeats") {
			t.Errorf("the text of the provider is in %v", err)
		}
	})
	w := newWire(t, oidcrp.OAuth2)
	for given, want := range map[string]string{
		"access_denied": "access_denied", strings.Repeat("a", 64): strings.Repeat("a", 64), "_": "_", "z": "z",
		"": "invalid_error", strings.Repeat("a", 65): "invalid_error", "Access_Denied": "invalid_error",
		"<script>": "invalid_error", "a b": "invalid_error", "a1": "invalid_error", "`": "invalid_error", "{": "invalid_error",
	} {
		b := w.begin()
		_, err := w.finish(back(t, url.Values{"state": {asked(t, b).Get("state")}, "error": {given}}.Encode(), b.Binding))
		if pe := providerError(t, err); pe.Code != want {
			t.Errorf("error %q: code %q, want %q", given, pe.Code, want)
		}
	}
}

func TestComplete_CodeAndErrorRefused(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.Arm(oidcrptest.CodeAndError)
		b := r.begin()
		request := r.visit(b)
		for name, edit := range map[string]func(url.Values){
			"both": func(url.Values) {}, "neither": func(q url.Values) { q.Del("code"); q.Del("error") },
			"an empty code": func(q url.Values) { q.Set("code", ""); q.Del("error") },
			"both empty":    func(q url.Values) { q.Set("code", ""); q.Set("error", "") },
		} {
			b := r.begin()
			q := request.URL.Query()
			q.Set("state", asked(t, b).Get("state"))
			edit(q)
			r.log.take()
			res, err := r.finish(back(t, q.Encode(), b.Binding))
			var pe *oidcrp.ProviderError
			if errors.As(err, &pe) {
				t.Errorf("%s: a *ProviderError", name)
			}
			r.invalid(t, res, err, audit.ReasonInput)
		}
		if exchanges(r.idp) != 0 {
			t.Error("the token endpoint was asked")
		}
	})
}

func TestComplete_EveryProfileSucceeds(t *testing.T) {
	t.Parallel()
	each(t, profiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		b := r.begin(func(q *oidcrp.BeginRequest) { q.ReturnTo, q.AppData = "/inbox?a=b", []byte{0, 1, 0xff} })
		request := r.visit(b)
		r.log.take()
		res, err := r.finish(request)
		if err != nil {
			t.Fatal(err)
		}
		who, v := account(p), res.Verified
		if v.ProviderID != providerID || v.Subject != who.Subject || v.Tenant != who.Tenant || v.Email != person || v.UnprovenEmail != "" {
			t.Errorf("verified %+v", v)
		}
		if strings.Contains(v.Issuer, "{") || !strings.HasPrefix(v.Issuer, "https://127.0.0.1") {
			t.Errorf("issuer %q", v.Issuer)
		}
		if res.Purpose != oidcrp.SignIn || res.ReturnTo != "/inbox?a=b" || !bytes.Equal(res.AppData, []byte{0, 1, 0xff}) ||
			res.Tokens != nil || res.Clear == nil || res.Subject != "" || res.Session != "" {
			t.Errorf("result %+v", res)
		}
		if got := r.log.take(); len(got) != 1 || got[0] != (audit.FederationVerified{Provider: providerID, Purpose: "sign_in"}) {
			t.Errorf("recorded %+v", got)
		}
	})
}

// RFC 9700 section 2.1.1, CWE-294: a state answers once, whatever became of it.
func TestComplete_ReplayedState(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for name, first := range map[string]func(*http.Request){
			"after a success": func(q *http.Request) {
				res, err := r.finish(q)
				r.accepted(t, res, err)
			},
			"after a refusal": func(q *http.Request) {
				res, err := r.finish(q, route("second"))
				r.log.take()
				if err == nil {
					t.Errorf("a wrong route returned %+v", res)
				}
			},
			"after a failure of the store's caller": func(q *http.Request) {
				r.catalog.fail(errors.New("no answer"))
				res, err := r.finish(q)
				r.broken(t, res, err)
				r.catalog.fail(nil)
			},
		} {
			request := r.visit(r.begin())
			first(request)
			before := exchanges(r.idp)
			r.log.take()
			res, err := r.finish(request)
			r.invalid(t, res, err, audit.ReasonFlow)
			if exchanges(r.idp) != before {
				t.Errorf("%s: the replay reached the provider", name)
			}
		}
	})
}

// CWE-367: sixteen callbacks of one flow that all reach the store before one
// takes it.
func TestComplete_ConcurrentOneWinner(t *testing.T) {
	t.Parallel()
	const callers = 16
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		race := func(t *testing.T, flows func(*rig) store.FlowStore) (won, exchanged int) {
			r := newRig(t, p)
			request := r.visit(r.begin())
			at := flows(r)
			done := make(chan error, callers)
			for range callers {
				go func() {
					_, err := r.client.Complete(t.Context(), at, r.catalog, oidcrp.Callback{Request: request, Route: providerID}, start)
					done <- err
				}()
			}
			for range callers {
				if err := <-done; err == nil {
					won++
				} else if !errors.Is(err, oidcrp.ErrInvalidCallback) {
					t.Errorf("a losing callback: %v", err)
				}
			}
			return won, exchanges(r.idp)
		}
		won, exchanged := race(t, func(r *rig) store.FlowStore {
			r.flows.set(func() { r.flows.meeting = newMeeting(t, callers) })
			return r.flows
		})
		if won != 1 || exchanged != 1 {
			t.Errorf("%d callbacks succeeded and the code was presented %d times", won, exchanged)
		}
		// The control: a store that reads and then deletes, its callers meeting in
		// between, presents the code more than once. So the test can fail.
		if _, exchanged = race(t, func(r *rig) store.FlowStore { return &readThenDelete{spy: r.flows, meeting: newMeeting(t, callers)} }); exchanged != callers {
			t.Errorf("the broken store presented the code %d times, want %d: the race was not run", exchanged, callers)
		}
	})
}

// readThenDelete is a broken store: every caller reads the flow before one of
// them deletes it.
type readThenDelete struct {
	spy     *spyStore
	meeting *meeting
}

func (s *readThenDelete) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	return s.spy.Put(ctx, id, f, now)
}

func (s *readThenDelete) Take(_ context.Context, id, _ string, _ time.Time) (store.Flow, error) {
	s.spy.mu.Lock()
	var read store.Flow
	for _, put := range s.spy.puts {
		if put.id == id {
			read = put.flow
		}
	}
	s.spy.mu.Unlock()
	s.meeting.arrive()
	return read, nil
}

// Review of encodings: a value encoded twice is another value.
func TestComplete_DoublyEncodedValues(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		for name, reason := range map[string]audit.Reason{
			"state": audit.ReasonInput, "code": audit.ReasonProvider, "iss": audit.ReasonProvider,
		} {
			r := newRig(t, p)
			b := r.begin()
			request := r.visit(b)
			q := request.URL.Query()
			twice := ""
			for _, c := range []byte(q.Get(name)) {
				twice += "%" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15]))
			}
			q.Set(name, twice)
			r.log.take()
			res, err := r.finish(back(t, q.Encode(), b.Binding))
			r.invalid(t, res, err, reason)
		}
	})
}
