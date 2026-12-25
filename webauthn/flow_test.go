package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/store"
)

// mapFlows is a minimal store.FlowStore; this package's own tests cannot
// import webauthntest, which imports this package.
type mapFlows struct {
	flows map[string]store.Flow
	used  map[string]bool
	mu    sync.Mutex
}

func newMapFlows() *mapFlows {
	return &mapFlows{flows: make(map[string]store.Flow), used: make(map[string]bool)}
}

func (m *mapFlows) Put(_ context.Context, id string, f store.Flow, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		return errors.New("put flow: zero now")
	}
	if held, ok := m.flows[id]; ok && held.ExpiresAt.After(now) {
		return store.ErrDuplicate
	}
	m.flows[id] = f
	delete(m.used, id)
	return nil
}

func (m *mapFlows) Take(_ context.Context, id, kind string, now time.Time) (store.Flow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		return store.Flow{}, errors.New("take flow: zero now")
	}
	f, ok := m.flows[id]
	if !ok || m.used[id] || f.Kind != kind || !f.ExpiresAt.After(now) {
		return store.Flow{}, store.ErrNotFound
	}
	m.used[id] = true
	return f, nil
}

// validPayload returns a register payload every check of rp.takeFlow accepts,
// with every SessionData field go-webauthn reads at Finish set. Origin stays
// empty: the package never binds a ceremony to one origin.
func validPayload(rp *RP) flowPayload {
	return flowPayload{
		Purpose:   "enroll",
		Subject:   "subject-alice",
		Handle:    []byte{1, 2, 3},
		RPID:      rp.ID(),
		RequireUV: true,

		Conditional: true, // as the session's mediation

		Session: gowebauthn.SessionData{
			Challenge:            "Y2hhbGxlbmdlLWNoYWxsZW5nZQ",
			RelyingPartyID:       rp.ID(),
			UserID:               []byte{1, 2, 3},
			AllowedCredentialIDs: [][]byte{{4, 5}, {6}},
			Expires:              time.Unix(1_700_000_000, 123_456_789).UTC(),
			UserVerification:     protocol.VerificationRequired,
			Extensions:           protocol.SessionExtensions{Requested: []string{"credProps"}},
			CredParams: []protocol.CredentialParameter{
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
				{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			},
			Mediation:                 protocol.MediationConditional,
			AuthorizeUVInitialization: true,
		},
	}
}

// testNow is the clock of newTestRP, far from the wall clock: only the flow's
// own expiry is judged by it.
var testNow = time.Unix(1_700_000_000, 0).UTC()

func newTestRP(t *testing.T) *RP {
	t.Helper()
	cfg := validConfig()
	cfg.Now = func() time.Time { return testNow }
	rp, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return rp
}

// Every SessionData field go-webauthn reads at Finish survives the flow
// payload, Expires included: go-webauthn checks it as well as the flow's own
// expiry, which comes from the relying party's clock.
func TestFlow_RoundTripsSessionData(t *testing.T) {
	t.Parallel()
	rp := newTestRP(t)
	in := validPayload(rp)
	flows := newMapFlows()
	id, err := rp.putFlow(t.Context(), flows, KindRegistration, &in)
	if err != nil {
		t.Fatalf("putFlow: %v", err)
	}
	if f := flows.flows[id]; f.Kind != KindRegistration || !f.ExpiresAt.Equal(testNow.Add(defaultTimeout)) {
		t.Fatalf("stored flow kind %q expiring %v, want %q expiring %v", f.Kind, f.ExpiresAt, KindRegistration, testNow.Add(defaultTimeout))
	}

	out, err := rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: in.Purpose, Subject: in.Subject}, KindRegistration)
	if err != nil {
		t.Fatalf("takeFlow: %v", err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Fatalf("payload changed in the round trip:\n got %+v\nwant %+v", out, in)
	}
}

// The flow store is the application's: what the package can derive from its
// own configuration, it cross-checks on every take, and a payload that
// disagrees is a store fault.
func TestTakeFlow_StoreFaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		edit func(*flowPayload)
	}{
		{"session for another RP ID", func(p *flowPayload) { p.Session.RelyingPartyID = "other.test" }},
		{"session bound to an origin", func(p *flowPayload) { p.Session.Origin = "https://app.example.test" }},
		{"session algorithm outside the configuration", func(p *flowPayload) {
			p.Session.CredParams = append(p.Session.CredParams,
				protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES384})
		}},
		{"UV required by the package, not the session", func(p *flowPayload) { p.Session.UserVerification = protocol.VerificationPreferred }},
		{"UV required by the session, not the package", func(p *flowPayload) { p.RequireUV = false }},
		{"register flow names no subject", func(p *flowPayload) { p.Subject = "" }},
		{"session user ID differs from the handle", func(p *flowPayload) { p.Session.UserID = []byte{9} }},
		{"handle differs from the session user ID", func(p *flowPayload) { p.Handle = nil }},
		{"conditional without the session's mediation", func(p *flowPayload) { p.Session.Mediation = "" }},
		{"the session's mediation without conditional", func(p *flowPayload) { p.Conditional = false }},
		{"register flow trusts user verification", func(p *flowPayload) { p.TrustUV = true }},
		{"session requested prf", func(p *flowPayload) { p.Session.Extensions.Requested = append(p.Session.Extensions.Requested, "prf") }},
		{"session requested hmacCreateSecret", func(p *flowPayload) {
			p.Session.Extensions.Requested = append(p.Session.Extensions.Requested, "hmacCreateSecret")
		}},
		{"session requested hmacGetSecret", func(p *flowPayload) {
			p.Session.Extensions.Requested = append(p.Session.Extensions.Requested, "hmacGetSecret")
		}},
		{"session requested an extension the package never requests", func(p *flowPayload) {
			p.Session.Extensions.Requested = []string{"PRF"}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rp := newTestRP(t)
			p := validPayload(rp)
			tc.edit(&p)
			flows := newMapFlows()
			id, err := rp.putFlow(t.Context(), flows, KindRegistration, &p)
			if err != nil {
				t.Fatalf("putFlow: %v", err)
			}
			_, err = rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: p.Purpose, Subject: p.Subject}, KindRegistration)
			if !errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), "store fault") {
				t.Fatalf("err = %v, want a store-fault ErrInvalidCredentials", err)
			}
		})
	}
}

// kindBlindFlows is a store that ignores the kind a Take names.
type kindBlindFlows struct{ *mapFlows }

func (s kindBlindFlows) Take(ctx context.Context, id, _ string, now time.Time) (store.Flow, error) {
	return s.mapFlows.Take(ctx, id, s.flows[id].Kind, now)
}

// The store must not hand out a flow of another kind. When it does, the
// package's own check refuses it: this payload would pass every other one.
func TestTakeFlow_StoreIgnoringKindIsRefused(t *testing.T) {
	t.Parallel()
	rp := newTestRP(t)
	p := validPayload(rp)
	flows := kindBlindFlows{newMapFlows()}
	id, err := rp.putFlow(t.Context(), flows, KindSecondFactor, &p)
	if err != nil {
		t.Fatalf("putFlow: %v", err)
	}
	_, err = rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: p.Purpose, Subject: p.Subject}, KindRegistration)
	if !errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), "store fault: flow of another ceremony") {
		t.Fatalf("err = %v, want a store-fault ErrInvalidCredentials", err)
	}
}

// A passkey flow names no subject and always requires user verification: the
// package writes no other kind, so a payload that does is a store fault, even
// when the Expect agrees with it.
func TestTakeFlow_PasskeyStoreFaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		edit  func(*flowPayload)
		fault bool
	}{
		{"valid", func(*flowPayload) {}, false},
		{"passkey flow names a subject", func(p *flowPayload) { p.Subject = "subject-alice" }, true},
		{"passkey flow without user verification", func(p *flowPayload) {
			p.RequireUV = false
			p.Session.UserVerification = protocol.VerificationPreferred
		}, true},
		{"passkey flow trusts user verification", func(p *flowPayload) { p.TrustUV = true }, true},
		{"passkey flow records a conditional create", func(p *flowPayload) { p.Conditional = true }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rp := newTestRP(t)
			p := validPayload(rp)
			p.Subject, p.Handle, p.Session.UserID, p.Conditional = "", nil, nil, false
			tc.edit(&p)
			flows := newMapFlows()
			id, err := rp.putFlow(t.Context(), flows, KindPasskey, &p)
			if err != nil {
				t.Fatalf("putFlow: %v", err)
			}
			_, err = rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: p.Purpose, Subject: p.Subject}, KindPasskey)
			if !tc.fault {
				if err != nil {
					t.Fatalf("takeFlow: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), "store fault") {
				t.Fatalf("err = %v, want a store-fault ErrInvalidCredentials", err)
			}
		})
	}
}

// A second-factor flow names its subject, lists the credentials it offered,
// carries the user handle its session was begun for, and its two
// user-verification records agree: the package writes no other kind, so a
// payload that does not is a store fault, even when the Expect agrees with it.
func TestTakeFlow_SecondFactorStoreFaults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		edit  func(*flowPayload)
		fault bool
	}{
		{"valid", func(*flowPayload) {}, false},
		{"second-factor flow names no subject", func(p *flowPayload) { p.Subject = "" }, true},
		{"user verification records disagree", func(p *flowPayload) { p.RequireUV = false }, true},
		{"without trust in user verification", func(p *flowPayload) { p.TrustUV = false }, false},
		{"second-factor flow records a conditional create", func(p *flowPayload) { p.Conditional = true }, true},
		{"no allowed credentials", func(p *flowPayload) { p.Session.AllowedCredentialIDs = nil }, true},
		{"session user ID differs from the handle", func(p *flowPayload) { p.Session.UserID = []byte{9} }, true},
		{"handle differs from the session user ID", func(p *flowPayload) { p.Handle = nil }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rp := newTestRP(t)
			p := validPayload(rp)
			p.Session.Extensions, p.Session.CredParams, p.Session.Mediation = protocol.SessionExtensions{}, nil, ""
			p.Conditional, p.TrustUV = false, true
			tc.edit(&p)
			flows := newMapFlows()
			id, err := rp.putFlow(t.Context(), flows, KindSecondFactor, &p)
			if err != nil {
				t.Fatalf("putFlow: %v", err)
			}
			_, err = rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: p.Purpose, Subject: p.Subject}, KindSecondFactor)
			if !tc.fault {
				if err != nil {
					t.Fatalf("takeFlow: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidCredentials) || !strings.Contains(err.Error(), "store fault") {
				t.Fatalf("err = %v, want a store-fault ErrInvalidCredentials", err)
			}
		})
	}
}

// take stores p as a flow of kind and takes it back.
func take(t *testing.T, kind string, p *flowPayload) (flowPayload, error) {
	t.Helper()
	rp, flows := newTestRP(t), newMapFlows()
	id, err := rp.putFlow(t.Context(), flows, kind, p)
	if err != nil {
		t.Fatalf("putFlow: %v", err)
	}
	return rp.takeFlow(t.Context(), flows, Expect{FlowID: id, Purpose: p.Purpose, Subject: p.Subject}, kind)
}

func requireFlowRefused(t *testing.T, err error) {
	t.Helper()
	requireInvalidOnly(t, err)
	if f, ok := errors.AsType[*failure](err); !ok || f.why != audit.ReasonFlow {
		t.Fatalf("err = %v, want a refusal for %s", err, audit.ReasonFlow)
	}
}

// The attack: a conditional create that is read as an ordinary one stores a key
// nobody asked for as its owner's. A flow written before the package kept the
// record names only the mediation, and is refused once; the reverse is a store
// fault.
func TestTakeFlow_ConditionalRecordsDisagree(t *testing.T) {
	t.Parallel()
	for _, conditional := range []bool{true, false} {
		for _, mediation := range []protocol.CredentialMediationRequirement{protocol.MediationConditional, protocol.MediationDefault} {
			p := validPayload(newTestRP(t))
			p.Conditional, p.Session.Mediation = conditional, mediation
			_, err := take(t, KindRegistration, &p)
			if conditional == (mediation == protocol.MediationConditional) {
				if err != nil {
					t.Errorf("conditional %v, mediation %q: %v", conditional, mediation, err)
				}
				continue
			}
			requireFlowRefused(t, err)
		}
	}
}

// Each flag belongs to one ceremony. In a flow of another it is a store fault, not
// something to ignore: a trust nobody gave must not wait for a reader.
func TestTakeFlow_FlagsOfAnotherCeremony(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind string
		edit func(*flowPayload)
	}{
		{KindRegistration, func(p *flowPayload) { p.TrustUV = true }},
		{KindPasskey, func(p *flowPayload) { p.TrustUV, p.Conditional = true, false }},
		{KindPasskey, func(*flowPayload) {}}, // conditional, as validPayload is
		{KindSecondFactor, func(*flowPayload) {}},
	} {
		p := validPayload(newTestRP(t))
		if tc.kind == KindPasskey {
			p.Subject, p.Handle, p.Session.UserID = "", nil, nil
		}
		tc.edit(&p)
		_, err := take(t, tc.kind, &p)
		requireFlowRefused(t, err)
	}
}

// A flow of an ordinary ceremony reads the same before and after the flags
// existed, so the ceremonies in flight during an upgrade go on.
func TestFlow_AbsentFlagsAreFalse(t *testing.T) {
	t.Parallel()
	p := validPayload(newTestRP(t))
	p.Conditional, p.Session.Mediation = false, ""
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err = json.Unmarshal(b, &members); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"trust_uv", "conditional"} {
		if v, ok := members[flag]; ok {
			t.Errorf("the payload of an ordinary ceremony names %s: %s", flag, v)
		}
	}
	got, err := take(t, KindRegistration, &p)
	if err != nil || got.TrustUV || got.Conditional {
		t.Fatalf("TrustUV %v, Conditional %v, err %v; want false, false, nil", got.TrustUV, got.Conditional, err)
	}

	for _, p := range []flowPayload{{TrustUV: true}, {Conditional: true}} {
		if b, err = json.Marshal(p); err != nil {
			t.Fatal(err)
		}
		var back flowPayload
		if err = json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if back.TrustUV != p.TrustUV || back.Conditional != p.Conditional {
			t.Errorf("TrustUV %v, Conditional %v after a round trip of %v, %v", back.TrustUV, back.Conditional, p.TrustUV, p.Conditional)
		}
	}
}
