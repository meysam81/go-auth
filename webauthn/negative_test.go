package webauthn_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// notSigned marks a row that a registration does not have.
const notSigned audit.Reason = "-"

// WebAuthn Level 3 sections 7.1 and 7.2: every value a relying party must check,
// wrong in each way, in all three ceremonies. The control rows pass, so that no
// other row can be refused for a reason of the test's own. A refusal stores
// nothing, records no use, spends the flow and leaves one event with the reason.
func TestFinish_NegativeTable(t *testing.T) {
	t.Parallel()
	const claims, signature = audit.ReasonClaims, audit.ReasonSignature
	checked := [3]audit.Reason{claims, claims, signature} // before the lookup, for a passkey
	keyed := [3]audit.Reason{claims, signature, signature}
	assertedOnly := [3]audit.Reason{notSigned, signature, signature}
	origins := [3]audit.Reason{claims, claims, claims}

	otherType := func(c *webauthntest.Ceremony) {
		if c.Type == "webauthn.get" {
			c.Type = "webauthn.create"
			return
		}
		c.Type = "webauthn.get"
	}
	rows := []struct {
		name    string
		reasons [3]audit.Reason // in the order of allKinds
		tamper  webauthntest.Tamper
		run     func(t *testing.T, r *trial) error // in place of tamper
	}{
		{name: "control"},
		{name: "type of the other ceremony", reasons: checked, tamper: otherType},
		{name: "empty type", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.Type = "" }},
		{name: "type in another case", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.Type = strings.ToUpper(c.Type) }},

		{name: "another challenge", reasons: checked, tamper: func(c *webauthntest.Ceremony) {
			c.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		}},
		{name: "empty challenge", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.Challenge = "" }},
		{name: "padded challenge", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.Challenge += "=" }},

		{name: "another host", reasons: origins, tamper: withOrigin("https://evil.example")},
		{name: "a subdomain", reasons: origins, tamper: withOrigin("https://x.app.example.test")},
		{name: "the parent domain", reasons: origins, tamper: withOrigin("https://example.test")},
		{name: "another port", reasons: origins, tamper: withOrigin(origin + ":8443")},
		{name: "an empty port", reasons: origins, tamper: withOrigin(origin + ":")},
		{name: "a trailing dot", reasons: origins, tamper: withOrigin(origin + ".")},
		{name: "http", reasons: origins, tamper: withOrigin("http://app.example.test")},
		{name: "a space before the origin", reasons: origins, tamper: withOrigin(" " + origin)},
		{name: "a space after the origin", reasons: origins, tamper: withOrigin(origin + " ")},
		{name: "an empty origin", reasons: origins, tamper: withOrigin("")},
		{name: "a null origin", reasons: origins, tamper: withOrigin("null")},

		{name: "crossOrigin", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.CrossOrigin = true }},
		{name: "topOrigin alone", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.TopOrigin = "https://evil.example" }},
		{name: "topOrigin of the page itself", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.TopOrigin = origin }},
		{name: "crossOrigin and topOrigin", reasons: checked, tamper: func(c *webauthntest.Ceremony) {
			c.CrossOrigin, c.TopOrigin = true, "https://evil.example"
		}},

		{name: "RP ID of another domain", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.RPID = "evil.example" }},
		{name: "RP ID of a subdomain", reasons: checked, tamper: func(c *webauthntest.Ceremony) { c.RPID = "app.example.test" }},

		{name: "no user presence", reasons: checked, tamper: clearUserPresence},
		{name: "no user verification where it is required", reasons: checked, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.secondFactor = requireUV
			return r.run(t, clearFlag(protocol.FlagUserVerified))
		}},
		{name: "backed up without being eligible", reasons: keyed, tamper: setFlag(protocol.FlagBackupState)},

		{
			name: "a credential id of 1024 bytes", reasons: [3]audit.Reason{audit.ReasonMalformed, audit.ReasonUnknown, audit.ReasonUnknown},
			tamper: func(c *webauthntest.Ceremony) { c.CredentialID = bytes.Repeat([]byte{7}, 1024) },
		},

		{name: "appid output", reasons: keyed, run: withOutput("appid", `true`)},
		{name: "largeBlob output", reasons: keyed, run: withOutput("largeBlob", `{"supported":true}`)},
		{name: "uvm output", reasons: keyed, run: withOutput("uvm", `[[2,4,2]]`)},
		{name: "output of a name nobody knows", reasons: keyed, run: withOutput("madeUp", `1`)},
		{name: "credProps in an assertion", reasons: assertedOnly, run: withOutput("credProps", `{"rk":true}`)},

		{name: "corrupt signature", reasons: assertedOnly, tamper: func(c *webauthntest.Ceremony) { c.CorruptSignature = true }},
		{name: "signature of r and s alone", reasons: assertedOnly, tamper: func(c *webauthntest.Ceremony) { c.RawECDSA = true }},
		{name: "signature of another key", reasons: assertedOnly, run: func(t *testing.T, r *trial) error {
			t.Helper()
			id, handle := r.a.CredentialID(), r.h.handleOf(t, alice)
			r.a = passkeyAuthenticator(t)
			return r.run(t, func(c *webauthntest.Ceremony) { c.CredentialID, c.UserHandle = id, handle })
		}},
	}
	for _, row := range rows {
		for i, kind := range allKinds {
			if row.reasons[i] == notSigned {
				continue
			}
			t.Run(name(kind)+"/"+row.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				var err error
				if row.run != nil {
					err = row.run(t, r)
				} else {
					err = r.run(t, row.tamper)
				}
				if row.reasons[i] == "" {
					if err != nil {
						t.Fatalf("the control was refused: %v", err)
					}
					return
				}
				want := audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: alice.ID, Reason: row.reasons[i]}
				sentinel := webauthn.ErrInvalidCredentials
				switch {
				case kind == webauthn.KindPasskey && want.Reason == audit.ReasonUnknown:
					sentinel = webauthn.ErrUnknownCredential
				case kind == webauthn.KindPasskey && want.Reason == claims:
					want.Subject = ""
				}
				if kind == webauthn.KindRegistration {
					r.h.requireRefused(t, err, alice)
				}
				r.h.requireSignInRefused(t, err, sentinel, alice)
				r.h.log.requireEvents(t, want)
				r.requireSpent(t)
			})
		}
	}
}

// withOutput runs a ceremony whose response reports an extension output beside the
// ones it has.
func withOutput(member, value string) func(*testing.T, *trial) error {
	return func(t *testing.T, r *trial) error {
		t.Helper()
		return r.runEdited(t, func(resp []byte) []byte {
			return editOutputs(t, resp, func(outputs map[string]json.RawMessage) { outputs[member] = json.RawMessage(value) })
		})
	}
}

// WebAuthn Level 3 section 7.1 step 15 skips user presence for a conditional
// create, and for nothing else.
func TestFinish_RegistrationConditionalSkipsUserPresence(t *testing.T) {
	t.Parallel()
	for _, opts := range []webauthn.RegistrationOptions{conditionalPasskey, passkey, securityKey} {
		r := newTrial(t, webauthn.KindRegistration, nil)
		r.registration = opts
		err := r.run(t, clearUserPresence)
		if opts.Conditional {
			if err != nil {
				t.Errorf("a conditional create without user presence: %v", err)
			}
			continue
		}
		r.h.requireRefused(t, err, alice)
	}
	// The autofill sign-in is conditional too, and asks for a gesture.
	r := newTrial(t, webauthn.KindPasskey, nil)
	b := r.h.beginPasskey(t, webauthn.PasskeyOptions{Purpose: signInPurpose, Conditional: true})
	_, err := r.h.finishPasskey(t, signInExpect(b), assertion(t, r.a, b, clearUserPresence))
	r.h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
}

func TestFinish_TruncatedAndDoublyEncoded(t *testing.T) {
	t.Parallel()
	twice := func(member string) func(*testing.T, []byte) []byte {
		return func(t *testing.T, resp []byte) []byte {
			t.Helper()
			s := base64.RawURLEncoding.EncodeToString([]byte(memberOf(t, resp, member)))
			return setMember(t, resp, member, quoted(t, s))
		}
	}
	after := func(tail string) func(*testing.T, []byte) []byte {
		return func(_ *testing.T, resp []byte) []byte { return append(bytes.Clone(resp), tail...) }
	}
	spoiled := []struct {
		name  string
		kinds []string
		edit  func(*testing.T, []byte) []byte
	}{
		{"base64 of the whole", allKinds, func(_ *testing.T, resp []byte) []byte {
			return []byte(base64.RawURLEncoding.EncodeToString(resp))
		}},
		{"a JSON string of the whole", allKinds, func(t *testing.T, resp []byte) []byte {
			t.Helper()
			return quoted(t, string(resp))
		}},
		{"an array around the whole", allKinds, func(_ *testing.T, resp []byte) []byte {
			return slices.Concat([]byte("["), resp, []byte("]"))
		}},
		{"id twice", allKinds, twice("id")},
		{"rawId twice", allKinds, twice("rawId")},
		{"clientDataJSON twice", allKinds, twice("clientDataJSON")},
		{"attestationObject twice", allKinds[:1], twice("attestationObject")},
		{"authenticatorData twice", assertions, twice("authenticatorData")},
		{"signature twice", assertions, twice("signature")},
		{"userHandle twice", assertions, twice("userHandle")},
		{"a padded id", allKinds, func(t *testing.T, resp []byte) []byte {
			t.Helper()
			return setMember(t, resp, "id", quoted(t, memberOf(t, resp, "id")+"="))
		}},
		{"a letter after it", allKinds, after("x")},
		{"a second object after it", allKinds, after("{}")},
		{"a NUL after it", allKinds, after("\x00")},
		{"a comma after it", allKinds, after(",")},
	}
	for _, kind := range allKinds {
		t.Run(name(kind)+"/cut", func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, nil)
			r.begin(t)
			r.answer(t)
			whole := r.response
			for n := range whole {
				r.begin(t)
				r.response = whole[:n]
				requireOnly(t, r.finish(t), webauthn.ErrInvalidCredentials)
				// Every cut answers an earlier flow as well: the reason says
				// that it was the cut.
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonMalformed})
			}
		})
		for _, tc := range spoiled {
			if !slices.Contains(tc.kinds, kind) {
				continue
			}
			t.Run(name(kind)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				err := r.runEdited(t, func(resp []byte) []byte { return tc.edit(t, resp) })
				r.h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
			})
		}
		t.Run(name(kind)+"/at the limit", func(t *testing.T) {
			t.Parallel()
			for size, ok := range map[int]bool{64 << 10: true, 64<<10 + 1: false} {
				r := newTrial(t, kind, nil)
				err := r.runEdited(t, func(resp []byte) []byte {
					return append(resp, bytes.Repeat([]byte(" "), size-len(resp))...)
				})
				if ok && err != nil {
					t.Errorf("%d bytes: %v", size, err)
				}
				if !ok {
					requireOnly(t, err, webauthn.ErrInvalidCredentials)
					r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: r.expect.Subject, Reason: audit.ReasonInput})
				}
			}
		})
	}
}

// CWE-770: what a refused response costs does not grow with it.
func TestFinish_OversizedResponseAllocatesNothing(t *testing.T) { //nolint:paralleltest // it reads the allocations of the whole process
	for _, kind := range allKinds {
		r := newTrial(t, kind, nil)
		r.begin(t)
		cost := func(size int) uint64 {
			r.response = bytes.Repeat([]byte(" "), size)
			const calls = 200
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range calls {
				if err := r.finish(t); !errors.Is(err, webauthn.ErrInvalidCredentials) {
					t.Fatal(err)
				}
			}
			runtime.ReadMemStats(&after)
			return (after.TotalAlloc - before.TotalAlloc) / calls
		}
		cost(64<<10 + 1) // what is allocated once
		small, large := cost(64<<10+1), cost(16<<20)
		if large > small+1024 {
			t.Errorf("%s: refusing 64 KiB + 1 allocates %d bytes and refusing 16 MiB %d", name(kind), small, large)
		}
	}
}

// faultyStores counts every store call of a ceremony, whichever store it is for,
// and fails the one numbered fail.
type faultyStores struct {
	flows   store.FlowStore
	creds   webauthn.CredentialStore
	handles webauthn.HandleStore
	fail    int // from 1; 0 fails none
	calls   int
	failed  string
}

var errDown = errors.New("database is down")

func (s *faultyStores) down(method string) error {
	s.calls++
	if s.calls != s.fail {
		return nil
	}
	s.failed = method
	return errDown
}

func (s *faultyStores) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	if err := s.down("Put"); err != nil {
		return err
	}
	return s.flows.Put(ctx, id, f, now)
}

func (s *faultyStores) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	if err := s.down("Take"); err != nil {
		return store.Flow{}, err
	}
	return s.flows.Take(ctx, id, kind, now)
}

func (s *faultyStores) Insert(ctx context.Context, c webauthn.Credential) error {
	if err := s.down("Insert"); err != nil {
		return err
	}
	return s.creds.Insert(ctx, c)
}

func (s *faultyStores) List(ctx context.Context, subject, rp string) ([]webauthn.Credential, error) {
	if err := s.down("List"); err != nil {
		return nil, err
	}
	return s.creds.List(ctx, subject, rp)
}

func (s *faultyStores) RecordAssertion(ctx context.Context, u webauthn.AssertionUpdate) (bool, error) {
	if err := s.down("RecordAssertion"); err != nil {
		return false, err
	}
	return s.creds.RecordAssertion(ctx, u)
}

func (s *faultyStores) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	if err := s.down("MarkCloneSuspected"); err != nil {
		return err
	}
	return s.creds.MarkCloneSuspected(ctx, subject, id, at)
}

func (s *faultyStores) Ensure(ctx context.Context, subject string, h []byte) ([]byte, error) {
	if err := s.down("Ensure"); err != nil {
		return nil, err
	}
	return s.handles.Ensure(ctx, subject, h)
}

func (s *faultyStores) Subject(ctx context.Context, handle []byte) (string, error) {
	if err := s.down("Subject"); err != nil {
		return "", err
	}
	return s.handles.Subject(ctx, handle)
}

// Every store call of every ceremony fails in turn. The calls are counted on a good
// run, so one that is added later is covered without a change here.
func TestFinish_StoreFailsMidCeremony(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind string
		clone      bool
		calls      int
	}{
		{"registration", webauthn.KindRegistration, false, 5},
		{"passkey", webauthn.KindPasskey, false, 5},
		{"second factor", webauthn.KindSecondFactor, false, 6},
		{"passkey, clone", webauthn.KindPasskey, true, 5},
		{"second factor, clone", webauthn.KindSecondFactor, true, 6},
	} {
		// attempt runs the ceremony with the call numbered fail failing.
		attempt := func(t *testing.T, fail int) (*trial, *faultyStores, error) {
			t.Helper()
			cfg := webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true}
			if tc.clone {
				cfg.SignCount = 10
			}
			r := newTrial(t, tc.kind, &cfg)
			r.h.log.reset()
			s := &faultyStores{flows: r.flows, creds: r.creds, handles: r.handles, fail: fail}
			r.flows, r.creds, r.handles = s, s, s
			if err := r.tryBegin(t); err != nil {
				return r, s, err
			}
			r.answer(t)
			err := r.finish(t)
			return r, s, err
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, good, err := attempt(t, 0)
			if tc.clone != errors.Is(err, webauthn.ErrCloneSuspected) || !tc.clone && err != nil {
				t.Fatalf("the ceremony without a fault: %v", err)
			}
			if good.calls != tc.calls {
				t.Errorf("%d store calls, want %d", good.calls, tc.calls)
			}
			for n := 1; n <= good.calls; n++ {
				r, s, err := attempt(t, n)
				if !errors.Is(err, errDown) || isAnySentinel(err) {
					t.Errorf("%s down: err = %v, want the store's error and no sentinel", s.failed, err)
				}
				for _, e := range r.h.log.all() {
					if _, ok := e.(audit.PasskeyRegistered); !ok || s.failed != "Insert" {
						t.Errorf("%s down: event %+v", s.failed, e)
					}
				}
				if c := r.h.list(t, alice); len(c) == 1 && (!c[0].LastUsedAt.IsZero() || !c[0].CloneSuspectedAt.IsZero()) {
					t.Errorf("%s down: the credential changed: %+v", s.failed, c[0])
				}
				r.a.SetSignCount(11)
				if err := r.run(t); err != nil {
					t.Errorf("a fresh ceremony after %s was down: %v", s.failed, err)
				}
			}
		})
	}
}
