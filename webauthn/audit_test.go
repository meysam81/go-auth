package webauthn_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// events is an audit.Logger that keeps what it is given. It fails with err when
// that is set, and calls hook from inside Log; both are set before the ceremony.
type events struct {
	hook func()
	err  error
	got  []audit.Event
	ctx  context.Context // of the last Log
	mu   sync.Mutex

	refusalsOnly bool // err is for events of a refusal alone
}

func (l *events) Log(ctx context.Context, e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got, l.ctx = append(l.got, e), ctx
	if l.hook != nil {
		l.hook()
	}
	if l.refusalsOnly && !e.Refusal() {
		return nil
	}
	return l.err
}

func (l *events) all() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

func (l *events) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = nil
}

// requireEvents fails unless the log holds exactly want, in order.
func (l *events) requireEvents(t *testing.T, want ...audit.Event) {
	t.Helper()
	if got := l.all(); !slices.EqualFunc(got, want, func(a, b audit.Event) bool { return reflect.DeepEqual(a, b) }) {
		t.Fatalf("events = %+v, want %+v", got, want)
	}
}

func TestNew_RequiresAuditLogger(t *testing.T) {
	t.Parallel()
	cfg := webauthn.Config{RPID: rpID, RPName: "Example", Origins: []string{origin}}
	for name, l := range map[string]audit.Logger{
		"nil": nil, "typed nil": (*events)(nil), "nil slog adapter": (*audit.Slog)(nil),
	} {
		cfg.Audit = l
		if rp, err := webauthn.New(cfg); rp != nil || err == nil || !strings.Contains(err.Error(), "Logger") {
			t.Errorf("New with a %s logger = %v, %v; want nil and an error that names the Logger", name, rp, err)
		}
	}
	cfg.Audit = audit.Discard()
	if _, err := webauthn.New(cfg); err != nil {
		t.Errorf("New with audit.Discard(): %v", err)
	}
}

// isAnySentinel reports whether err matches a sentinel of any package the
// ceremonies touch.
func isAnySentinel(err error) bool {
	return isSentinel(err) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) || errors.Is(err, audit.ErrNotRecorded)
}

// An RP that New did not build verifies nothing and touches nothing.
func TestRP_ZeroValueRefuses(t *testing.T) {
	t.Parallel()
	for name, rp := range map[string]*webauthn.RP{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if id := rp.ID(); id != "" {
				t.Errorf("ID() = %q, want empty", id)
			}
			ctx, none := t.Context(), untouchable{t}
			flows := untouchableFlows{t}
			e := webauthn.Expect{FlowID: strings.Repeat("A", 43), Purpose: purpose, Subject: alice.ID}
			calls := map[string]func(response []byte) (any, error){
				"BeginRegistration":  func([]byte) (any, error) { return rp.BeginRegistration(ctx, flows, none, none, alice, passkey) },
				"FinishRegistration": func(r []byte) (any, error) { return rp.FinishRegistration(ctx, flows, none, e, r) },
				"BeginPasskey":       func([]byte) (any, error) { return rp.BeginPasskey(ctx, flows, signIn) },
				"FinishPasskey":      func(r []byte) (any, error) { return rp.FinishPasskey(ctx, flows, none, none, e, r) },
				"BeginSecondFactor":  func([]byte) (any, error) { return rp.BeginSecondFactor(ctx, flows, none, none, alice.ID, stepUp) },
				"FinishSecondFactor": func(r []byte) (any, error) { return rp.FinishSecondFactor(ctx, flows, none, e, r) },
			}
			for method, call := range calls {
				for _, size := range []int{2, 64<<10 + 1} {
					v, err := call(append([]byte("{}"), bytes.Repeat([]byte(" "), size-2)...))
					if err == nil || isAnySentinel(err) || !reflect.ValueOf(v).IsZero() {
						t.Errorf("%s with %d bytes = %+v, %v; want the zero value and a plain error", method, size, v, err)
					}
				}
			}
		})
	}
}

// untouchableFlows is a FlowStore that no call may reach.
type untouchableFlows struct{ t *testing.T }

func (u untouchableFlows) Put(context.Context, string, store.Flow, time.Time) error {
	u.t.Error("Put was called")
	return errors.New("untouchable")
}

func (u untouchableFlows) Take(context.Context, string, string, time.Time) (store.Flow, error) {
	u.t.Error("Take was called")
	return store.Flow{}, errors.New("untouchable")
}

// The bound counts bytes: a store holds subjects of up to 255 of them.
func TestSubject_IDOver255BytesRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, id string
		ok       bool
	}{
		{"empty", "", false},
		{"1 byte", "a", true},
		{"255 bytes", strings.Repeat("a", 255), true},
		{"256 bytes", strings.Repeat("a", 256), false},
		{"128 letters of two bytes", strings.Repeat("\u00e9", 128), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			sub := webauthn.Subject{ID: tc.id, Name: "alice"}
			if tc.ok {
				a := securityKeyAuthenticator(t, false)
				if _, err := h.attempt(t, a, sub, securityKey, nil); err != nil {
					t.Fatalf("registration: %v", err)
				}
				h.beginSecondFactor(t, sub, stepUp)
				return
			}
			none := untouchable{t}
			_, regErr := h.rp.BeginRegistration(t.Context(), h.flows, none, none, sub, passkey)
			_, stepErr := h.rp.BeginSecondFactor(t.Context(), h.flows, none, none, sub.ID, stepUp)
			for method, err := range map[string]error{"BeginRegistration": regErr, "BeginSecondFactor": stepErr} {
				if err == nil || isAnySentinel(err) {
					t.Errorf("%s = %v, want a plain error", method, err)
				}
			}
			if puts, _ := h.flows.recorded(); len(puts) != 0 {
				t.Errorf("a refused Begin wrote %d flow(s)", len(puts))
			}
			h.log.requireEvents(t)
		})
	}
}

// refusal is one way a ceremony is refused, and what its event says.
type refusal struct {
	name     string
	reason   audit.Reason
	kinds    []string
	sentinel error // ErrInvalidCredentials when nil
	resolved bool  // a passkey event names the subject the handle resolved to
	purpose  string
	run      func(t *testing.T, r *trial) error
}

// editedFlows edits the payload of every flow it hands out, as a faulty store
// would.
type editedFlows struct {
	store.FlowStore
	edit func(payload []byte) []byte
}

func (s editedFlows) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	f, err := s.FlowStore.Take(ctx, id, kind, now)
	f.Payload = s.edit(f.Payload)
	return f, err
}

// withPayload runs r on a flow store that sets the members of set in the payload.
func withPayload(t *testing.T, r *trial, set map[string]json.RawMessage) error {
	t.Helper()
	r.flows = editedFlows{r.flows, func(p []byte) []byte {
		return editJSON(t, p, func(top map[string]json.RawMessage) {
			for k, v := range set {
				top[k] = v
			}
		})
	}}
	return r.run(t)
}

// withStored runs r on a credential store that answers alice's credentials edited.
func withStored(t *testing.T, r *trial, edit func(c *webauthn.Credential)) error {
	t.Helper()
	r.begin(t)
	r.answer(t)
	r.creds = listOverride{CredentialStore: r.creds, list: func(subject, rp string) ([]webauthn.Credential, error) {
		list, err := r.h.creds.List(t.Context(), subject, rp)
		for i := range list {
			edit(&list[i])
		}
		return list, err
	}}
	return r.finish(t)
}

func refusals() []refusal {
	extension := func(member string) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte {
				return editJSON(t, resp, func(top map[string]json.RawMessage) { top["clientExtensionResults"] = json.RawMessage(member) })
			})
		}
	}
	body := func(s string) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func([]byte) []byte { return []byte(s) })
		}
	}
	tampered := func(tamper webauthntest.Tamper) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			return r.run(t, tamper)
		}
	}
	recorded := func(applied bool, err error) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			r.creds = &recordOverride{CredentialStore: r.creds, record: func(webauthn.AssertionUpdate) (bool, error) { return applied, err }}
			return r.run(t)
		}
	}
	flowID := func(id func(*testing.T) string) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			r.begin(t)
			r.answer(t)
			r.expect.FlowID = id(t)
			return r.finish(t)
		}
	}
	attestedRSA := func(bits int) func(*testing.T, *trial) error {
		return func(t *testing.T, r *trial) error {
			t.Helper()
			return r.run(t, withKey(rsaKey(t, bits)))
		}
	}
	registration, passkeys, second := allKinds[:1], allKinds[1:2], allKinds[2:]
	wrongChallenge := func(c *webauthntest.Ceremony) { c.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }
	wrongOrigin := func(c *webauthntest.Ceremony) { c.Origin = "https://evil.example" }

	return []refusal{
		{name: "over 64 KiB", reason: audit.ReasonInput, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte { return append(resp, bytes.Repeat([]byte(" "), 64<<10+1-len(resp))...) })
		}},
		{name: "PRF results", reason: audit.ReasonInput, kinds: allKinds, run: extension(`{"prf":{"results":{"first":"AA"}}}`)},
		{name: "hmac-secret output", reason: audit.ReasonInput, kinds: allKinds, run: extension(`{"hmacGetSecret":{"output1":"AA"}}`)},
		{name: "repeated extension results", reason: audit.ReasonInput, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte { return spliceMember(t, resp, `"clientExtensionResults":{}`, true) })
		}},
		{name: "no user handle", reason: audit.ReasonInput, kinds: passkeys, run: tampered(func(c *webauthntest.Ceremony) { c.UserHandle = nil })},
		{name: "a user handle of 65 bytes", reason: audit.ReasonInput, kinds: passkeys, run: tampered(func(c *webauthntest.Ceremony) {
			c.UserHandle = bytes.Repeat([]byte{0x5a}, 65)
		})},
		{name: "an attestation nobody asked for", reason: audit.ReasonInput, kinds: registration, run: tampered(attestation("tpm", map[string]any{}))},
		{name: "an RSA key of 2047 bits", reason: audit.ReasonInput, kinds: registration, run: attestedRSA(2047)},
		{name: "an RSA key of 8193 bits", reason: audit.ReasonInput, kinds: registration, run: attestedRSA(8193)},
		{name: "a stored RSA key of 8193 bits", reason: audit.ReasonInput, kinds: assertions, resolved: true, run: func(t *testing.T, r *trial) error {
			t.Helper()
			key := rsaKey(t, 8193)
			return withStored(t, r, func(c *webauthn.Credential) { c.PublicKey = key })
		}},

		{name: "unknown flow", reason: audit.ReasonFlow, kinds: allKinds, run: flowID(func(t *testing.T) string {
			t.Helper()
			id, err := store.NewFlowID()
			if err != nil {
				t.Fatal(err)
			}
			return id
		})},
		{name: "malformed flow id", reason: audit.ReasonFlow, kinds: allKinds, run: flowID(func(*testing.T) string { return "nope" })},
		{name: "application flow id", reason: audit.ReasonFlow, kinds: allKinds, run: flowID(func(*testing.T) string { return store.AppFlowID("confirm") })},
		{name: "expired flow", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.begin(t)
			r.answer(t)
			r.h.clock.Advance(6 * time.Minute)
			return r.finish(t)
		}},
		{name: "consumed flow", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			if err := r.run(t); err != nil {
				t.Fatalf("first Finish: %v", err)
			}
			return r.finish(t)
		}},
		{name: "flow of another kind", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			other := newTrial(t, allKinds[(slices.Index(allKinds, r.kind)+1)%len(allKinds)], nil)
			other.begin(t)
			put := other.h.flows.lastPut(t)
			if err := r.flows.Put(t.Context(), put.id, put.flow, put.now); err != nil {
				t.Fatal(err)
			}
			r.begin(t)
			r.answer(t)
			r.expect.FlowID = put.id
			return r.finish(t)
		}},
		{name: "flow of another RP ID", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return withPayload(t, r, map[string]json.RawMessage{"rp_id": json.RawMessage(`"other.test"`)})
		}},
		{name: "flow for another purpose", reason: audit.ReasonFlow, kinds: allKinds, purpose: "other", run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.begin(t)
			r.answer(t)
			r.expect.Purpose = "other"
			return r.finish(t)
		}},
		{name: "flow for another subject", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return withPayload(t, r, map[string]json.RawMessage{"subject": json.RawMessage(`"subject-bob"`)})
		}},
		{name: "unreadable flow", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.flows = editedFlows{r.flows, func([]byte) []byte { return []byte("{") }}
			return r.run(t)
		}},
		{name: "flow that disagrees with itself", reason: audit.ReasonFlow, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			flipped := json.RawMessage("false")
			if r.kind == webauthn.KindSecondFactor {
				flipped = json.RawMessage("true")
			}
			return withPayload(t, r, map[string]json.RawMessage{"require_uv": flipped})
		}},

		{name: "an empty object", reason: audit.ReasonMalformed, kinds: allKinds, run: body(`{}`)},
		{name: "null", reason: audit.ReasonMalformed, kinds: allKinds, run: body(`null`)},
		{name: "truncated JSON", reason: audit.ReasonMalformed, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte { return resp[:len(resp)-1] })
		}},
		{name: "an attestation object that is not CBOR", reason: audit.ReasonMalformed, kinds: registration, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte {
				return editResponse(t, resp, func(m map[string]json.RawMessage) { m["attestationObject"] = json.RawMessage(`"____"`) })
			})
		}},
		{name: "a padded member", reason: audit.ReasonMalformed, kinds: allKinds, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return r.runEdited(t, func(resp []byte) []byte {
				return setMember(t, resp, "rawId", quoted(t, memberOf(t, resp, "rawId")+"="))
			})
		}},
		{name: "a stored credential without a key", reason: audit.ReasonMalformed, kinds: assertions, resolved: true, run: func(t *testing.T, r *trial) error {
			t.Helper()
			return withStored(t, r, func(c *webauthn.Credential) { c.PublicKey = nil })
		}},
		{name: "a handle of an empty subject", reason: audit.ReasonMalformed, kinds: passkeys, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.handles = subjectOverride{HandleStore: r.handles, subject: func([]byte) (string, error) { return "", nil }}
			return r.run(t)
		}},

		{name: "wrong challenge", reason: audit.ReasonClaims, kinds: allKinds[:2], run: tampered(wrongChallenge)},
		{name: "wrong origin", reason: audit.ReasonClaims, kinds: allKinds, run: tampered(wrongOrigin)},

		{name: "wrong challenge", reason: audit.ReasonSignature, kinds: second, run: tampered(wrongChallenge)},
		{name: "corrupt signature", reason: audit.ReasonSignature, kinds: assertions, resolved: true, run: tampered(func(c *webauthntest.Ceremony) {
			c.CorruptSignature = true
		})},
		{name: "backup eligibility changed", reason: audit.ReasonSignature, kinds: assertions, resolved: true, run: tampered(setFlag(protocol.FlagBackupEligible))},

		{name: "unknown handle", reason: audit.ReasonUnknown, kinds: passkeys, sentinel: webauthn.ErrUnknownCredential, run: tampered(func(c *webauthntest.Ceremony) {
			c.UserHandle = bytes.Repeat([]byte{0x5a}, 64)
		})},
		{name: "credential not held", reason: audit.ReasonUnknown, kinds: passkeys, sentinel: webauthn.ErrUnknownCredential, resolved: true, run: tampered(func(c *webauthntest.Ceremony) {
			c.CredentialID = bytes.Repeat([]byte{0x5a}, 32)
		})},
		{name: "credential not the subject's", reason: audit.ReasonUnknown, kinds: second, run: tampered(func(c *webauthntest.Ceremony) {
			c.CredentialID = bytes.Repeat([]byte{0x5a}, 32)
		})},
		{name: "no credential for a second factor", reason: audit.ReasonUnknown, kinds: second, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.h.creds.Delete(alice.ID, r.a.CredentialID())
			r.h.log.reset()
			b, err := r.h.rp.BeginSecondFactor(t.Context(), r.flows, r.creds, r.handles, alice.ID, stepUp)
			if !reflect.DeepEqual(b, webauthn.Begun{}) {
				t.Errorf("a refused Begin returned %+v", b)
			}
			return err
		}},
		{name: "credential removed before the record", reason: audit.ReasonUnknown, kinds: assertions, resolved: true, run: recorded(false, store.ErrNotFound)},
		{name: "credential removed before the mark", reason: audit.ReasonUnknown, kinds: assertions, resolved: true, run: func(t *testing.T, r *trial) error {
			t.Helper()
			r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.SignCount = 10 })
			r.creds = markOverride{CredentialStore: r.creds, err: store.ErrNotFound}
			return r.run(t)
		}},

		{name: "assertion not applied", reason: audit.ReasonReplayed, kinds: assertions, resolved: true, run: recorded(false, nil)},
	}
}

// eachRefusal runs every row of refusals for every ceremony it names, on a
// harness that prepare, when not nil, changes before the ceremony begins. check
// gets the error and the event the row must leave.
func eachRefusal(t *testing.T, prepare func(h *harness), check func(t *testing.T, r *trial, row refusal, err error, want audit.WebAuthnRefused)) {
	t.Helper()
	for _, row := range refusals() {
		if row.sentinel == nil {
			row.sentinel = webauthn.ErrInvalidCredentials
		}
		for _, kind := range row.kinds {
			t.Run(name(kind)+"/"+string(row.reason)+"/"+row.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				if prepare != nil {
					prepare(r.h)
				}
				err := row.run(t, r)
				want := audit.WebAuthnRefused{Reason: row.reason, Subject: alice.ID, Purpose: map[string]string{
					webauthn.KindRegistration: purpose, webauthn.KindPasskey: signInPurpose, webauthn.KindSecondFactor: stepUpPurpose,
				}[kind]}
				if row.purpose != "" {
					want.Purpose = row.purpose
				}
				if kind == webauthn.KindPasskey && !row.resolved {
					want.Subject = ""
				}
				check(t, r, row, err, want)
			})
		}
	}
}

// duplicate returns a registration for alice of a credential id that sub already
// holds.
func duplicate(t *testing.T, sub webauthn.Subject) *trial {
	t.Helper()
	r := newTrial(t, webauthn.KindRegistration, nil)
	r.h.enroll(t, r.a, sub)
	return r
}

// Every refusal leaves one event, which names the application's purpose, the
// subject once it is known, and why.
func TestAudit_RefusalReasons(t *testing.T) {
	t.Parallel()
	eachRefusal(t, nil, func(t *testing.T, r *trial, row refusal, err error, want audit.WebAuthnRefused) {
		t.Helper()
		requireOnly(t, err, row.sentinel)
		if errors.Is(err, audit.ErrNotRecorded) {
			t.Fatalf("err = %v matches audit.ErrNotRecorded although the event was recorded", err)
		}
		r.h.log.requireEvents(t, want)
	})
	for _, sub := range []webauthn.Subject{alice, bob} {
		t.Run("registration/used/held by "+sub.ID, func(t *testing.T) {
			t.Parallel()
			r := duplicate(t, sub)
			if err := r.run(t); !errors.Is(err, store.ErrDuplicate) || isSentinel(err) {
				t.Fatalf("err = %v, want store.ErrDuplicate and no sentinel of the package", err)
			}
			r.h.log.requireEvents(t,
				audit.PasskeyRegistered{Subject: alice.ID, CredentialRef: audit.CredentialRef(r.a.CredentialID()), UserVerified: true},
				audit.WebAuthnRefused{Purpose: purpose, Subject: alice.ID, Reason: audit.ReasonUsed})
		})
	}
}

// The store has no delete, so a credential must never exist without its event.
func TestAudit_RegisteredBeforeInsert(t *testing.T) {
	t.Parallel()
	for _, uv := range []bool{true, false} {
		t.Run(fmt.Sprintf("user verified %v", uv), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, &webauthntest.AuthenticatorConfig{UserVerified: uv})
			r.registration = securityKey
			held := -1
			r.h.log.hook = func() { held = len(r.h.list(t, alice)) }
			if err := r.run(t); err != nil {
				t.Fatal(err)
			}
			if held != 0 {
				t.Errorf("the store held %d credentials when the event was logged, want 0", held)
			}
			if after := len(r.h.list(t, alice)); after != 1 {
				t.Errorf("the store holds %d credentials, want 1", after)
			}
			r.h.log.requireEvents(t, audit.PasskeyRegistered{
				Subject: alice.ID, CredentialRef: audit.CredentialRef(r.a.CredentialID()), UserVerified: uv,
			})
		})
	}
}

// verifiedEvent is the event of a successful assertion of kind.
func verifiedEvent(kind string, id []byte, uv, regressed bool) audit.Event {
	if kind == webauthn.KindPasskey {
		return audit.PasskeySignedIn{Subject: alice.ID, CredentialRef: audit.CredentialRef(id), UserVerified: uv, CounterRegressed: regressed}
	}
	return audit.SecondFactorVerified{Subject: alice.ID, CredentialRef: audit.CredentialRef(id), UserVerified: uv, CounterRegressed: regressed}
}

func TestAudit_VerifiedAfterRecord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind string
		uv   bool
	}{{webauthn.KindPasskey, true}, {webauthn.KindSecondFactor, true}, {webauthn.KindSecondFactor, false}} {
		t.Run(fmt.Sprintf("%s/user verified %v", name(tc.kind), tc.uv), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, tc.kind, &webauthntest.AuthenticatorConfig{UserVerified: tc.uv, Discoverable: true, CounterStep: 1})
			var count uint32
			r.h.log.hook = func() { count = r.h.only(t, alice).SignCount }
			if err := r.run(t); err != nil {
				t.Fatal(err)
			}
			if count != 1 {
				t.Errorf("the stored counter was %d when the event was logged, want the new one, 1", count)
			}
			r.h.log.requireEvents(t, verifiedEvent(tc.kind, r.a.CredentialID(), tc.uv, false))
		})
	}
}

// regressing returns a trial of a device-bound credential with a stored counter
// of 10 whose next assertion signs 5.
func regressing(t *testing.T, kind string) *trial {
	t.Helper()
	r := newTrial(t, kind, &webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, SignCount: 10})
	r.a.SetSignCount(5)
	return r
}

func TestAudit_CloneSuspectedAfterMark(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := regressing(t, kind)
			marked := false
			r.h.log.hook = func() { marked = !r.h.only(t, alice).CloneSuspectedAt.IsZero() }
			for _, isNew := range []bool{true, false} {
				marked = false
				requireCloneSuspected(t, r.run(t), alice, r.a.CredentialID(), isNew)
				if !marked {
					t.Errorf("New %v: the mark was not in the store when the event was logged", isNew)
				}
				r.h.log.requireEvents(t, audit.PasskeyCloneSuspected{
					Subject: alice.ID, CredentialRef: audit.CredentialRef(r.a.CredentialID()), New: isNew,
				})
			}
		})
	}
}

// putOutage is a FlowStore whose Put fails with err.
type putOutage struct {
	store.FlowStore
	err error
}

func (s putOutage) Put(context.Context, string, store.Flow, time.Time) error { return s.err }

// An outage is not an attempt, and a programming error is not one either: neither
// may look like an attack in the log.
func TestAudit_InfrastructureAndMisuseEmitNothing(t *testing.T) {
	t.Parallel()
	down := errors.New("database is down")
	finishes := []struct {
		name  string
		kinds []string
		fault func(r *trial)
	}{
		{"Take", allKinds, func(r *trial) { r.flows = takeOutage{r.flows, down} }},
		{"Subject", allKinds[1:2], func(r *trial) {
			r.handles = subjectOverride{HandleStore: r.handles, subject: func([]byte) (string, error) { return "", down }}
		}},
		{"List", assertions, func(r *trial) {
			r.creds = listOverride{r.creds, func(string, string) ([]webauthn.Credential, error) { return nil, down }}
		}},
		{"RecordAssertion", assertions, func(r *trial) {
			r.creds = &recordOverride{CredentialStore: r.creds, record: func(webauthn.AssertionUpdate) (bool, error) { return false, down }}
		}},
	}
	for _, tc := range finishes {
		for _, kind := range tc.kinds {
			t.Run("finish/"+name(kind)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				r.begin(t)
				r.answer(t)
				tc.fault(r)
				if err := r.finish(t); !errors.Is(err, down) || isAnySentinel(err) {
					t.Fatalf("err = %v, want the store's error and no sentinel", err)
				}
				r.h.log.requireEvents(t)
			})
		}
	}
	for _, kind := range assertions {
		t.Run("finish/"+name(kind)+"/MarkCloneSuspected", func(t *testing.T) {
			t.Parallel()
			r := regressing(t, kind)
			r.creds = markOverride{r.creds, down}
			if err := r.run(t); !errors.Is(err, down) || isAnySentinel(err) {
				t.Fatalf("err = %v, want the store's error and no sentinel", err)
			}
			r.h.log.requireEvents(t)
		})
	}
	t.Run("finish/registration/Insert", func(t *testing.T) {
		t.Parallel()
		r := newTrial(t, webauthn.KindRegistration, nil)
		r.creds = insertOverride{r.creds, func(webauthn.Credential) error { return down }}
		if err := r.run(t); !errors.Is(err, down) || isAnySentinel(err) {
			t.Fatalf("err = %v, want the store's error and no sentinel", err)
		}
		r.h.log.requireEvents(t, audit.PasskeyRegistered{
			Subject: alice.ID, CredentialRef: audit.CredentialRef(r.a.CredentialID()), UserVerified: true,
		})
	})

	t.Run("begin", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, nil)
		h.enroll(t, passkeyAuthenticator(t), alice)
		h.log.reset()
		ctx := t.Context()
		var creds webauthn.CredentialStore = h.creds
		noList := listOverride{creds, func(string, string) ([]webauthn.Credential, error) { return nil, down }}
		fault := listOverride{creds, func(string, string) ([]webauthn.Credential, error) { return []webauthn.Credential{{}}, nil }}
		noHandle, badHandle := ensureOverride{h.creds, nil, down}, ensureOverride{h.creds, nil, nil}
		noPut := putOutage{h.flows, down}
		register := func(f store.FlowStore, c webauthn.CredentialStore, hs webauthn.HandleStore, s webauthn.Subject, o webauthn.RegistrationOptions) error {
			_, err := h.rp.BeginRegistration(ctx, f, c, hs, s, o)
			return err
		}
		second := func(f store.FlowStore, c webauthn.CredentialStore, hs webauthn.HandleStore, s string, o webauthn.SecondFactorOptions) error {
			_, err := h.rp.BeginSecondFactor(ctx, f, c, hs, s, o)
			return err
		}
		sign := func(f store.FlowStore, o webauthn.PasskeyOptions) error {
			_, err := h.rp.BeginPasskey(ctx, f, o)
			return err
		}
		for what, err := range map[string]error{
			"registration, Put":           register(noPut, creds, h.creds, alice, passkey),
			"registration, Ensure":        register(h.flows, creds, noHandle, alice, passkey),
			"registration, List":          register(h.flows, noList, h.creds, alice, passkey),
			"registration, store fault":   register(h.flows, fault, h.creds, alice, passkey),
			"registration, handle fault":  register(h.flows, creds, badHandle, alice, passkey),
			"registration, no subject":    register(h.flows, creds, h.creds, webauthn.Subject{Name: "x"}, passkey),
			"registration, no name":       register(h.flows, creds, h.creds, webauthn.Subject{ID: "x"}, passkey),
			"registration, no purpose":    register(h.flows, creds, h.creds, alice, webauthn.RegistrationOptions{Kind: webauthn.Passkey}),
			"registration, no kind":       register(h.flows, creds, h.creds, alice, webauthn.RegistrationOptions{Purpose: purpose}),
			"registration, conditional":   register(h.flows, creds, h.creds, alice, webauthn.RegistrationOptions{Purpose: purpose, Kind: webauthn.SecurityKey, Conditional: true}),
			"passkey, Put":                sign(noPut, signIn),
			"passkey, no purpose":         sign(h.flows, webauthn.PasskeyOptions{}),
			"second factor, Put":          second(noPut, creds, h.creds, alice.ID, stepUp),
			"second factor, Ensure":       second(h.flows, creds, noHandle, alice.ID, stepUp),
			"second factor, List":         second(h.flows, noList, h.creds, alice.ID, stepUp),
			"second factor, store fault":  second(h.flows, fault, h.creds, alice.ID, stepUp),
			"second factor, handle fault": second(h.flows, creds, badHandle, alice.ID, stepUp),
			"second factor, no subject":   second(h.flows, creds, h.creds, "", stepUp),
			"second factor, no purpose":   second(h.flows, creds, h.creds, alice.ID, webauthn.SecondFactorOptions{}),
		} {
			if err == nil || isAnySentinel(err) {
				t.Errorf("%s: err = %v, want an error that matches no sentinel", what, err)
			}
		}
		h.log.requireEvents(t)
	})
}

// CWE-532: whoever reads the log learns no value a ceremony runs on.
func TestAudit_NoCredentialMaterial(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, r *trial, got []audit.Event) {
		t.Helper()
		if len(got) == 0 {
			t.Fatal("no event to look at")
		}
		var options struct {
			Challenge protocol.URLEncodedBase64 `json:"challenge"`
		}
		if r.begun.Options != nil {
			if err := json.Unmarshal(r.begun.Options, &options); err != nil {
				t.Fatal(err)
			}
		}
		secrets := map[string][]byte{
			"credential id": r.a.CredentialID(), "user handle": r.h.handleOf(t, alice),
			"flow id": []byte(r.begun.FlowID), "challenge": options.Challenge,
		}
		for _, c := range r.h.list(t, alice) {
			secrets["public key"] = c.PublicKey
		}
		text := fmt.Sprintf("%+v", got)
		for what, secret := range secrets {
			if len(secret) == 0 {
				continue
			}
			for form, s := range map[string]string{
				"raw": string(secret), "decimal": decimal(secret), "hex": hex.EncodeToString(secret),
				"base64": base64.RawStdEncoding.EncodeToString(secret), "base64url": base64.RawURLEncoding.EncodeToString(secret),
			} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
					t.Errorf("the events hold the %s, %s: %s", what, form, text)
				}
			}
		}
	}
	for _, kind := range allKinds {
		t.Run(name(kind)+"/accepted", func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, nil)
			if err := r.run(t); err != nil {
				t.Fatal(err)
			}
			check(t, r, r.h.log.all())
		})
	}
	for _, kind := range assertions {
		t.Run(name(kind)+"/clone", func(t *testing.T) {
			t.Parallel()
			r := regressing(t, kind)
			requireOnly(t, r.run(t), webauthn.ErrCloneSuspected)
			check(t, r, r.h.log.all())
		})
	}
	eachRefusal(t, nil, func(t *testing.T, r *trial, _ refusal, _ error, _ audit.WebAuthnRefused) {
		t.Helper()
		check(t, r, r.h.log.all())
	})
}

// decimal is b as %+v prints a byte slice, without its brackets.
func decimal(b []byte) string { return strings.Trim(fmt.Sprintf("%v", b), "[]") }

// broken makes every Log of h fail. Its error wraps a sentinel, which must not
// reach the caller: a sink's words are no verdict.
func broken(h *harness) {
	h.log.mu.Lock()
	defer h.log.mu.Unlock()
	h.log.err = fmt.Errorf("sink: %w", webauthn.ErrUnknownCredential)
}

// brokenForRefusals is broken for the event of a refusal alone: a row that first
// has to succeed can.
func brokenForRefusals(h *harness) {
	broken(h)
	h.log.refusalsOnly = true
}

func requireNotRecorded(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, audit.ErrNotRecorded) || isSentinel(err) || errors.Is(err, store.ErrDuplicate) || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v, want audit.ErrNotRecorded and no other sentinel", err)
	}
}

// A grant whose event is lost is not handed out (CWE-778).
func TestLog_FailureHandsOutNoGrant(t *testing.T) {
	t.Parallel()
	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		r := newTrial(t, webauthn.KindRegistration, nil)
		broken(r.h)
		r.creds = insertOverride{r.creds, func(webauthn.Credential) error {
			t.Error("Insert was called although the event was not recorded")
			return nil
		}}
		requireNotRecorded(t, r.run(t)) // the trial checks that the value is zero
		if n := len(r.h.list(t, alice)); n != 0 {
			t.Errorf("the store holds %d credentials, want 0", n)
		}
	})
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, &webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, CounterStep: 1})
			broken(r.h)
			requireNotRecorded(t, r.run(t))
			if c := r.h.only(t, alice); c.SignCount != 1 {
				t.Errorf("the stored counter is %d, want the asserted 1", c.SignCount)
			}
			r.requireSpent(t)
		})
	}
}

// Removal of access stands when its event is lost, and the owner can still be
// told (CWE-778).
func TestLog_FailureKeepsRemoval(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := regressing(t, kind)
			broken(r.h)
			for _, isNew := range []bool{true, false} {
				err := r.run(t)
				requireCloneSuspected(t, err, alice, r.a.CredentialID(), isNew)
				if !errors.Is(err, audit.ErrNotRecorded) {
					t.Errorf("New %v: err = %v, want it to match audit.ErrNotRecorded too", isNew, err)
				}
				if r.h.only(t, alice).CloneSuspectedAt.IsZero() {
					t.Errorf("New %v: the mark is not in the store", isNew)
				}
			}
		})
	}
}

// An outage of the sink changes no answer: a refusal keeps its one sentinel.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	eachRefusal(t, brokenForRefusals, func(t *testing.T, _ *trial, row refusal, err error, _ audit.WebAuthnRefused) {
		t.Helper()
		requireOnly(t, err, row.sentinel)
		if !errors.Is(err, audit.ErrNotRecorded) {
			t.Errorf("err = %v, want it to match audit.ErrNotRecorded too", err)
		}
	})
	t.Run("registration/used", func(t *testing.T) {
		t.Parallel()
		r := duplicate(t, bob)
		brokenForRefusals(r.h)
		if err := r.run(t); !errors.Is(err, store.ErrDuplicate) || !errors.Is(err, audit.ErrNotRecorded) || isSentinel(err) {
			t.Fatalf("err = %v, want store.ErrDuplicate and audit.ErrNotRecorded alone", err)
		}
	})
}

// requestKey is the key of a value a middleware puts on the request's context.
type requestKey struct{}

// A caller who disconnects after a guess cannot erase the event of the guess.
func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		start func(t *testing.T) *trial
		wrap  func(r *trial, cancel func())
		want  audit.Kind
	}{
		{"refusal", func(t *testing.T) *trial { t.Helper(); return newTrial(t, webauthn.KindSecondFactor, nil) }, func(r *trial, cancel func()) {
			r.creds = &recordOverride{CredentialStore: r.creds, record: func(webauthn.AssertionUpdate) (bool, error) {
				cancel()
				return false, nil
			}}
		}, audit.KindWebAuthnRefused},
		{"clone mark", func(t *testing.T) *trial { t.Helper(); return regressing(t, webauthn.KindSecondFactor) }, func(r *trial, cancel func()) {
			r.creds = markThen{r.creds, cancel}
		}, audit.KindPasskeyCloneSuspected},
		{"success", func(t *testing.T) *trial { t.Helper(); return newTrial(t, webauthn.KindSecondFactor, nil) }, func(r *trial, cancel func()) {
			inner := r.creds
			r.creds = &recordOverride{CredentialStore: inner, record: func(u webauthn.AssertionUpdate) (bool, error) {
				defer cancel()
				return inner.RecordAssertion(context.Background(), u)
			}}
		}, audit.KindSecondFactorVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := tc.start(t)
			r.begin(t)
			r.answer(t)
			r.h.log.reset()
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), requestKey{}, "request-7"))
			defer cancel()
			tc.wrap(r, cancel)
			_, _ = r.h.rp.FinishSecondFactor(ctx, r.flows, r.creds, r.expect, r.response) //nolint:errcheck // the event is what is tested
			if ctx.Err() == nil {
				t.Fatal("the request was not canceled")
			}
			if got := r.h.log.all(); len(got) != 1 || got[0].Kind() != tc.want {
				t.Fatalf("events = %+v, want one %s", got, tc.want)
			}
			if err := r.h.log.ctx.Err(); err != nil {
				t.Errorf("the logger got a context that is done: %v", err)
			}
			if r.h.log.ctx.Value(requestKey{}) != "request-7" {
				t.Error("the logger got a context without the request's values")
			}
		})
	}
}

// markThen is a CredentialStore that calls then after a mark.
type markThen struct {
	webauthn.CredentialStore
	then func()
}

func (s markThen) MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error {
	defer s.then()
	return s.CredentialStore.MarkCloneSuspected(ctx, subject, id, at)
}
