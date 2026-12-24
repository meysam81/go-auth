package webauthn_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// finishPath drives one Finish end to end. prepare, when non-nil, enrolls a's
// credential for alice; answer begins a flow, has a answer it, and returns the
// response with a function that finishes that flow with any response.
type finishPath struct {
	name    string
	cfg     webauthntest.AuthenticatorConfig
	prepare func(t *testing.T, h *harness, a *webauthntest.Authenticator)
	answer  func(t *testing.T, h *harness, a *webauthntest.Authenticator) ([]byte, func([]byte) error)
}

var finishPaths = []finishPath{
	{
		name: "FinishRegistration",
		cfg:  webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true},
		answer: func(t *testing.T, h *harness, a *webauthntest.Authenticator) ([]byte, func([]byte) error) {
			b := h.begin(t, alice, passkey)
			return respond(t, a, b), func(r []byte) error {
				_, err := h.finish(t, expectFor(alice, b), r)
				return err
			}
		},
	},
	{
		name: "FinishPasskey",
		cfg:  webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true},
		prepare: func(t *testing.T, h *harness, a *webauthntest.Authenticator) {
			h.enrollWithoutKeyMaterial(t, a, passkey)
		},
		answer: func(t *testing.T, h *harness, a *webauthntest.Authenticator) ([]byte, func([]byte) error) {
			b := h.beginPasskey(t, signIn)
			return assertion(t, a, b), func(r []byte) error {
				_, err := h.finishPasskey(t, signInExpect(b), r)
				return err
			}
		},
	},
	{
		name: "FinishSecondFactor",
		cfg:  webauthntest.AuthenticatorConfig{UserVerified: true},
		prepare: func(t *testing.T, h *harness, a *webauthntest.Authenticator) {
			h.enrollWithoutKeyMaterial(t, a, securityKey)
		},
		answer: func(t *testing.T, h *harness, a *webauthntest.Authenticator) ([]byte, func([]byte) error) {
			b := h.beginSecondFactor(t, alice, stepUp)
			return assertion(t, a, b), func(r []byte) error {
				_, err := h.finishSecondFactor(t, stepUpExpect(alice, b), r)
				return err
			}
		},
	},
}

// keyMaterialOutputs are the two kinds of key material an authenticator
// reports.
var keyMaterialOutputs = []struct {
	name string
	set  func(*webauthntest.AuthenticatorConfig)
}{
	{"prf results", func(c *webauthntest.AuthenticatorConfig) { c.PRFResults = true }},
	{"hmac-secret output", func(c *webauthntest.AuthenticatorConfig) { c.HMACGetSecret = true }},
}

// editOutputs decodes resp's clientExtensionResults, lets edit change its
// members, and encodes the result.
func editOutputs(t *testing.T, resp []byte, edit func(map[string]json.RawMessage)) []byte {
	t.Helper()
	return editJSON(t, resp, func(top map[string]json.RawMessage) {
		outputs := map[string]json.RawMessage{}
		if err := json.Unmarshal(top["clientExtensionResults"], &outputs); err != nil {
			t.Fatalf("decode clientExtensionResults: %v", err)
		}
		edit(outputs)
		b, err := json.Marshal(outputs)
		if err != nil {
			t.Fatalf("encode clientExtensionResults: %v", err)
		}
		top["clientExtensionResults"] = b
	})
}

// withoutKeyMaterial deletes the prf, hmacCreateSecret and hmacGetSecret
// members from resp's clientExtensionResults, as the package documentation
// tells a client to before it posts a response.
func withoutKeyMaterial(t *testing.T, resp []byte) []byte {
	t.Helper()
	return editOutputs(t, resp, func(outputs map[string]json.RawMessage) {
		delete(outputs, "prf")
		delete(outputs, "hmacCreateSecret")
		delete(outputs, "hmacGetSecret")
	})
}

// enrollWithoutKeyMaterial registers a's credential for alice with opts,
// removing from the response the key material a reports.
func (h *harness) enrollWithoutKeyMaterial(t *testing.T, a *webauthntest.Authenticator, opts webauthn.RegistrationOptions) {
	t.Helper()
	b := h.begin(t, alice, opts)
	if _, err := h.finish(t, expectFor(alice, b), withoutKeyMaterial(t, respond(t, a, b))); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
}

// runKeyMaterialPaths runs every Finish with each kind of key material, and
// without any, against a relying party that configure, when non-nil, changes.
// A response carrying key material is ErrInvalidCredentials and changes no
// credential; its refusal consumes the flow, so the same response without the
// key material is refused too. A response without key material succeeds.
func runKeyMaterialPaths(t *testing.T, configure func(*webauthn.RP)) {
	t.Helper()
	setup := func(t *testing.T, p finishPath, cfg webauthntest.AuthenticatorConfig) (*harness, *webauthntest.Authenticator) {
		t.Helper()
		h := newHarness(t, nil)
		if configure != nil {
			configure(h.rp)
		}
		a := newAuthenticator(t, cfg)
		if p.prepare != nil {
			p.prepare(t, h, a)
		}
		return h, a
	}
	for _, p := range finishPaths {
		for _, out := range keyMaterialOutputs {
			t.Run(p.name+"/"+out.name, func(t *testing.T) {
				t.Parallel()
				cfg := p.cfg
				out.set(&cfg)
				h, a := setup(t, p, cfg)
				before := h.list(t, alice)
				resp, finish := p.answer(t, h, a)

				requireOnly(t, finish(resp), webauthn.ErrInvalidCredentials)
				requireOnly(t, finish(withoutKeyMaterial(t, resp)), webauthn.ErrInvalidCredentials)
				if after := h.list(t, alice); !reflect.DeepEqual(after, before) {
					t.Fatalf("a refused response changed alice's credentials:\n got %+v\nwant %+v", after, before)
				}
			})
		}
		t.Run(p.name+"/no key material", func(t *testing.T) {
			t.Parallel()
			h, a := setup(t, p, p.cfg)
			resp, finish := p.answer(t, h, a)
			if err := finish(resp); err != nil {
				t.Fatalf("a response without key material was refused: %v", err)
			}
		})
	}
}

// Under the package's own configuration, every Finish refuses a response
// carrying PRF results or hmac-secret output.
func TestFinish_KeyMaterialRefused(t *testing.T) {
	t.Parallel()
	runKeyMaterialPaths(t, nil)
}

// WebAuthn Level 3 advises a client that keeps PRF output for keys of its own
// to omit the prf results from a PublicKeyCredential it sends to a server, and
// notes that toJSON() includes them. This package makes that a rule: PRF
// results and hmac-secret output are key material the server must never
// receive. go-webauthn refuses them only as unsolicited outputs, and only
// under its default policy; under the policy that ignores unsolicited outputs
// the guard alone refuses them, so this test fails when the guard is removed
// from any Finish.
func TestFinish_PRFOutputRefusedEvenWhenPolicyIgnoresUnsolicitedOutput(t *testing.T) {
	t.Parallel()
	runKeyMaterialPaths(t, webauthn.IgnoreUnsolicitedOutputs)
}

// Every spelling of key material that encoding/json binds to the PRF results
// or the hmac-secret output, and every duplicate it merges or overwrites, is
// refused even under the policy that ignores unsolicited outputs; the members
// the guard passes are left to that policy, which accepts them.
func TestFinishPasskey_KeyMaterialUnderAnySpellingRefused(t *testing.T) {
	t.Parallel()
	for _, c := range webauthn.KeyMaterialCases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			webauthn.IgnoreUnsolicitedOutputs(h.rp)
			a := passkeyAuthenticator(t)
			h.enroll(t, a, alice)
			b := h.beginPasskey(t, signIn)
			resp, err := webauthn.WithExtensionResults(assertion(t, a, b), c.Member)
			if err != nil {
				t.Fatal(err)
			}

			_, err = h.finishPasskey(t, signInExpect(b), resp)
			if c.Refused {
				h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
				return
			}
			if err != nil {
				t.Fatalf("a response the guard passes was refused under the ignore policy: %v", err)
			}
		})
	}
}

// The package documentation tells a client to delete the prf,
// hmacCreateSecret and hmacGetSecret members before it posts a response, not
// only the key material in them: every Finish refuses a response holding any
// of them, even one that carries no key material, because no ceremony
// requests either extension and every Finish refuses output it did not
// request. This pins that instruction to the configuration New builds.
func TestFinish_PRFOrHMACMemberWithoutKeyMaterialRefused(t *testing.T) {
	t.Parallel()
	members := []string{
		`{"prf":{"enabled":true}}`,
		`{"prf":{"results":null}}`,
		`{"hmacCreateSecret":true}`,
		`{"hmacGetSecret":null}`,
	}
	for _, p := range finishPaths {
		for _, member := range members {
			t.Run(p.name+"/"+member, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, nil)
				a := newAuthenticator(t, p.cfg)
				if p.prepare != nil {
					p.prepare(t, h, a)
				}
				resp, finish := p.answer(t, h, a)
				var add map[string]json.RawMessage
				if err := json.Unmarshal([]byte(member), &add); err != nil {
					t.Fatal(err)
				}
				resp = editOutputs(t, resp, func(outputs map[string]json.RawMessage) {
					maps.Copy(outputs, add)
				})
				requireOnly(t, finish(resp), webauthn.ErrInvalidCredentials)
			})
		}
	}
}

// spliceMember returns resp with member spliced in as raw bytes, first when
// first is set and last otherwise, so a duplicate name survives: editJSON
// would collapse it.
func spliceMember(t *testing.T, resp []byte, member string, first bool) []byte {
	t.Helper()
	var out []byte
	if first {
		out = append([]byte("{"+member+","), bytes.TrimPrefix(resp, []byte("{"))...)
	} else {
		i := bytes.LastIndexByte(resp, '}')
		out = append(append(bytes.Clone(resp[:i]), ","+member...), resp[i:]...)
	}
	if !json.Valid(out) {
		t.Fatalf("spliced response is not JSON: %s", out)
	}
	return out
}

// go-webauthn keeps the last clientExtensionResults of a response, so an
// earlier copy would hide a prf or hmacGetSecret member from the
// unsolicited-output check. Every Finish refuses a response that repeats
// clientExtensionResults, under any spelling that binds to it.
func TestFinish_DuplicateClientExtensionResultsCannotHidePRFMember(t *testing.T) {
	t.Parallel()
	edits := []struct {
		name string
		edit func(*testing.T, []byte) []byte
	}{
		{"prf enabled first, original last", func(t *testing.T, r []byte) []byte {
			return spliceMember(t, r, `"clientExtensionResults":{"prf":{"enabled":true}}`, true)
		}},
		{"hmacGetSecret null first, original last", func(t *testing.T, r []byte) []byte {
			return spliceMember(t, r, `"clientExtensionResults":{"hmacGetSecret":null}`, true)
		}},
		{"capitalized name first", func(t *testing.T, r []byte) []byte {
			return spliceMember(t, r, `"ClientExtensionResults":{"prf":{"results":null}}`, true)
		}},
		{"prf first, null last", func(t *testing.T, r []byte) []byte {
			r = spliceMember(t, r, `"clientExtensionResults":{"prf":{"enabled":true}}`, true)
			return spliceMember(t, r, `"clientExtensionResults":null`, false)
		}},
	}
	for _, p := range finishPaths {
		for _, e := range edits {
			t.Run(p.name+"/"+e.name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, nil)
				a := newAuthenticator(t, p.cfg)
				if p.prepare != nil {
					p.prepare(t, h, a)
				}
				resp, finish := p.answer(t, h, a)
				requireOnly(t, finish(e.edit(t, resp)), webauthn.ErrInvalidCredentials)
			})
		}
	}
}

// A client that evaluated hmac-secret at create() also holds
// hmacCreateSecret, an output no ceremony requests. A registration response
// from which the client deleted what the package documentation tells it to
// delete is accepted; one that keeps hmacCreateSecret is refused.
func TestFinishRegistration_HMACCreateSecretMustBeDeleted(t *testing.T) {
	t.Parallel()
	withCreateSecret := func(t *testing.T, resp []byte) []byte {
		t.Helper()
		return editOutputs(t, resp, func(outputs map[string]json.RawMessage) {
			outputs["hmacCreateSecret"] = json.RawMessage(`true`)
		})
	}
	cases := []struct {
		name string
		post func(*testing.T, []byte) []byte
		want error
	}{
		{"deleted as instructed", func(t *testing.T, r []byte) []byte {
			return withoutKeyMaterial(t, withCreateSecret(t, r))
		}, nil},
		{"hmacCreateSecret kept", func(t *testing.T, r []byte) []byte {
			return withCreateSecret(t, withoutKeyMaterial(t, r))
		}, webauthn.ErrInvalidCredentials},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, nil)
			a := newAuthenticator(t, webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, PRFResults: true, HMACGetSecret: true})
			b := h.begin(t, alice, passkey)
			_, err := h.finish(t, expectFor(alice, b), c.post(t, respond(t, a, b)))
			if c.want == nil {
				if err != nil {
					t.Fatalf("a response posted as the documentation instructs was refused: %v", err)
				}
				return
			}
			requireOnly(t, err, c.want)
		})
	}
}

// requestingFlows rewrites every flow it hands out so its session claims the
// prf and hmac-secret extensions were requested, as a store an attacker can
// write would.
type requestingFlows struct{ store.FlowStore }

func (s requestingFlows) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	f, err := s.FlowStore.Take(ctx, id, kind, now)
	if err != nil {
		return f, err
	}
	var payload, session map[string]json.RawMessage
	err = json.Unmarshal(f.Payload, &payload)
	if err == nil {
		err = json.Unmarshal(payload["session"], &session)
	}
	if err != nil {
		return f, err
	}
	session["extensions"] = json.RawMessage(`{"requested":["credProps","prf","hmacGetSecret"]}`)
	if payload["session"], err = json.Marshal(session); err != nil {
		return f, err
	}
	f.Payload, err = json.Marshal(payload)
	return f, err
}

// No ceremony requests the prf or hmac-secret extension, so a flow whose
// session claims one was requested is a store fault: it must never let a prf
// member through go-webauthn's unsolicited-output check.
func TestFinish_StoreSuppliedRequestedExtensionsCannotAdmitPRFMember(t *testing.T) {
	t.Parallel()
	for _, p := range finishPaths {
		for _, prf := range []string{`{"enabled":true}`, `{"enabled":true,"results":{"first":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}`} {
			t.Run(p.name+"/"+prf, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t, nil)
				a := newAuthenticator(t, p.cfg)
				if p.prepare != nil {
					p.prepare(t, h, a)
				}
				h.flows.FlowStore = requestingFlows{h.flows.FlowStore}
				resp, finish := p.answer(t, h, a)
				resp = editOutputs(t, resp, func(outputs map[string]json.RawMessage) {
					outputs["prf"] = json.RawMessage(prf)
				})
				err := finish(resp)
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				if !strings.Contains(err.Error(), "store fault") {
					t.Fatalf("err = %v, want a store fault", err)
				}
			})
		}
	}
}
