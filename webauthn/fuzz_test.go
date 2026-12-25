package webauthn_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// fuzzRig is one relying party with fresh memory stores and one authenticator.
// Every fuzz iteration builds its own rig and begins its own flow, so a
// response the fuzzer finds is answering a challenge it never saw.
type fuzzRig struct {
	rp    *webauthn.RP
	flows store.FlowStore
	store *webauthntest.MemoryStore
	auth  *webauthntest.Authenticator
}

func newFuzzRig(tb testing.TB, a *webauthntest.Authenticator) *fuzzRig {
	tb.Helper()
	rp, err := webauthn.New(webauthn.Config{RPID: rpID, RPName: "Example", Origins: []string{origin}, Audit: audit.Discard()})
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return &fuzzRig{rp: rp, flows: flowtest.NewMemoryStore(), store: webauthntest.NewMemoryStore(), auth: a}
}

func fuzzAuthenticator(tb testing.TB) *webauthntest.Authenticator {
	tb.Helper()
	a, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true})
	if err != nil {
		tb.Fatalf("NewAuthenticator: %v", err)
	}
	return a
}

// beginRegistration begins a passkey registration for alice and returns the
// flow with the authenticator's response to it.
func (r *fuzzRig) beginRegistration(tb testing.TB) (webauthn.Begun, []byte) {
	tb.Helper()
	b, err := r.rp.BeginRegistration(tb.Context(), r.flows, r.store, r.store, alice, passkey)
	if err != nil {
		tb.Fatalf("BeginRegistration: %v", err)
	}
	resp, err := r.auth.Register(b.Options, origin)
	if err != nil {
		tb.Fatalf("Register: %v", err)
	}
	return b, resp
}

// enroll registers the authenticator's passkey for alice.
func (r *fuzzRig) enroll(tb testing.TB) {
	tb.Helper()
	b, resp := r.beginRegistration(tb)
	if _, err := r.rp.FinishRegistration(tb.Context(), r.flows, r.store, expectFor(alice, b), resp); err != nil {
		tb.Fatalf("FinishRegistration: %v", err)
	}
}

// validAssertion enrolls, begins a sign-in and returns the authenticator's
// response to it.
func (r *fuzzRig) validAssertion(tb testing.TB) []byte {
	tb.Helper()
	r.enroll(tb)
	b, err := r.rp.BeginPasskey(tb.Context(), r.flows, signIn)
	if err != nil {
		tb.Fatalf("BeginPasskey: %v", err)
	}
	resp, err := r.auth.Assert(b.Options, origin)
	if err != nil {
		tb.Fatalf("Assert: %v", err)
	}
	return resp
}

// addSeeds adds the corpus every target starts from: a valid response to
// another flow, empty and null JSON, a truncated response and a response one
// byte over the size limit.
func addSeeds(f *testing.F, valid []byte) {
	f.Helper()
	f.Add(valid)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add(valid[:len(valid)/2])
	f.Add(bytes.Repeat([]byte(" "), 64<<10+1))
}

// requireRefusal fails unless err is a refusal the contract allows: exactly one
// of the three sentinels, or store.ErrDuplicate alone. A nil error would mean
// the input answered a challenge it never saw.
func requireRefusal(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a response to a flow it never saw was accepted")
	}
	n := 0
	for _, s := range []error{webauthn.ErrInvalidCredentials, webauthn.ErrUnknownCredential,
		webauthn.ErrCloneSuspected, store.ErrDuplicate} {
		if errors.Is(err, s) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("err = %v matches %d sentinels, want exactly 1", err, n)
	}
}

func FuzzFinishRegistration(f *testing.F) {
	a := fuzzAuthenticator(f)
	b, valid := newFuzzRig(f, a).beginRegistration(f)
	addSeeds(f, valid)
	rs256, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{Algorithm: -257, UserVerified: true, Discoverable: true})
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		a      *webauthntest.Authenticator
		tamper webauthntest.Tamper
	}{
		{a, attestation("packed", map[string]any{"alg": -7, "sig": []byte{1, 2, 3}})},
		{a, attestation("tpm", map[string]any{"ver": "2.0", "x5c": []any{[]byte{0x30, 0}}})},
		{rs256, nil},
	} {
		resp, err := seed.a.Register(b.Options, origin, seed.tamper)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(resp)
	}
	f.Fuzz(func(t *testing.T, response []byte) {
		r := newFuzzRig(t, a)
		b, _ := r.beginRegistration(t)
		_, err := r.rp.FinishRegistration(t.Context(), r.flows, r.store, expectFor(alice, b), response)
		requireRefusal(t, err)
	})
}

func FuzzFinishPasskey(f *testing.F) {
	a := fuzzAuthenticator(f)
	addSeeds(f, newFuzzRig(f, a).validAssertion(f))
	f.Fuzz(func(t *testing.T, response []byte) {
		r := newFuzzRig(t, a)
		r.enroll(t)
		b, err := r.rp.BeginPasskey(t.Context(), r.flows, signIn)
		if err != nil {
			t.Fatalf("BeginPasskey: %v", err)
		}
		_, err = r.rp.FinishPasskey(t.Context(), r.flows, r.store, r.store, signInExpect(b), response)
		requireRefusal(t, err)
	})
}

func FuzzFinishSecondFactor(f *testing.F) {
	a := fuzzAuthenticator(f)
	addSeeds(f, newFuzzRig(f, a).validAssertion(f))
	f.Fuzz(func(t *testing.T, response []byte) {
		r := newFuzzRig(t, a)
		r.enroll(t)
		b, err := r.rp.BeginSecondFactor(t.Context(), r.flows, r.store, r.store, alice.ID, stepUp)
		if err != nil {
			t.Fatalf("BeginSecondFactor: %v", err)
		}
		_, err = r.rp.FinishSecondFactor(t.Context(), r.flows, r.store, stepUpExpect(alice, b), response)
		requireRefusal(t, err)
	})
}

// fixedHandle is a user handle that stays the same between a seed and the run that
// replays it.
var fixedHandle = bytes.Repeat([]byte{0x42}, 64)

// memberStrings returns the three members a signature covers, as spelled.
func memberStrings(tb testing.TB, response []byte) [3]string {
	tb.Helper()
	var r struct {
		Response struct {
			ClientDataJSON    string `json:"clientDataJSON"`
			AuthenticatorData string `json:"authenticatorData"`
			Signature         string `json:"signature"`
		} `json:"response"`
	}
	if err := json.Unmarshal(response, &r); err != nil {
		tb.Fatalf("an accepted response does not decode: %v", err)
	}
	return [3]string{r.Response.ClientDataJSON, r.Response.AuthenticatorData, r.Response.Signature}
}

// The other targets answer a challenge they never saw, so they stop at it. Here the
// seed answers the challenge of the flow, and what grows from it reaches the lookup,
// the signature and the counter. The attack is malleability: a second message that
// passes for the one the authenticator signed.
func FuzzFinish_KnownChallenge(f *testing.F) {
	challenge := bytes.Repeat([]byte{0x24}, 32)
	// Ed25519, whose signature has one form.
	a, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{
		Algorithm: -8, UserVerified: true, Discoverable: true, CounterStep: 1,
	})
	if err != nil {
		f.Fatal(err)
	}
	enrolled := newFuzzRig(f, a)
	if _, err = enrolled.store.Ensure(f.Context(), alice.ID, fixedHandle); err != nil {
		f.Fatal(err)
	}
	enrolled.enroll(f)
	list, err := enrolled.store.List(f.Context(), alice.ID, rpID)
	if err != nil || len(list) != 1 {
		f.Fatalf("List = %d credentials, %v", len(list), err)
	}
	credential := list[0]
	valid, err := a.Assert(fmt.Appendf(nil, `{"challenge":%q,"rpId":%q}`, base64.RawURLEncoding.EncodeToString(challenge), rpID), origin)
	if err != nil {
		f.Fatal(err)
	}
	var top, inner map[string]json.RawMessage
	if err = errors.Join(json.Unmarshal(valid, &top), json.Unmarshal(top["response"], &inner)); err != nil {
		f.Fatal(err)
	}
	rebuilt := func(member string, value json.RawMessage) []byte {
		edited := maps.Clone(inner)
		if edited[member] = value; value == nil {
			delete(edited, member)
		}
		response, encodeErr := json.Marshal(edited)
		if encodeErr != nil {
			f.Fatal(encodeErr)
		}
		whole := maps.Clone(top)
		whole["response"] = response
		out, encodeErr := json.Marshal(whole)
		if encodeErr != nil {
			f.Fatal(encodeErr)
		}
		return out
	}
	seeds := make([][]byte, 0, 2+len(inner))
	seeds = append(seeds, valid, rebuilt("userHandle", nil))
	for member, value := range inner {
		seeds = append(seeds, rebuilt(member, slices.Concat(value[:len(value)-3], []byte(`"`))))
	}
	for _, seed := range seeds {
		f.Add(seed, false)
		f.Add(seed, true)
	}
	signed := memberStrings(f, valid)

	f.Fuzz(func(t *testing.T, response []byte, second bool) {
		r := newFuzzRig(t, a)
		if _, err := r.store.Ensure(t.Context(), alice.ID, fixedHandle); err != nil {
			t.Fatal(err)
		}
		if err := r.store.Insert(t.Context(), credential); err != nil {
			t.Fatal(err)
		}
		flows := fixedChallenge{r.flows, challenge}
		var (
			begun webauthn.Begun
			v     webauthn.Verified
			err   error
		)
		if second {
			if begun, err = r.rp.BeginSecondFactor(t.Context(), flows, r.store, r.store, alice.ID, stepUp); err != nil {
				t.Fatal(err)
			}
			v, err = r.rp.FinishSecondFactor(t.Context(), flows, r.store, stepUpExpect(alice, begun), response)
		} else {
			if begun, err = r.rp.BeginPasskey(t.Context(), flows, signIn); err != nil {
				t.Fatal(err)
			}
			v, err = r.rp.FinishPasskey(t.Context(), flows, r.store, r.store, signInExpect(begun), response)
		}
		stored, listErr := r.store.List(t.Context(), alice.ID, rpID)
		if listErr != nil || len(stored) != 1 {
			t.Fatalf("List = %d credentials, %v", len(stored), listErr)
		}
		if err != nil {
			if bytes.Equal(response, valid) {
				t.Fatalf("the response the authenticator signed was refused: %v", err)
			}
			requireRefusal(t, err)
			after := stored[0]
			after.CloneSuspectedAt = credential.CloneSuspectedAt
			if !reflect.DeepEqual(after, credential) || !reflect.DeepEqual(v, webauthn.Verified{}) {
				t.Fatalf("a refused response left %+v and returned %+v", stored[0], v)
			}
			return
		}
		if got := memberStrings(t, response); got != signed {
			t.Fatalf("accepted %q, the authenticator signed %q", got, signed)
		}
		if v.Subject != alice.ID || stored[0].SignCount != 1 {
			t.Fatalf("Subject %q, stored counter %d; want %q, 1", v.Subject, stored[0].SignCount, alice.ID)
		}
	})
}

// Every value a genuine authenticator or a faulty store can bring, signed: what the
// ceremony decides after the signature. None of its rules may be left by any
// combination of them.
func FuzzFinish_SignedAssertion(f *testing.F) {
	a := fuzzAuthenticator(f)
	//    flags, counter, handle, stored counter, BE, version, UV, confirmation, marked, trust, second
	f.Add(byte(0x05), uint32(0), byte(0), uint32(0), false, uint16(2), true, byte(1), false, false, false)
	f.Add(byte(0x1d), uint32(5), byte(0), uint32(9), true, uint16(2), true, byte(1), false, false, false)
	f.Add(byte(0x05), uint32(5), byte(0), uint32(9), false, uint16(2), false, byte(1), false, true, true)
	f.Add(byte(0x0d), uint32(5), byte(1), uint32(9), false, uint16(1), false, byte(2), false, true, true)
	f.Add(byte(0x05), uint32(10), byte(2), uint32(9), false, uint16(2), true, byte(2), true, false, true)
	f.Add(byte(0x15), uint32(1), byte(0), uint32(0), false, uint16(3), true, byte(0), false, false, false)
	f.Add(byte(0x05), uint32(1), byte(0), uint32(0), false, uint16(2), false, byte(1), false, true, true)
	f.Add(byte(0x1d), uint32(11), byte(0), uint32(10), false, uint16(1), true, byte(1), false, false, false)
	f.Add(byte(0x0d), uint32(11), byte(1), uint32(10), true, uint16(1), true, byte(1), false, true, true)
	f.Fuzz(func(t *testing.T, flags byte, counter uint32, handle byte, storedCounter uint32, be bool, version uint16, uv bool, confirmation byte, marked, trust, second bool) {
		log := &events{}
		r := newFuzzRig(t, a)
		rp, err := webauthn.New(webauthn.Config{RPID: rpID, RPName: "Example", Origins: []string{origin}, Audit: log})
		if err != nil {
			t.Fatal(err)
		}
		r.rp = rp
		r.enroll(t)
		list, err := r.store.List(t.Context(), alice.ID, rpID)
		if err != nil || len(list) != 1 {
			t.Fatalf("List = %d credentials, %v", len(list), err)
		}
		before := list[0]
		before.SignCount, before.BackupEligible, before.UVInitialized = storedCounter, be, uv
		if marked {
			before.CloneSuspectedAt = before.CreatedAt
		}
		replace := func(c webauthn.Credential) {
			r.store.Delete(alice.ID, c.ID)
			if insertErr := r.store.Insert(t.Context(), c); insertErr != nil {
				t.Fatal(insertErr)
			}
		}
		replace(before)
		opts := stepUp
		opts.TrustUserVerification = trust
		var begun webauthn.Begun
		if second {
			begun, err = rp.BeginSecondFactor(t.Context(), r.flows, r.store, r.store, alice.ID, opts)
		} else {
			begun, err = rp.BeginPasskey(t.Context(), r.flows, signIn)
		}
		if err != nil {
			t.Fatal(err)
		}
		before.Version, before.Confirmation = version, webauthn.Confirmation(confirmation)
		replace(before)
		a.SetSignCount(counter)
		response, err := a.Assert(begun.Options, origin, func(c *webauthntest.Ceremony) {
			c.Flags = flags
			switch handle % 3 {
			case 1:
				c.UserHandle = nil
			case 2:
				c.UserHandle = fixedHandle
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		log.reset()
		var v webauthn.Verified
		if second {
			v, err = rp.FinishSecondFactor(t.Context(), r.flows, r.store, stepUpExpect(alice, begun), response)
		} else {
			v, err = rp.FinishPasskey(t.Context(), r.flows, r.store, r.store, signInExpect(begun), response)
		}
		if list, listErr := r.store.List(t.Context(), alice.ID, rpID); listErr != nil || len(list) != 1 {
			t.Fatalf("List = %d credentials, %v", len(list), listErr)
		} else {
			after := list[0]
			switch {
			case after.SignCount < before.SignCount:
				t.Errorf("the stored counter fell from %d to %d", before.SignCount, after.SignCount)
			case marked && after.CloneSuspectedAt.IsZero():
				t.Error("the clone mark was cleared")
			case before.UVInitialized && !after.UVInitialized:
				t.Error("UVInitialized fell")
			case after.UVInitialized && !before.UVInitialized && (!trust || !second || flags&0x04 == 0 || before.Confirmation != webauthn.Confirmed || err != nil):
				t.Error("UVInitialized rose without another factor, user verification and a confirmed credential")
			case after.Confirmation != before.Confirmation:
				t.Errorf("Confirmation changed from %d to %d", before.Confirmation, after.Confirmation)
			case !after.CloneSuspectedAt.IsZero() && !marked && before.BackupEligible && before.Version != webauthn.ImportedVersion:
				t.Error("a synced credential was marked")
			case before.Version == webauthn.ImportedVersion && storedCounter != 0 && flags&0x08 != 0 &&
				(after.Version != before.Version || after.BackupEligible != before.BackupEligible || after.BackupState != before.BackupState):
				t.Errorf("an imported credential with a counter was adopted by an assertion that claims backup eligibility: %+v", after)
			}
		}
		if n := len(log.all()); n != 1 {
			t.Errorf("%d events, want 1: %+v", n, log.all())
		}
		// Nothing is refused without cause either.
		imported := version == webauthn.ImportedVersion
		sound := !marked && (confirmation == 1 || confirmation == 2) && (imported || version == webauthn.CurrentVersion) &&
			flags&^0x1d == 0 && flags&0x01 != 0 && flags&0x18 != 0x10 && (imported || (flags&0x08 != 0) == be) &&
			(second && handle%3 != 2 || !second && handle%3 == 0 && flags&0x04 != 0) &&
			(storedCounter == 0 || counter > storedCounter || be && !imported)
		if sound && err != nil {
			t.Errorf("refused flags %#x, counter %d on %+v: %v", flags, counter, before, err)
		}
		if err != nil {
			requireRefusal(t, err)
			if !reflect.DeepEqual(v, webauthn.Verified{}) {
				t.Errorf("Verified %+v beside the error %v", v, err)
			}
			return
		}
		known := before.Confirmation == webauthn.Confirmed || before.Confirmation == webauthn.Unconfirmed
		if marked || !known || version == 0 || version > webauthn.CurrentVersion || flags&0x01 == 0 || flags&0x18 == 0x10 || !second && flags&0x04 == 0 {
			t.Errorf("accepted flags %#x on %+v", flags, before)
		}
		if mfa := slices.Contains(v.Methods, amr.MFA); mfa != (flags&0x04 != 0 && before.UVInitialized) {
			t.Errorf("Methods = %v with flags %#x and UVInitialized %v", v.Methods, flags, before.UVInitialized)
		}
	})
}
