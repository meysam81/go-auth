package webauthn_test

import (
	"encoding/json"
	"math/big"
	"reflect"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

func attestation(format string, statement any) webauthntest.Tamper {
	return func(c *webauthntest.Ceremony) { c.AttestationFormat, c.AttestationStatement = format, statement }
}

// rsaKey is an RS256 COSE_Key whose modulus is an odd number of the given size.
// It is no product of two primes that anybody knows: nothing can sign for it, and
// generating a real key of 8192 bits takes seconds.
func rsaKey(t *testing.T, bits int) []byte {
	t.Helper()
	n := new(big.Int).SetBit(big.NewInt(1), bits-1, 1)
	key, err := webauthncbor.Marshal(webauthncose.RSAPublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.RSAKey), Algorithm: int64(webauthncose.AlgRS256)},
		Modulus:       n.Bytes(),
		Exponent:      []byte{1, 0, 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func withKey(key []byte) webauthntest.Tamper {
	return func(c *webauthntest.Ceremony) { c.PublicKey = key }
}

// requireRegistrationRefused fails unless err is a refusal for reason that stored
// nothing and spent the flow.
func requireRegistrationRefused(t *testing.T, r *trial, err error, reason audit.Reason) {
	t.Helper()
	r.h.requireRefused(t, err, alice)
	requireOnly(t, err, webauthn.ErrInvalidCredentials)
	r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: purpose, Subject: alice.ID, Reason: reason})
	r.requireSpent(t)
}

// WebAuthn Level 3 sections 5.1.3 and 7.1. The package asks for no attestation, so
// a client that sends one is not a browser, and its certificates are not parsed.
func TestRegister_AttestationFormatRefused(t *testing.T) {
	t.Parallel()
	sig := []byte{1, 2, 3}
	none := map[string]any{}
	statement := map[string]any{"alg": -7, "sig": sig}
	self := func(aaguid [16]byte) *webauthntest.AuthenticatorConfig {
		return &webauthntest.AuthenticatorConfig{UserVerified: true, Discoverable: true, AAGUID: aaguid}
	}
	zero := self([16]byte{})
	for _, tc := range []struct {
		name      string
		cfg       *webauthntest.AuthenticatorConfig
		format    string
		statement any
	}{
		{"packed with a certificate", zero, "packed", map[string]any{"alg": -7, "sig": sig, "x5c": []any{sig}}},
		{"packed with an empty x5c", zero, "packed", map[string]any{"alg": -7, "sig": sig, "x5c": []any{}}},
		{"packed with a null x5c", zero, "packed", map[string]any{"alg": -7, "sig": sig, "x5c": nil}},
		{"packed self, AAGUID with its first byte set", self([16]byte{0: 1}), "packed", statement},
		{"packed self, AAGUID with its last byte set", self([16]byte{15: 1}), "packed", statement},
		{"tpm", zero, "tpm", statement},
		{"android-key", zero, "android-key", statement},
		{"android-safetynet", zero, "android-safetynet", statement},
		{"apple", zero, "apple", none},
		{"fido-u2f", zero, "fido-u2f", statement},
		{"compound, empty", zero, "compound", []any{}},
		{"compound of a none", zero, "compound", []any{map[string]any{"fmt": "none", "attStmt": none}}},
		{"unknown format", zero, "made-up", none},
		{"empty format", zero, "", none},
		{"none with a capital", zero, "None", none},
		{"none with a space", zero, "none ", none},
		{"none with a statement", zero, "none", statement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, tc.cfg)
			requireRegistrationRefused(t, r, r.run(t, attestation(tc.format, tc.statement)), audit.ReasonInput)
		})
	}
}

// Self attestation with no AAGUID is what a client passes through unchanged when
// asked for none. It is taken for none: nothing in the statement is believed, so
// nothing in it is verified.
func TestRegister_ZeroAAGUIDSelfAttestationNotVerified(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]map[string]any{
		"garbage signature":              {"alg": -7, "sig": []byte{1, 2, 3}},
		"algorithm of another key":       {"alg": -257, "sig": []byte{1, 2, 3}},
		"no statement to speak of":       {},
		"members nobody has defined yet": {"alg": "x", "ver": 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, nil)
			if err := r.run(t, attestation("packed", statement)); err != nil {
				t.Fatal(err)
			}
			got := r.h.only(t, alice)
			r.h.creds.Delete(alice.ID, got.ID)
			if err := r.run(t); err != nil {
				t.Fatal(err)
			}
			if want := r.h.only(t, alice); !reflect.DeepEqual(got, want) {
				t.Errorf("stored %+v, want what the attestation none gives, %+v", got, want)
			}
		})
	}
}

// CWE-326.
func TestRegister_WeakRSAKeyRefused(t *testing.T) {
	t.Parallel()
	for bits, ok := range map[int]bool{1024: false, 2047: false, 2048: true} {
		r := newTrial(t, webauthn.KindRegistration, &webauthntest.AuthenticatorConfig{Algorithm: -257, RSABits: bits, UserVerified: true})
		err := r.run(t)
		if !ok {
			requireRegistrationRefused(t, r, err, audit.ReasonInput)
			continue
		}
		if err != nil {
			t.Errorf("%d bits: %v", bits, err)
		}
	}

	// A credential stored before the rule still signs in.
	for _, kind := range assertions {
		r := newTrial(t, kind, nil)
		weak := newAuthenticator(t, webauthntest.AuthenticatorConfig{Algorithm: -257, RSABits: 1024, UserVerified: true, Discoverable: true})
		// The key is taken from a registration the package refuses.
		var key []byte
		b := r.h.begin(t, bob, passkey)
		respond(t, weak, b, func(c *webauthntest.Ceremony) { key = c.PublicKey })
		r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.ID, c.PublicKey, c.Algorithm = weak.CredentialID(), key, -257 })
		r.a = weak
		handle := r.h.handleOf(t, alice)
		if err := r.run(t, func(c *webauthntest.Ceremony) { c.UserHandle = handle }); err != nil {
			t.Errorf("%s with a stored key of 1024 bits: %v", name(kind), err)
		}
	}
}

// CWE-400: whoever registers a key chooses what every later verification costs the
// server, and pays nothing for it.
func TestRegister_OversizedRSAKeyRefused(t *testing.T) {
	t.Parallel()
	// The copy of the authenticator data beside the attestation object is one a
	// client may leave out. With it the largest key is over 64 KiB, and the row
	// would show nothing about the key.
	slim := func(t *testing.T, resp []byte) []byte {
		t.Helper()
		out := editResponse(t, resp, func(m map[string]json.RawMessage) { delete(m, "authenticatorData") })
		if len(out) > 64<<10 {
			t.Fatalf("the response has %d bytes: it would be refused for its length", len(out))
		}
		return out
	}
	badChallenge := func(c *webauthntest.Ceremony) { c.Challenge = "AAAA" }
	for _, tc := range []struct {
		name    string
		bits    int
		tampers []webauthntest.Tamper
		reason  audit.Reason // "" is accepted
	}{
		{"8192 bits", 8192, nil, ""},
		{"8193 bits", 8193, nil, audit.ReasonInput},
		{"360000 bits", 360000, nil, audit.ReasonInput},
		// Which refusal comes first shows that the key is judged before
		// go-webauthn verifies anything.
		{"8192 bits and a wrong challenge", 8192, []webauthntest.Tamper{badChallenge}, audit.ReasonClaims},
		{"8193 bits and a wrong challenge", 8193, []webauthntest.Tamper{badChallenge}, audit.ReasonInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, webauthn.KindRegistration, nil)
			r.begin(t)
			r.answer(t, append(tc.tampers, withKey(rsaKey(t, tc.bits)))...)
			r.response = slim(t, r.response)
			err := r.finish(t)
			if tc.reason != "" {
				requireRegistrationRefused(t, r, err, tc.reason)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c := r.h.only(t, alice); c.Algorithm != -257 {
				t.Errorf("Algorithm = %d, want -257", c.Algorithm)
			}
		})
	}
}

// CWE-400, for a key that was stored before the bound: the refusal comes before
// the costly call. The assertion's signature never verifies against the stored
// key, so the reason tells whether that verification ran.
func TestAssert_OversizedRSAKeyRefusedBeforeVerification(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for bits, reason := range map[int]audit.Reason{
			8192: audit.ReasonSignature, 8193: audit.ReasonInput, 360000: audit.ReasonInput,
		} {
			t.Run(name(kind)+"/"+big.NewInt(int64(bits)).String(), func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				r.h.rewrite(t, alice, func(c *webauthn.Credential) { c.PublicKey, c.Algorithm = rsaKey(t, bits), -257 })
				err := r.run(t)
				r.h.requireSignInRefused(t, err, webauthn.ErrInvalidCredentials, alice)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: alice.ID, Reason: reason})
				r.requireSpent(t)
			})
		}
		t.Run(name(kind)+"/sibling", func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, nil)
			sibling := r.h.only(t, alice)
			sibling.ID, sibling.PublicKey, sibling.Algorithm = []byte{1, 2, 3}, rsaKey(t, 8193), -257
			if err := r.h.creds.Insert(t.Context(), sibling); err != nil {
				t.Fatal(err)
			}
			if err := r.run(t); err != nil {
				t.Errorf("an oversized key of another credential: %v", err)
			}
		})
	}
}

func TestRegister_RS256(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, &webauthntest.AuthenticatorConfig{Algorithm: -257, UserVerified: true, Discoverable: true})
			if c := r.h.only(t, alice); c.Algorithm != -257 {
				t.Fatalf("Algorithm = %d, want -257", c.Algorithm)
			}
			if err := r.run(t); err != nil {
				t.Fatal(err)
			}
			requireOnly(t, r.run(t, func(c *webauthntest.Ceremony) { c.CorruptSignature = true }), webauthn.ErrInvalidCredentials)
		})
	}
}
