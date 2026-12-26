package webauthn_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// smallOrderKeys are the encodings, sign bit clear, of the Ed25519 points whose
// order divides 8.
func smallOrderKeys() map[string][]byte {
	number := func(lowest, middle, highest byte) []byte {
		b := bytes.Repeat([]byte{middle}, 32)
		b[0], b[31] = lowest, highest
		return b
	}
	return map[string][]byte{
		"0, order 4":       number(0, 0, 0),
		"1, the identity":  number(1, 0, 0),
		"p-1, order 2":     number(0xec, 0xff, 0x7f),
		"p, 0 once more":   number(0xed, 0xff, 0x7f),
		"p+1, 1 once more": number(0xee, 0xff, 0x7f),
		"order 8": {
			0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
			0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
		},
		"order 8, the other": {
			0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
			0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
		},
	}
}

func signed(x []byte) []byte {
	negative := bytes.Clone(x)
	negative[31] |= 0x80
	return negative
}

// okp is the COSE key of the Ed25519 public key x.
func okp(t *testing.T, x []byte) []byte {
	t.Helper()
	cose, err := webauthncbor.Marshal(webauthncose.OKPPublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.OctetKey), Algorithm: int64(webauthncose.AlgEdDSA)},
		Curve:         int64(webauthncose.Ed25519),
		XCoord:        x,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cose
}

// Under a public key of small order a signature needs no private key, so
// whoever knows the credential id could answer for its owner (CWE-347; RFC 8725
// section 3.4 names the class). A registration cannot bring one.
func TestRegister_Ed25519SmallOrderKeyRefused_CWE347(t *testing.T) {
	t.Parallel()
	for title, x := range smallOrderKeys() {
		for sign, key := range map[string][]byte{"": x, ", sign bit set": signed(x)} {
			t.Run(title+sign, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, webauthn.KindRegistration, nil)
				cose := okp(t, key)
				err := r.run(t, func(c *webauthntest.Ceremony) { c.PublicKey = cose })
				requireOnly(t, err, webauthn.ErrInvalidCredentials)
				r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: alice.ID, Reason: audit.ReasonInput})
				if n := len(r.h.list(t, alice)); n != 0 {
					t.Errorf("the store holds %d credentials", n)
				}
			})
		}
	}
	// The rule is about the point: any other key registers.
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := newTrial(t, webauthn.KindRegistration, nil)
	cose := okp(t, public)
	if err := r.run(t, func(c *webauthntest.Ceremony) { c.PublicKey = cose }); err != nil {
		t.Errorf("a key of full order: %v", err)
	}
}

// withKey makes the store answer key in place of alice's.
func (r *trial) withKey(t *testing.T, key []byte) {
	t.Helper()
	inner := r.creds
	r.creds = listOverride{inner, func(subject, rp string) ([]webauthn.Credential, error) {
		list, err := inner.List(t.Context(), subject, rp)
		for i := range list {
			list[i].PublicKey = key
		}
		return list, err
	}}
}

// A key of small order that is already stored, from an earlier release or an
// import, never verifies. The forged signature is made of public values: the
// identity point and a zero scalar verify under the identity key for every
// message.
func TestAssertion_StoredEd25519SmallOrderKeyRefused_CWE347(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		for title, x := range smallOrderKeys() {
			t.Run(name(kind)+"/"+title, func(t *testing.T) {
				t.Parallel()
				r := newTrial(t, kind, nil)
				r.withKey(t, okp(t, x))
				updates := &recordOverride{CredentialStore: r.creds}
				r.creds = updates
				for _, point := range smallOrderKeys() {
					err := r.runEdited(t, func(response []byte) []byte {
						return editResponse(t, response, func(m map[string]json.RawMessage) {
							forged := append(bytes.Clone(point), make([]byte, 32)...)
							m["signature"] = json.RawMessage(`"` + base64.RawURLEncoding.EncodeToString(forged) + `"`)
						})
					})
					requireOnly(t, err, webauthn.ErrInvalidCredentials)
					r.h.log.requireEvents(t, audit.WebAuthnRefused{Purpose: r.expect.Purpose, Subject: alice.ID, Reason: audit.ReasonInput})
				}
				if n := len(updates.recorded()); n != 0 {
					t.Errorf("%d assertions recorded", n)
				}
			})
		}
	}
}

// One credential with such a key does not lock its owner out: the others of the
// account still sign in, and it stays held, so the floor does not fall.
func TestAssertion_SmallOrderKeyBesideAGoodOne(t *testing.T) {
	t.Parallel()
	for _, kind := range assertions {
		t.Run(name(kind), func(t *testing.T) {
			t.Parallel()
			r := newTrial(t, kind, nil)
			bad, zeroed := r.h.only(t, alice), okp(t, make([]byte, 32))
			bad.ID, bad.PublicKey = []byte("another credential"), zeroed
			if err := r.h.creds.Insert(t.Context(), bad); err != nil {
				t.Fatal(err)
			}
			if err := r.run(t); err != nil {
				t.Errorf("the good credential: %v", err)
			}
			if in := webauthn.FingerprintInputs(r.h.list(t, alice)); len(in.IDs()) != 2 {
				t.Errorf("%d credentials are held, want 2", len(in.IDs()))
			}
		})
	}
}

// Two packages refuse these keys, each with a list of its own. The candidates are
// every known encoding and every number near 0 and near the prime, where a
// second spelling can be.
func TestSmallOrder_AgreesWithJwtx(t *testing.T) {
	t.Parallel()
	candidates := make([][]byte, 0, 128)
	for _, x := range smallOrderKeys() {
		candidates = append(candidates, x)
	}
	for n := range 32 {
		low, high := make([]byte, 32), bytes.Repeat([]byte{0xff}, 32)
		low[0] = byte(n)
		high[0], high[31] = 0xff-byte(n), 0x7f
		candidates = append(candidates, low, high)
	}
	for range 8 {
		public, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, public)
	}
	refused := 0
	for _, x := range candidates {
		for _, key := range [][]byte{x, signed(x)} {
			_, err := jwtx.NewKeySet(jwtx.Key{ID: "k1", Algorithm: jwtx.EdDSA, Public: ed25519.PublicKey(key), State: keyring.VerifyOnly})
			small := err != nil && strings.Contains(err.Error(), "small order")
			if err != nil && !small {
				t.Fatal(err)
			}
			if got := webauthn.SmallOrder(key); got != small {
				t.Errorf("%x: SmallOrder is %v, and jwtx says %v", key, got, err)
			}
			if small {
				refused++
			}
		}
	}
	if refused < 2*len(smallOrderKeys()) {
		t.Errorf("%d keys refused, want every known one", refused)
	}
	for _, size := range []int{0, 1, 31, 33} {
		if webauthn.SmallOrder(make([]byte, size)) {
			t.Errorf("%d zero bytes are taken for a key", size)
		}
	}
}
