package webauthn

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"math/big"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/meysam81/go-auth/v2/audit"
)

// The attack: a parser of certificates, TPM structures or tokens reached by a
// client nobody has authenticated. go-webauthn runs a verifier for every format
// but none, and none has no handler: so whatever is accepted must be that.
func TestAcceptAttestation_NoVerifierRuns(t *testing.T) {
	t.Parallel()
	formats := []protocol.AttestationFormat{
		protocol.AttestationFormatPacked, protocol.AttestationFormatTPM, protocol.AttestationFormatAndroidKey,
		protocol.AttestationFormatAndroidSafetyNet, protocol.AttestationFormatFIDOUniversalSecondFactor,
		protocol.AttestationFormatApple, protocol.AttestationFormatCompound, protocol.AttestationFormatNone,
		"", "made-up", "None", "PACKED", "packed ",
	}
	accepted := 0
	for _, format := range formats {
		for _, statement := range []map[string]any{nil, {}, {"sig": []byte{1}}, {"x5c": nil}, {"x5c": []any{}}} {
			for _, aaguid := range [][]byte{make([]byte, 16), append(make([]byte, 15), 1), nil, make([]byte, 15)} {
				o := protocol.AttestationObject{Format: string(format), AttStatement: statement}
				o.AuthData.AttData.AAGUID = aaguid
				if format == protocol.AttestationFormatCompound {
					o.SubStatements = []protocol.NonCompoundAttestationObject{{Format: "tpm"}}
				}
				if err := acceptAttestation(&o); err != nil {
					requireInvalidOnly(t, err)
					continue
				}
				accepted++
				if o.Format != "none" || len(o.AttStatement) != 0 || len(o.SubStatements) != 0 {
					t.Errorf("format %q, statement %v, AAGUID %x left %q with %v and %v", format, statement, aaguid, o.Format, o.AttStatement, o.SubStatements)
				}
			}
		}
	}
	// None with an empty statement, for every AAGUID; packed without x5c, for the
	// zero one.
	if want := 2*4 + 3; accepted != want {
		t.Errorf("%d combinations were accepted, want %d", accepted, want)
	}
}

func cose(t *testing.T, key any) []byte {
	t.Helper()
	b, err := webauthncbor.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAttestedKey(t *testing.T) {
	t.Parallel()
	head := func(kty webauthncose.COSEKeyType, alg webauthncose.COSEAlgorithmIdentifier) webauthncose.PublicKeyData {
		return webauthncose.PublicKeyData{KeyType: int64(kty), Algorithm: int64(alg)}
	}
	rsa := func(bits, zeros int) []byte {
		modulus := make([]byte, zeros)
		if bits > 0 {
			modulus = append(modulus, new(big.Int).SetBit(big.NewInt(1), bits-1, 1).Bytes()...)
		}
		return cose(t, webauthncose.RSAPublicKeyData{
			PublicKeyData: head(webauthncose.RSAKey, webauthncose.AlgRS256), Modulus: modulus, Exponent: []byte{1, 0, 1},
		})
	}
	x, y := elliptic.P256().Params().Gx, elliptic.P256().Params().Gy
	ec := func(y *big.Int) []byte {
		return cose(t, webauthncose.EC2PublicKeyData{
			PublicKeyData: head(webauthncose.EllipticKey, webauthncose.AlgES256), Curve: int64(webauthncose.P256),
			XCoord: x.Bytes(), YCoord: y.Bytes(),
		})
	}
	ed := func(lowest byte) []byte {
		return cose(t, webauthncose.OKPPublicKeyData{
			PublicKeyData: head(webauthncose.OctetKey, webauthncose.AlgEdDSA), Curve: int64(webauthncose.Ed25519), XCoord: append([]byte{lowest}, make([]byte, 31)...),
		})
	}
	okp := ed(2)
	for _, tc := range []struct {
		name   string
		key    []byte
		alg    int
		reason audit.Reason // "" is accepted
	}{
		{"ES256", ec(y), -7, ""},
		{"Ed25519", okp, -8, ""},
		{"Ed25519 of zeroed bytes", ed(0), 0, audit.ReasonInput},
		{"Ed25519, the identity", ed(1), 0, audit.ReasonInput},
		{"RSA 2048", rsa(2048, 0), -257, ""},
		{"RSA 2048 with a leading zero byte", rsa(2048, 1), -257, ""},
		{"RSA 8192 with a leading zero byte", rsa(8192, 1), -257, ""},
		{"RSA 1024 padded to 256 bytes", rsa(1024, 128), 0, audit.ReasonInput},
		{"RSA 2047", rsa(2047, 0), 0, audit.ReasonInput},
		{"RSA 8193", rsa(8193, 0), 0, audit.ReasonInput},
		{"RSA without a modulus", rsa(0, 0), 0, audit.ReasonMalformed},
		{"RSA with a modulus of zeros", rsa(0, 256), 0, audit.ReasonMalformed},
		{"EC point off its curve", ec(new(big.Int).Add(y, big.NewInt(1))), 0, audit.ReasonMalformed},
		{"unknown key type", cose(t, head(99, webauthncose.AlgES256)), 0, audit.ReasonMalformed},
		{"truncated", okp[:len(okp)-1], 0, audit.ReasonMalformed},
		{"trailing byte", append(bytes.Clone(okp), 0), 0, audit.ReasonMalformed},
		{"empty", nil, 0, audit.ReasonMalformed},
	} {
		alg, err := attestedKey(tc.key)
		if alg != tc.alg {
			t.Errorf("%s: algorithm %d, want %d", tc.name, alg, tc.alg)
		}
		if tc.reason == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		requireInvalidOnly(t, err)
		var f *failure
		if !errors.As(err, &f) || f.why != tc.reason {
			t.Errorf("%s: %v, want a refusal for %s", tc.name, err, tc.reason)
		}
	}
	// A stored key is judged by the upper bound and the order alone.
	for name, tc := range map[string]struct {
		key    []byte
		refuse bool
	}{
		"RSA 1024": {rsa(1024, 0), false}, "RSA 8192": {rsa(8192, 2), false}, "RSA 8193": {rsa(8193, 0), true},
		"Ed25519": {okp, false}, "Ed25519 of zeroed bytes": {ed(0), true},
		"ES256": {ec(y), false}, "unreadable": {[]byte{0xff}, false},
	} {
		if err := refuseStoredKey(tc.key); (err != nil) != tc.refuse {
			t.Errorf("refuseStoredKey(%s) = %v, want a refusal %v", name, err, tc.refuse)
		}
	}
}
