package webauthn

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/meysam81/go-auth/v2/audit"
)

// The bounds of an RSA modulus, in bits. The upper one is there because the cost
// of one verification grows with the modulus and whoever registers the key pays
// nothing for it: measured on go-webauthn v0.18.2, 1.3 ms at 8192 bits and 2.2 s
// at 360000, a key that fits in a response.
const (
	minRSABits = 2048
	maxRSABits = 8192
)

// acceptAttestation accepts an attestation object that carries no attestation,
// and refuses every other. The options ask for none, and a client that is asked
// for none removes what the authenticator sent, except self attestation without
// an AAGUID, which tells nothing about the authenticator and which WebAuthn Level
// 3 section 5.1.3 has it pass through.
//
// An accepted object is of the format none when this returns. The statement of a
// self attestation is dropped unverified: go-webauthn runs a verifier for every
// format but none, so no client reaches the ones that parse certificates, TPM
// structures and tokens.
func acceptAttestation(o *protocol.AttestationObject) error {
	_, certified := o.AttStatement["x5c"]
	unnamed := bytes.Equal(o.AuthData.AttData.AAGUID, make([]byte, 16))
	switch {
	case o.Format == string(protocol.AttestationFormatNone) && len(o.AttStatement) == 0:
		return nil
	case o.Format == string(protocol.AttestationFormatPacked) && !certified && unnamed:
		o.Format, o.AttStatement = string(protocol.AttestationFormatNone), nil
		return nil
	}
	return fail(ErrInvalidCredentials, audit.ReasonInput, "attestation was not requested", nil)
}

// attestedKey returns the COSE algorithm of an attested credential public key, and
// refuses an RSA key out of bounds and an Ed25519 key of small order. The client-reported publicKeyAlgorithm is
// never read: no signature covers it.
//
// A key that does not parse, such as a point off its curve, is refused as
// malformed: no assertion could ever verify against it.
func attestedKey(cose []byte) (int, error) {
	key, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return 0, fail(ErrInvalidCredentials, audit.ReasonMalformed, "unreadable credential public key", err)
	}
	switch k := key.(type) {
	case webauthncose.RSAPublicKeyData:
		if n := modulusBits(k); n < minRSABits || n > maxRSABits {
			return 0, fail(ErrInvalidCredentials, audit.ReasonInput,
				fmt.Sprintf("RSA key of %d bits, outside %d to %d", n, minRSABits, maxRSABits), nil)
		}
		return int(k.Algorithm), nil
	case webauthncose.EC2PublicKeyData:
		return int(k.Algorithm), nil
	case webauthncose.OKPPublicKeyData:
		if smallOrder(k.XCoord) {
			return 0, fail(ErrInvalidCredentials, audit.ReasonInput, "Ed25519 key of small order, under which anyone can sign", nil)
		}
		return int(k.Algorithm), nil
	}
	return 0, fail(ErrInvalidCredentials, audit.ReasonMalformed, "credential public key of an unsupported type", nil)
}

// refuseStoredKey is the rule of attestedKey for a key that is already stored,
// from an earlier release or an import: the upper bound of an RSA key, and the
// order of an Ed25519 key. An assertion runs it before its signature is checked,
// which is what costs. The lower bound is not applied again, and a key that does
// not parse is left to go-webauthn, which refuses it.
func refuseStoredKey(stored []byte) error {
	key, err := webauthncose.ParsePublicKey(stored)
	if err != nil {
		return nil //nolint:nilerr // go-webauthn refuses what it cannot parse
	}
	switch k := key.(type) {
	case webauthncose.RSAPublicKeyData:
		if n := modulusBits(k); n > maxRSABits {
			return fail(ErrInvalidCredentials, audit.ReasonInput, fmt.Sprintf("stored RSA key of %d bits, over %d", n, maxRSABits), nil)
		}
	case webauthncose.OKPPublicKeyData:
		if smallOrder(k.XCoord) {
			return fail(ErrInvalidCredentials, audit.ReasonInput, "stored Ed25519 key of small order, under which anyone can sign", nil)
		}
	}
	return nil
}

// modulusBits is the size of the modulus as a number: leading zero bytes do not
// lengthen it.
func modulusBits(k webauthncose.RSAPublicKeyData) int {
	return new(big.Int).SetBytes(k.Modulus).BitLen()
}
