package webauthn

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/meysam81/go-auth/v2/audit"
)

// The base64url members of a PublicKeyCredential.toJSON(), at its top and inside
// its response member.
var (
	credentialMembers = []string{"id", "rawId"}
	responseMembers   = []string{"clientDataJSON", "attestationObject", "authenticatorData", "publicKey", "signature", "userHandle"}
)

// refuseUnreadable runs what every Finish checks on the raw response before
// go-webauthn parses it.
func refuseUnreadable(response []byte) error {
	if err := refuseKeyMaterial(response); err != nil {
		return err
	}
	return refuseNonCanonical(response)
}

// refuseNonCanonical refuses a response with a base64url member that is not the
// one spelling of its bytes: no padding, no white space or line break, no
// character of the other base64 alphabet, no non-zero trailing bits (RFC 4648
// sections 3.2, 3.3 and 3.5; WebAuthn Level 3 defines base64url as unpadded).
// go-webauthn reads past all but the third. What is decoded is the same, but the
// message is not: one ceremony would have any number of them.
//
// Names bind as they do in refuseKeyMaterial, and every copy of a repeated one is
// judged, so neither a name nor a copy that the decoder drops hides a spelling. A
// member that is not a JSON string is left to the parser. The error names the
// member by the package's own word for it, never by what was sent.
func refuseNonCanonical(response []byte) error {
	_, err := anyMember(response, func(name string, value json.RawMessage) (bool, error) {
		if strings.EqualFold(name, "response") && isObject(value) {
			return anyMember(value, func(name string, value json.RawMessage) (bool, error) {
				return false, checkCanonical(responseMembers, name, value)
			})
		}
		return false, checkCanonical(credentialMembers, name, value)
	})
	// One sentinel per failure, also for input that is not an object, which
	// refuseKeyMaterial stops before it gets here.
	if _, refused := errors.AsType[*failure](err); err != nil && !refused {
		return fail(ErrInvalidCredentials, audit.ReasonMalformed, "unreadable response", err)
	}
	return err
}

// checkCanonical refuses value when name is one of members and value is a string
// that canonical does not accept.
func checkCanonical(members []string, name string, value json.RawMessage) error {
	i := slices.IndexFunc(members, func(m string) bool { return strings.EqualFold(m, name) })
	if i < 0 {
		return nil
	}
	var s *string // nil after null
	if json.Unmarshal(value, &s) != nil || s == nil || canonical(*s) {
		return nil
	}
	return fail(ErrInvalidCredentials, audit.ReasonMalformed, members[i]+" is not canonical base64url", nil)
}

// canonical reports whether s is the one base64url spelling of its bytes. Decoding
// alone skips CR and LF and drops trailing bits, a strict decoder too the first.
func canonical(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && base64.RawURLEncoding.EncodeToString(b) == s
}
