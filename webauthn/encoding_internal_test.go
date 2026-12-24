package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// CWE-117: the refusal names a member by the package's own name for it. Neither
// the name as sent nor the value reaches a log line.
func TestRefuseNonCanonical_ErrorTextCarriesNoInput(t *testing.T) {
	t.Parallel()
	const marker = "forged-log-line"
	value, err := json.Marshal("AA\n" + marker)
	if err != nil {
		t.Fatal(err)
	}
	for _, response := range []string{
		`{"id":` + string(value) + `}`,
		`{"RAWID":` + string(value) + `}`,
		`{"response":{"SIGNATURE":` + string(value) + `}}`,
	} {
		err := refuseNonCanonical([]byte(response))
		requireInvalidOnly(t, err)
		if msg := err.Error(); strings.ContainsAny(msg, "\r\n") || strings.Contains(msg, marker) || strings.Contains(msg, "RAWID") || strings.Contains(msg, "SIGNATURE") {
			t.Errorf("error text carries the input: %q", msg)
		}
	}
}

// plainResponse is a response whose base64url members are read as the strings
// they are, by the decoder go-webauthn uses.
type plainResponse struct {
	ID       *string `json:"id"`
	RawID    *string `json:"rawId"`
	Response struct {
		ClientDataJSON    *string `json:"clientDataJSON"`
		AttestationObject *string `json:"attestationObject"`
		AuthenticatorData *string `json:"authenticatorData"`
		PublicKey         *string `json:"publicKey"`
		Signature         *string `json:"signature"`
		UserHandle        *string `json:"userHandle"`
	} `json:"response"`
}

func (p *plainResponse) members() []*string {
	r := &p.Response
	return []*string{p.ID, p.RawID, r.ClientDataJSON, r.AttestationObject, r.AuthenticatorData, r.PublicKey, r.Signature, r.UserHandle}
}

// parsedResponses are a registration and an assertion that go-webauthn's parser
// reads. They answer no flow: nothing here verifies them.
func parsedResponses(tb testing.TB) [][]byte {
	tb.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	key, err := webauthncbor.Marshal(webauthncose.OKPPublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.OctetKey), Algorithm: int64(webauthncose.AlgEdDSA)},
		Curve:         int64(webauthncose.Ed25519), XCoord: make([]byte, 32),
	})
	if err != nil {
		tb.Fatal(err)
	}
	asserted := make([]byte, 37)
	asserted[32] = byte(protocol.FlagUserPresent)
	attested := bytes.Clone(asserted)
	attested[32] |= byte(protocol.FlagAttestedCredentialData)
	attested = append(attested, make([]byte, 16)...)
	attested = append(append(attested, 0, 3, 1, 2, 3), key...)
	object, err := webauthncbor.Marshal(struct {
		Format    string         `cbor:"fmt"`
		Statement map[string]any `cbor:"attStmt"`
		AuthData  []byte         `cbor:"authData"`
	}{"none", map[string]any{}, attested})
	if err != nil {
		tb.Fatal(err)
	}
	id := encode([]byte{1, 2, 3})
	registration := `{"id":"` + id + `","rawId":"` + id + `","type":"public-key","response":{"clientDataJSON":"` + encode([]byte("{}")) +
		`","authenticatorData":"` + encode(attested) + `","publicKey":"` + encode(key) + `","attestationObject":"` + encode(object) +
		`"},"clientExtensionResults":{}}`
	assertion := `{"id":"` + id + `","rawId":"` + id + `","type":"public-key","response":{"clientDataJSON":"` + encode([]byte("{}")) +
		`","authenticatorData":"` + encode(asserted) + `","userHandle":"` + id + `","signature":"` + encode([]byte{1}) +
		`"},"clientExtensionResults":{}}`
	if _, err = protocol.ParseCredentialCreationResponseBytes([]byte(registration)); err != nil {
		tb.Fatalf("the registration: %v", err)
	}
	if _, err = protocol.ParseCredentialRequestResponseBytes([]byte(assertion)); err != nil {
		tb.Fatalf("the assertion: %v", err)
	}
	return [][]byte{[]byte(registration), []byte(assertion)}
}

// Differential: whatever passes the check and go-webauthn's parser has, in every
// member go-webauthn decodes, the one spelling of its bytes; and a response the
// decoder reads as canonical, with no name given twice, is never refused.
func FuzzRefuseNonCanonical(f *testing.F) {
	for _, valid := range parsedResponses(f) {
		f.Add(valid)
		for _, loose := range []string{"=", "===", `\n`, `\r`, " ", `\t`, "+"} {
			f.Add(bytes.Replace(valid, []byte(`","rawId`), []byte(loose+`","rawId`), 1))
			f.Add(bytes.Replace(valid, []byte(`"},"`), []byte(loose+`"},"`), 1))
		}
		f.Add(bytes.Replace(valid, []byte(`"response":`), []byte(`"re\u017fponse":{"signature":"AB"},"response":`), 1))
	}
	f.Fuzz(func(t *testing.T, response []byte) {
		if len(response) > maxResponseSize || !json.Valid(response) {
			return
		}
		err := refuseNonCanonical(response)
		if err != nil {
			requireInvalidOnly(t, err)
		}
		var p plainResponse
		if json.Unmarshal(response, &p) != nil {
			return
		}
		canonical := true
		for _, s := range p.members() {
			if s == nil {
				continue
			}
			b, decodeErr := base64.RawURLEncoding.DecodeString(*s)
			canonical = canonical && decodeErr == nil && base64.RawURLEncoding.EncodeToString(b) == *s
		}
		if err != nil {
			if canonical && !repeatsAName(t, response) {
				t.Fatalf("a canonical response was refused: %v", err)
			}
			return
		}
		_, createErr := protocol.ParseCredentialCreationResponseBytes(response)
		_, assertErr := protocol.ParseCredentialRequestResponseBytes(response)
		if (createErr == nil || assertErr == nil) && !canonical {
			t.Fatal("a response with a loose spelling passed the check and the parser")
		}
	})
}

// repeatsAName reports whether an object of the response, itself or directly
// inside it, holds two members the decoder binds to one field.
func repeatsAName(t *testing.T, response []byte) bool {
	t.Helper()
	repeats := func(object []byte) bool {
		var seen []string
		hit, err := anyMember(object, func(name string, _ json.RawMessage) (bool, error) {
			for _, s := range seen {
				if strings.EqualFold(s, name) {
					return true, nil
				}
			}
			seen = append(seen, name)
			return false, nil
		})
		return hit || err != nil
	}
	if repeats(response) {
		return true
	}
	hit, err := anyMember(response, func(_ string, value json.RawMessage) (bool, error) {
		return isObject(value) && repeats(value), nil
	})
	return hit || err != nil
}
