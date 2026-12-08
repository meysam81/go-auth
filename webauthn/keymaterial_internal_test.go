package webauthn

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
)

// keyOutput is 32 bytes, base64url: the size of a PRF result and of an
// hmac-secret output.
const keyOutput = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

// staticResponse is shaped like an assertion response, for the tests that call
// the guard directly. It answers no flow and carries no valid signature.
const staticResponse = `{"id":"AQID","rawId":"AQID","type":"public-key",` +
	`"response":{"clientDataJSON":"e30","authenticatorData":"AA","signature":"AA"},` +
	`"clientExtensionResults":{},"authenticatorAttachment":"platform"}`

// IgnoreUnsolicitedOutputs sets rp to accept client extension outputs it did
// not request: go-webauthn's other unsolicited-output policy, under which the
// key-material guard alone refuses PRF and hmac-secret output, so a test run
// under it fails when the guard is removed. It is defined in a test file: only
// this package's tests can call it.
func IgnoreUnsolicitedOutputs(rp *RP) {
	rp.wa.Config.ExtensionsUnsolicitedOutputPolicy = protocol.UnsolicitedOutputPolicyIgnore
}

// KeyMaterialCase is one spelling of a response's client extension results for
// the key-material tests. Member replaces the response's empty
// clientExtensionResults member (see WithExtensionResults); an empty Member
// removes it. Refused says whether the guard refuses it; a member the guard
// passes is left to go-webauthn's unsolicited-output policy.
type KeyMaterialCase struct {
	Name    string
	Member  string
	Refused bool
}

// KeyMaterialCases lists the key material the guard must refuse, under every
// spelling encoding/json binds to the PRF results or the hmac-secret output
// and in duplicates the decoder merges or overwrites, and the members the
// guard must pass.
var KeyMaterialCases = []KeyMaterialCase{
	{"prf results", `"clientExtensionResults":{"prf":{"enabled":true,"results":{"first":"` + keyOutput + `"}}}`, true},
	{"prf in capitals", `"clientExtensionResults":{"PRF":{"results":{"first":"` + keyOutput + `"}}}`, true},
	{"results capitalized", `"clientExtensionResults":{"prf":{"Results":{"first":"` + keyOutput + `"}}}`, true},
	{"prf escaped", `"clientExtensionResults":{"prf":{"results":{"first":"` + keyOutput + `"}}}`, true},
	{"results with a long s", `"clientExtensionResults":{"prf":{"reſults":{"first":"` + keyOutput + `"}}}`, true},
	{"results present and empty", `"clientExtensionResults":{"prf":{"results":{}}}`, true},
	{"prf twice, results in the first", `"clientExtensionResults":{"prf":{"results":{"first":"` + keyOutput + `"}},"prf":{"enabled":true}}`, true},
	{"results twice, the last null", `"clientExtensionResults":{"prf":{"results":{"first":"` + keyOutput + `"},"results":null}}`, true},
	{"hmacGetSecret output", `"clientExtensionResults":{"hmacGetSecret":{"output1":"` + keyOutput + `"}}`, true},
	{"hmacGetSecret in capitals", `"clientExtensionResults":{"HMACGETSECRET":{"output1":"` + keyOutput + `"}}`, true},
	{"hmacGetSecret with a long s", `"clientExtensionResults":{"hmacGetſecret":{"output1":"` + keyOutput + `"}}`, true},
	{"hmacGetSecret present and empty", `"clientExtensionResults":{"hmacGetSecret":{}}`, true},
	{"clientExtensionResults capitalized", `"ClientExtensionResults":{"prf":{"results":{"first":"` + keyOutput + `"}}}`, true},
	{"clientExtensionResults twice, key material in the last", `"clientExtensionResults":{},"clientExtensionResults":{"prf":{"results":{"first":"` + keyOutput + `"}}}`, true},
	{"clientExtensionResults twice, key material in the first", `"clientExtensionResults":{"hmacGetSecret":{"output1":"` + keyOutput + `"}},"clientExtensionResults":{}`, true},

	{"prf enabled only", `"clientExtensionResults":{"prf":{"enabled":true}}`, false},
	{"prf results null", `"clientExtensionResults":{"prf":{"results":null}}`, false},
	{"hmacGetSecret null", `"clientExtensionResults":{"hmacGetSecret":null}`, false},
	{"an unrelated extension", `"clientExtensionResults":{"credProps":{"rk":true}}`, false},
	{"clientExtensionResults null", `"clientExtensionResults":null`, false},
	{"no clientExtensionResults", ``, false},
}

// WithExtensionResults returns response with its one empty
// clientExtensionResults member, followed by another member, replaced by
// member, or removed when member is empty. It is an error unless response
// carries that member exactly once, so a case never runs against an unedited
// response.
func WithExtensionResults(response []byte, member string) ([]byte, error) {
	old := []byte(`"clientExtensionResults":{},`)
	if n := bytes.Count(response, old); n != 1 {
		return nil, fmt.Errorf("response carries %d empty clientExtensionResults members, want 1", n)
	}
	if member != "" {
		member += ","
	}
	return bytes.Replace(response, old, []byte(member), 1), nil
}

// unreadableResponses are bytes the guard cannot read as exactly one JSON
// object, most of them naming results or hmacGetSecret.
var unreadableResponses = []struct{ name, in string }{
	{"empty", ``},
	{"whitespace", " \n\t "},
	{"null", `null`},
	{"an array", `[{"clientExtensionResults":{"prf":{"results":{"first":"AA"}}}}]`},
	{"a string", `"clientExtensionResults"`},
	{"truncated inside results", `{"id":"AQ","clientExtensionResults":{"prf":{"results":{"first":"AA`},
	{"truncated after results", `{"clientExtensionResults":{"prf":{"results":`},
	{"truncated after a member", `{"clientExtensionResults":{"prf":{"results":{"first":"AA"}}},`},
	{"truncated before the last brace", `{"clientExtensionResults":{"hmacGetSecret":{"output1":"AA"}}`},
	{"a trailing comma in prf", `{"clientExtensionResults":{"prf":{"results":null,}}}`},
	{"a missing colon", `{"clientExtensionResults" {"prf":{"results":{}}}}`},
	{"an unquoted name", `{clientExtensionResults:{"prf":{"results":{}}}}`},
	{"a second object after it", `{"clientExtensionResults":{}} {"clientExtensionResults":{"prf":{"results":{}}}}`},
	{"a comma after it", `{"clientExtensionResults":{"prf":{"results":null}}},`},
	{"a colon after it", `{"clientExtensionResults":{"prf":{"results":null}}}:`},
}

// requireInvalidOnly fails unless err matches ErrInvalidCredentials and no
// other sentinel.
func requireInvalidOnly(tb testing.TB, err error) {
	tb.Helper()
	if !errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrUnknownCredential) || errors.Is(err, ErrCloneSuspected) {
		tb.Fatalf("err = %v, want ErrInvalidCredentials and no other sentinel", err)
	}
}

// The guard on its own, without go-webauthn: it refuses every spelling of key
// material and returns nil for every member it leaves to the policy.
func TestRefuseKeyMaterial_Spellings(t *testing.T) {
	t.Parallel()
	for _, c := range KeyMaterialCases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			response, err := WithExtensionResults([]byte(staticResponse), c.Member)
			if err != nil {
				t.Fatal(err)
			}
			err = refuseKeyMaterial(response)
			if !c.Refused {
				if err != nil {
					t.Fatalf("refuseKeyMaterial(%s) = %v, want nil", response, err)
				}
				return
			}
			requireInvalidOnly(t, err)
		})
	}
}

// Bytes the guard cannot read as exactly one JSON object are refused, never
// answered "no key material": truncated and broken JSON naming results among
// them.
func TestRefuseKeyMaterial_UnreadableRefused(t *testing.T) {
	t.Parallel()
	for _, c := range unreadableResponses {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			requireInvalidOnly(t, refuseKeyMaterial([]byte(c.in)))
		})
	}
}
