package webauthn

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
)

// extensionOutputs decodes a response's client extension outputs with
// go-webauthn's own type and member name: what a Finish acts on.
type extensionOutputs struct {
	ClientExtensionResults protocol.AuthenticationExtensionsClientOutputs `json:"clientExtensionResults"`
}

// FuzzRefuseKeyMaterial checks the guard against two readers it shares no
// code with. Whenever it passes a response, a generic json.Unmarshal reads the
// same bytes and finds no member named clientExtensionResults (any case)
// holding a prf with a results other than null, or an hmacGetSecret other than
// null; and go-webauthn's own type, when it decodes them, binds neither PRF
// results nor hmac-secret output. Every refusal is ErrInvalidCredentials
// alone.
func FuzzRefuseKeyMaterial(f *testing.F) {
	for _, c := range KeyMaterialCases {
		seed, err := WithExtensionResults([]byte(staticResponse), c.Member)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(seed)
	}
	for _, c := range unreadableResponses {
		f.Add([]byte(c.in))
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(staticResponse))
	f.Add(bytes.Repeat([]byte(" "), 64<<10))

	f.Fuzz(func(t *testing.T, response []byte) {
		if err := refuseKeyMaterial(response); err != nil {
			requireInvalidOnly(t, err)
			return
		}
		if genericKeyMaterial(t, response) {
			t.Fatalf("the guard passed a response carrying key material: %q", response)
		}
		var typed extensionOutputs
		if json.Unmarshal(response, &typed) == nil {
			o := typed.ClientExtensionResults
			if (o.PRF != nil && o.PRF.Results != nil) || o.HMACGetSecret != nil {
				t.Fatalf("the guard passed a response go-webauthn reads key material from: %q", response)
			}
		}
	})
}

// genericKeyMaterial reads response with a generic json.Unmarshal, which must
// succeed, and reports whether any member named clientExtensionResults (any
// case) holds an hmacGetSecret other than null or a prf object with a results
// other than null.
func genericKeyMaterial(t *testing.T, response []byte) bool {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(response, &top); err != nil {
		t.Fatalf("the guard passed bytes json.Unmarshal refuses: %v", err)
	}
	for name, results := range top {
		var outputs map[string]json.RawMessage
		if !strings.EqualFold(name, "clientExtensionResults") || json.Unmarshal(results, &outputs) != nil {
			continue
		}
		for name, out := range outputs {
			var prf map[string]json.RawMessage
			switch {
			case strings.EqualFold(name, "hmacGetSecret"):
				if !jsonNull(out) {
					return true
				}
			case strings.EqualFold(name, "prf") && json.Unmarshal(out, &prf) == nil:
				for name, v := range prf {
					if strings.EqualFold(name, "results") && !jsonNull(v) {
						return true
					}
				}
			}
		}
	}
	return false
}

func jsonNull(v json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(v), []byte("null"))
}
