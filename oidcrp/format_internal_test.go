package oidcrp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
)

// repeated is a value in the grammar of a flow id that is no secret of anyone.
func repeated(letter string) string { return strings.Repeat(letter, 43) }

func sameDigest(t *testing.T, name, got string, want []byte) {
	t.Helper()
	if got != base64.RawURLEncoding.EncodeToString(want) {
		b, err := base64.RawURLEncoding.DecodeString(got)
		t.Errorf("%s = %x (%v), want %x: a stored format changed, and needs a new kind", name, b, err, want)
	}
}

// The digests below were computed by a program of its own, not by this package.
func TestFormat_State(t *testing.T) {
	t.Parallel()
	sameDigest(t, "the state of a cookie", stateOf(repeated("a")), knownState)
	sameDigest(t, "the id of a hand-off", handoffID(repeated("a"), repeated("b")), knownHandoffID)
}

func formatProvider() Provider {
	return Provider{
		ID: "idp", Protocol: OIDC, Source: Configured, Issuer: "https://a.test/<b>", IssuerAliases: []string{"a.test"},
		IssuerRule: ExactIssuer, ClientID: "client", RedirectURI: "https://app.test/cb",
	}
}

func TestFormat_ProviderDigest(t *testing.T) {
	t.Parallel()
	p := formatProvider()
	got, err := p.digest()
	if err != nil {
		t.Fatal(err)
	}
	sameDigest(t, "the digest of a provider", got, knownProvider)
	p.IssuerAliases = nil
	none, err := p.digest()
	p.IssuerAliases = []string{}
	empty, err2 := p.digest()
	if err != nil || err2 != nil || none != empty || none == got {
		t.Error("no alias and an empty list differ, or the aliases are not in the digest")
	}
	p.ClientSecret = keyring.NewSecret(repeated("c"))
	if rotated, err := p.digest(); err != nil || rotated != empty {
		t.Error("a rotated client secret ends the flows in flight")
	}
}

func TestFormat_FlowPayload(t *testing.T) {
	t.Parallel()
	f := flow{
		Provider: "idp", Digest: "d", Purpose: purposeLink, Subject: "s", Session: "f", ReturnTo: "/r",
		AppData: []byte("data"), Verifier: repeated("v"), Nonce: repeated("n"), BegunAt: 2246936767000001,
	}
	got, err := json.Marshal(f)
	want := `{"provider":"idp","digest":"d","purpose":"link","subject":"s","session":"f","return_to":"/r",` +
		`"app_data":"ZGF0YQ==","verifier":"` + repeated("v") + `","nonce":"` + repeated("n") + `","begun_at":2246936767000001}`
	if err != nil || string(got) != want {
		t.Errorf("payload %s (%v)\nwant    %s", got, err, want)
	}
	if again, err := decodeFlow(got); err != nil || again.AppData == nil || again.BegunAt != f.BegunAt || again.Session != "f" {
		t.Errorf("decoded %+v, %v", again, err)
	}
}

func TestFlow_DecodeRefusals(t *testing.T) {
	t.Parallel()
	whole := map[string]any{
		"provider": "idp", "digest": "d", "purpose": purposeSignIn, "subject": "", "session": "", "return_to": "",
		"app_data": "", "verifier": repeated("v"), "nonce": "", "begun_at": 1,
	}
	encode := func(m map[string]any) []byte {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := decodeFlow(encode(whole)); err != nil {
		t.Fatalf("a whole record: %v", err)
	}
	for name := range whole {
		for _, bad := range []any{nil, []int{1}, true, 1.5} {
			edited := map[string]any{}
			for n, v := range whole {
				edited[n] = v
			}
			edited[name] = bad
			if f, err := decodeFlow(encode(edited)); err == nil {
				t.Errorf("%s = %v is read as %+v", name, bad, f)
			}
			delete(edited, name)
			if _, err := decodeFlow(encode(edited)); err == nil {
				t.Errorf("a record without %s is read", name)
			}
		}
	}
	for name, bad := range map[string]any{
		"purpose": "admin", "provider": "", "verifier": "short", "app_data": "%%", "begun_at": "1",
	} {
		edited := map[string]any{}
		for n, v := range whole {
			edited[n] = v
		}
		edited[name] = bad
		if _, err := decodeFlow(encode(edited)); err == nil {
			t.Errorf("%s = %q is read", name, bad)
		}
	}
	for _, bad := range []string{"", "null", "[]", "{}", `{"provider":"a","provider":"b"}`} {
		if _, err := decodeFlow([]byte(bad)); err == nil {
			t.Errorf("%q is read", bad)
		}
	}
}

// The record was sealed outside this package, by an AES-GCM and an HKDF that share
// no code with it: nonce, text and tag.
func TestFormat_Handoff(t *testing.T) {
	t.Parallel()
	state, random := repeated("a"), repeated("b")
	got, err := openHandoff(state, random, handoffID(state, random), knownSealed)
	if err != nil || string(got) != "payload" {
		t.Errorf("opened %q, %v: a stored format changed, and needs a new kind", got, err)
	}
	if _, err := openHandoff(state, random, handoffID(random, state), knownSealed); err == nil {
		t.Error("the record opens under another id")
	}
	if bytes.Contains(knownSealed, []byte("payload")) {
		t.Error("the payload is in clear")
	}
}

// RFC 7636 appendix B.
func TestPKCE_RFC7636Vector(t *testing.T) {
	t.Parallel()
	octets := []byte{
		116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240,
		91, 88, 5, 88, 83, 132, 141, 121,
	}
	want := []byte{
		19, 211, 30, 150, 26, 26, 216, 236, 47, 22, 177, 12, 76, 152, 46, 8, 118, 168, 120, 173, 109, 241, 68, 86, 110,
		225, 137, 74, 203, 112, 249, 195,
	}
	sameDigest(t, "the challenge", challengeOf(base64.RawURLEncoding.EncodeToString(octets)), want)
}
