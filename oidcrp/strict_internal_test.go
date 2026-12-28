package oidcrp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// manyMembers is an object of n members.
func manyMembers(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = strconv.Quote(strconv.Itoa(i)) + ":0"
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// RFC 7519 section 4: a repeated name may be refused, and is.
func TestMembers_Refusals(t *testing.T) {
	t.Parallel()
	const whole = `{"a":{"b":[1,"\u00e9"]},"c":null,"C":true}`
	table := map[string]string{
		"repeated": `{"a":1,"a":2}`, "repeated after unescaping": `{"a":1,"\u0061":2}`, "array": `[]`, "null": `null`,
		"number": `1`, "text": `"a"`, "empty": ``, "blank": ` `, "text after": `{} {}`, "comma after": `{},`,
		"invalid UTF-8 in a name": "{\"a\xff\":1}", "invalid UTF-8 in a value": "{\"a\":\"\xff\"}",
		"byte order mark": "\ufeff{}", "1025 members": manyMembers(1025), "no value": `{"a"}`, "name is a number": `{1:2}`,
	}
	for i := range len(whole) {
		table["cut at "+strconv.Itoa(i)] = whole[:i]
	}
	for name, given := range table {
		if m, err := members([]byte(given)); err == nil {
			t.Errorf("%s: read as %v", name, m)
		}
	}
	m, err := members([]byte(whole))
	if err != nil || len(m) != 3 || string(m["c"]) != "null" || string(m["C"]) != "true" {
		t.Errorf("names that differ in case: %v, %v", m, err)
	}
	if m, err = members([]byte(manyMembers(1024))); err != nil || len(m) != 1024 {
		t.Errorf("1024 members: %d, %v", len(m), err)
	}
}

func TestText_NullAndNumbersAreNotText(t *testing.T) {
	t.Parallel()
	for _, given := range []string{``, `null`, `1`, `true`, `{}`, `["a"]`} {
		if s, ok := text(json.RawMessage(given)); ok {
			t.Errorf("text(%s) = %q", given, s)
		}
		if _, ok := texts(json.RawMessage(`["a",` + given + `]`)); ok {
			t.Errorf("a list with %s is read as text", given)
		}
	}
	if s, ok := text(json.RawMessage(`"\u0061"`)); !ok || s != "a" {
		t.Errorf("text = %q, %v", s, ok)
	}
	for _, given := range []string{``, `null`, `"a"`, `{}`} {
		if _, ok := array(json.RawMessage(given)); ok {
			t.Errorf("%s is read as an array", given)
		}
	}
	if s, ok := texts(json.RawMessage(`["a","b"]`)); !ok || !slices.Equal(s, []string{"a", "b"}) {
		t.Errorf("texts = %q, %v", s, ok)
	}
}

// CWE-770: three bytes of a provider cost hundreds here, so the entries are counted
// while they are read.
func TestArray_Bound(t *testing.T) {
	t.Parallel()
	list := func(entries int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", entries), ",") + "]" }
	for entries, ok := range map[int]bool{0: true, 1: true, 1024: true, 1025: false} {
		if got, read := array(json.RawMessage(list(entries))); read != ok || (ok && len(got) != entries) {
			t.Errorf("%d entries: %d read, %v", entries, len(got), read)
		}
	}
	for _, given := range []string{"[", "[1", "[1,", "[1,]", "[1]]", "[1] 2", "[1 2]", "[}", "[,1]", list(1025)[:3*1024+2]} {
		if got, read := array(json.RawMessage(given)); read {
			t.Errorf("%.20q is read as an array of %d", given, len(got))
		}
	}
}

func TestNumericDate_Boundaries(t *testing.T) {
	t.Parallel()
	for given, want := range map[string]time.Time{
		"1": time.Unix(1, 0), "253402300799": time.Unix(253402300799, 0), "1.5": time.Unix(1, 5e8), "2e3": time.Unix(2000, 0),
		"0.5": time.Unix(0, 5e8), "9": time.Unix(9, 0), "1800000000.25": time.Unix(1800000000, 25e7),
	} {
		if got, ok := numericDate(json.RawMessage(given)); !ok || !got.Equal(want) {
			t.Errorf("numericDate(%s) = %v, %v; want %v", given, got, ok, want)
		}
	}
	for _, given := range []string{
		"0", "0.0", "-0", "253402300800", "253402300799.5", "1e400", "1e1000000000", "1e-1000000000", "-1", `"1"`, "null", "true", "", "[1]",
	} {
		if got, ok := numericDate(json.RawMessage(given)); ok {
			t.Errorf("numericDate(%s) = %v", given, got)
		}
	}
}

func TestAddress_Table(t *testing.T) {
	t.Parallel()
	for _, given := range []string{"a@b", "a.b+c@d.test", strings.Repeat("a", 252) + "@b", "é@b.test"} {
		if !address(given) {
			t.Errorf("%q is refused", given)
		}
	}
	for _, given := range []string{
		"", "a", "@", "a@", "@b", "a@b@c", "a @b", "a@b\t", "a\x7f@b", "a\u0085@b", "a\u00a0@b", strings.Repeat("a", 253) + "@b",
	} {
		if address(given) {
			t.Errorf("%q is an address", given)
		}
	}
}

func parse(t *testing.T, change map[string]string) (metadata, error) {
	t.Helper()
	all := map[string]string{ //nolint:gosec // G101: the names of endpoints
		"issuer": `"https://a.test"`, "authorization_endpoint": `"https://a.test/a"`, "token_endpoint": `"https://a.test/t"`,
		"jwks_uri": `"https://a.test/k?v=1"`, "end_session_endpoint": `"https://a.test/e"`,
	}
	var parts []string
	for name, value := range change {
		all[name] = value
	}
	for name, value := range all {
		if value != "" {
			parts = append(parts, strconv.Quote(name)+":"+value)
		}
	}
	return parseMetadata([]byte("{" + strings.Join(parts, ",") + "}"))
}

func TestParseMetadata_Refusals(t *testing.T) {
	t.Parallel()
	good, err := parse(t, nil)
	if err != nil || good.jwks != "https://a.test/k?v=1" || good.endSession != "https://a.test/e" || good.advertisesIssuer || good.methods != nil {
		t.Fatalf("an honest document: %+v, %v", good, err)
	}
	if m, err := parse(t, map[string]string{"end_session_endpoint": ""}); err != nil || m.endSession != "" {
		t.Errorf("without an end-session endpoint: %+v, %v", m, err)
	}
	fits := strconv.Quote("https://a.test/" + strings.Repeat("a", 2048-len("https://a.test/")))
	over := strconv.Quote("https://a.test/" + strings.Repeat("a", 2049-len("https://a.test/")))
	bad := []string{
		"null", "1", `["https://a.test"]`, `""`, `"http://a.test"`, `"javascript:alert(1)"`, `"/a"`, `"https://u@a.test"`,
		`"https://a.test/#f"`, over,
	}
	for _, name := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"} {
		for _, value := range bad {
			if _, err := parse(t, map[string]string{name: value}); err == nil {
				t.Errorf("%s = %.60s is accepted", name, value)
			}
		}
		if _, err := parse(t, map[string]string{name: fits}); err != nil {
			t.Errorf("%s of 2048 bytes: %v", name, err)
		}
		if _, err := parse(t, map[string]string{name: ""}); err == nil && name != "end_session_endpoint" {
			t.Errorf("a document without %s is accepted", name)
		}
	}
	for name, values := range map[string][]string{
		"issuer":                                {"", "null", "1"},
		"token_endpoint_auth_methods_supported": {"null", `"client_secret_post"`, `[1]`},
		"authorization_response_iss_parameter_supported": {"null", `"true"`, "1"},
	} {
		for _, value := range values {
			if _, err := parse(t, map[string]string{name: value}); err == nil {
				t.Errorf("%s = %q is accepted", name, value)
			}
		}
	}
	if _, err := parseMetadata([]byte("[]")); err == nil {
		t.Error("an array is accepted")
	}
}

// The documents were read from the two providers on 2026-12-25.
func TestPresets_PublishedMetadata(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		preset                 Provider
		advertises, endSession bool
	}{
		"google":    {preset: Google(), advertises: true},
		"microsoft": {preset: Microsoft(), endSession: true},
	} {
		b, err := os.ReadFile("testdata/" + name + "-openid-configuration.json.txt") //nolint:gosec // G304: a file of this package
		if err != nil {
			t.Fatal(err)
		}
		m, err := parseMetadata(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.issuer != tc.preset.Issuer || m.advertisesIssuer != tc.advertises || (m.endSession != "") != tc.endSession {
			t.Errorf("%s: %+v", name, m)
		}
		if !slices.Contains(m.methods, "client_secret_post") || tc.preset.ClientAuth != ClientSecretPost {
			t.Errorf("%s: the client authentication of the preset is not listed: %q", name, m.methods)
		}
		all, err := members(b)
		if err != nil {
			t.Fatal(err)
		}
		if algs, ok := texts(all["id_token_signing_alg_values_supported"]); !ok || !slices.Equal(algs, tc.preset.Algorithms) {
			t.Errorf("%s: algorithms %q, the preset allows %q", name, algs, tc.preset.Algorithms)
		}
	}
	if at := Google().discoveryURL(); at != "https://accounts.google.com/.well-known/openid-configuration" {
		t.Errorf("the document of Google is read from %s", at)
	}
}

func jwk(t *testing.T, k any, id string, more map[string]string) string {
	t.Helper()
	raw, err := (&jose.JSONWebKey{Key: k, KeyID: id}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	out.Write(raw[:len(raw)-1])
	for name, value := range more {
		out.WriteString("," + strconv.Quote(name) + ":" + value)
	}
	return out.String() + "}"
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// modulus is an RSA public key of this size. Nothing is ever signed with it.
func modulus(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits-1)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1).SetBit(n, 0, 1)
	return &rsa.PublicKey{N: n, E: 65537}
}

// RFC 7517 section 5: a key nobody can use is ignored, and the others still work.
func TestParseKeys_PassesOverUnusable(t *testing.T) {
	t.Parallel()
	private := ecKey(t, elliptic.P256())
	good := jwk(t, private.Public(), "good", nil)
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"unknown kty":     `{"kty":"XX","kid":"x"}`,
		"malformed point": `{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`,
		"null":            `null`, "number": `1`, "text": `"a"`, "empty object": `{}`,
		"numeric kid":           strings.Replace(good, `"good"`, `1`, 1),
		"null alg":              jwk(t, private.Public(), "x", map[string]string{"alg": "null"}),
		"numeric issuer":        jwk(t, private.Public(), "x", map[string]string{"issuer": "1"}),
		"repeated member":       jwk(t, private.Public(), "x", map[string]string{"kid": `"y"`}),
		"symmetric":             jwk(t, random, "x", nil),
		"private EC":            jwk(t, private, "x", nil),
		"RSA of 1024 bits":      jwk(t, modulus(t, 1024), "x", nil),
		"RSA of 2047 bits":      jwk(t, modulus(t, 2047), "x", nil),
		"RSA of 4104 bits":      jwk(t, modulus(t, 4104), "x", nil),
		"use enc":               jwk(t, private.Public(), "x", map[string]string{"use": `"enc"`}),
		"use in capitals":       jwk(t, private.Public(), "x", map[string]string{"use": `"SIG"`}),
		"use null":              jwk(t, private.Public(), "x", map[string]string{"use": "null"}),
		"use a list with a sig": jwk(t, private.Public(), "x", map[string]string{"use": `["sig"]`}),
	} {
		for _, set := range []string{bad + "," + good, good + "," + bad} {
			keys, err := parseKeys([]byte(`{"keys":[` + set + `]}`))
			if err != nil || len(keys) != 1 || keys[0].id != "good" {
				t.Errorf("%s: %+v, %v; want the good key alone", name, keys, err)
			}
		}
	}
	for name, k := range map[string]any{"RSA of 2048 bits": modulus(t, 2048), "Ed25519": ed25519.PublicKey(random)} {
		if keys, err := parseKeys([]byte(`{"keys":[` + jwk(t, k, "k", map[string]string{"use": `"sig"`}) + `]}`)); err != nil || len(keys) != 1 {
			t.Errorf("%s: %+v, %v", name, keys, err)
		}
	}
	for name, given := range map[string]string{
		"no keys": `{}`, "null keys": `{"keys":null}`, "keys an object": `{"keys":{}}`, "an array": `[]`,
		"129 keys": `{"keys":[` + strings.Repeat(good+",", 128) + good + `]}`,
	} {
		if keys, err := parseKeys([]byte(given)); err == nil {
			t.Errorf("%s: %d keys", name, len(keys))
		}
	}
	if keys, err := parseKeys([]byte(`{"keys":[` + strings.Repeat(good+",", 127) + good + `]}`)); err != nil || len(keys) != 128 {
		t.Errorf("128 keys: %d, %v", len(keys), err)
	}
	if keys, err := parseKeys([]byte(`{"keys":[]}`)); err != nil || len(keys) != 0 {
		t.Errorf("an empty set: %v, %v", keys, err)
	}
}

func TestFitting_Table(t *testing.T) {
	t.Parallel()
	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := map[string]any{
		"rsa": modulus(t, 2048), "p256": ecKey(t, elliptic.P256()).Public(), "p384": ecKey(t, elliptic.P384()).Public(),
		"p521": ecKey(t, elliptic.P521()).Public(), "ed": edPrivate.Public(),
	}
	family := map[string]string{
		"RS256": "rsa", "RS384": "rsa", "RS512": "rsa", "PS256": "rsa", "PS384": "rsa", "PS512": "rsa",
		"ES256": "p256", "ES384": "p384", "ES512": "p521", "EdDSA": "ed",
	}
	for _, alg := range append([]string{"none", "HS256", "ES256K"}, signingAlgorithms...) {
		for kind, k := range public {
			for _, own := range []string{"", alg, "RS999"} {
				want := family[alg] == kind && own != "RS999"
				got := fitting([]signingKey{{alg: own, public: k}}, rawToken{alg: alg}, ExactIssuer)
				if (len(got) == 1) != want {
					t.Errorf("%s with a %s key for %q: fits %v, want %v", alg, kind, own, !want, want)
				}
			}
		}
	}

	p256 := public["p256"]
	set := []signingKey{{id: "a", public: p256}, {id: "b", public: p256}, {id: "a", public: p256}, {public: p256}}
	for name, tc := range map[string]struct {
		asked rawToken
		want  int
	}{
		"no kid": {rawToken{alg: "ES256"}, 4}, "one id": {rawToken{alg: "ES256", kid: "b", named: true}, 1},
		"an id given twice": {rawToken{alg: "ES256", kid: "a", named: true}, 2},
		"an unknown id":     {rawToken{alg: "ES256", kid: "c", named: true}, 0},
		"an empty id":       {rawToken{alg: "ES256", named: true}, 1},
	} {
		if got := fitting(set, tc.asked, ExactIssuer); len(got) != tc.want {
			t.Errorf("%s: %d keys, want %d", name, len(got), tc.want)
		}
	}

	const template, issuer = "https://a.test/{tenantid}/v2.0", "https://a.test/t-1/v2.0"
	for name, tc := range map[string]struct {
		owner string
		want  bool
	}{
		"template": {template, true}, "this tenant": {issuer, true}, "none": {"", false},
		"another tenant": {"https://a.test/t-2/v2.0", false}, "another host": {"https://b.test/{tenantid}/v2.0", false},
	} {
		got := fitting([]signingKey{{issuer: tc.owner, public: p256}}, rawToken{alg: "ES256", issuer: issuer, tenant: "t-1"}, TenantTemplate)
		if (len(got) == 1) != tc.want {
			t.Errorf("a key of %s: fits %v, want %v", name, !tc.want, tc.want)
		}
	}
	if got := fitting([]signingKey{{issuer: "https://other.test", public: p256}}, rawToken{alg: "ES256", issuer: issuer}, ExactIssuer); len(got) != 1 {
		t.Error("the issuer of a key is compared without a template")
	}
}

func TestBase64URL_StrictDecoder(t *testing.T) {
	t.Parallel()
	if _, err := base64url.DecodeString(base64.RawURLEncoding.EncodeToString([]byte("a")) + "="); err == nil {
		t.Error("padding is accepted")
	}
}

var curveP256 = elliptic.P256()

// CWE-400: a verification costs the square of the modulus and does not watch the
// context. The bound of go-jose is a variable, so the bound here is not left to it.
func TestParseKeys_RSAHasACeiling(t *testing.T) { //nolint:paralleltest // it changes a variable of go-jose
	defer func(old int) { jose.MaxRSAModulusBits = old }(jose.MaxRSAModulusBits)
	jose.MaxRSAModulusBits = 1 << 14
	for bits, want := range map[int]int{4096: 1, 4097: 0, 8192: 0} {
		if got, err := parseKeys([]byte(`{"keys":[` + jwk(t, modulus(t, bits), "k", nil) + `]}`)); err != nil || len(got) != want {
			t.Errorf("%d keys of %d bits, %v; want %d", len(got), bits, err, want)
		}
	}
}

// RFC 7517 section 4.3: a key published for encryption alone verifies nothing.
func TestParseKeys_KeyOpsWithoutVerify(t *testing.T) {
	t.Parallel()
	public := ecKey(t, elliptic.P256()).Public()
	for ops, want := range map[string]int{
		`["verify"]`: 1, `["sign","verify"]`: 1, `["encrypt"]`: 0, `["sign"]`: 0, `["VERIFY"]`: 0, `[]`: 0, `"verify"`: 0, `null`: 0, `["verify",1]`: 0,
	} {
		got, err := parseKeys([]byte(`{"keys":[` + jwk(t, public, "k", map[string]string{"key_ops": ops}) + `]}`))
		if err != nil || len(got) != want {
			t.Errorf("key_ops %s: %d signing keys, %v; want %d", ops, len(got), err, want)
		}
	}
}

// CWE-770: the bound holds at any depth and does not take a text for a list.
func TestBounded_Table(t *testing.T) {
	t.Parallel()
	list := func(n int) string { return "[" + strings.Repeat("0,", n-1) + "0]" }
	names := func(n int) string { return "{" + strings.Repeat(`"a":0,`, n-1) + `"a":0}` }
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for name, tc := range map[string]struct {
		given string
		want  bool
	}{
		"1024 entries": {list(1024), true}, "1025 entries": {list(1025), false},
		"1024 members": {names(1024), true}, "1025 members": {names(1025), false},
		"1024 at depth 3": {`{"a":[{"b":` + list(1024) + `}]}`, true}, "1025 at depth 3": {`{"a":[{"b":` + list(1025) + `}]}`, false},
		"members at depth 2":        {`[[` + names(1025) + `]]`, false},
		"1024 lists of 1024":        {"[" + strings.Repeat(list(1024)+",", 1023) + list(1024) + "]", true},
		"after a list that is over": {`[0,` + list(1025) + `]`, false}, "entries on both sides of a list": {`[` + strings.Repeat("0,", 512) + list(9) + strings.Repeat(",0", 512) + `]`, false},
		"a text of commas":       {`["` + strings.Repeat(",", 2000) + `"]`, true},
		"behind an escaped mark": {`["\\",` + list(1025) + `]`, false}, "a mark that is escaped": {`["\",` + strings.Repeat(",", 2000) + `"]`, true},
		"depth 10000": {deep(10000), true}, "depth 10001": {deep(10001), false},
		"an open text": {`["` + strings.Repeat(",", 2000), true}, "an open escape": {`"\`, true}, "nothing": {``, true}, "a scalar": {`1`, true},
		"closed too often": {`]]}`, true}, "a comma outside": {`1,`, false},
	} {
		if got := bounded([]byte(tc.given)); got != tc.want {
			t.Errorf("%s: bounded = %v", name, got)
		}
	}
	for n, ok := range map[int]bool{1024: true, 1025: false} {
		given := `{"keys":[],` + strings.TrimPrefix(manyMembers(n-1), "{")
		if _, err := parseKeys([]byte(given)); (err == nil) != ok {
			t.Errorf("a key set of %d members: %v", n, err)
		}
		if _, err := parseKeys([]byte(`{"keys":[],"more":{"a":` + list(n) + `}}`)); (err == nil) != ok {
			t.Errorf("a key set with a list of %d beside its keys: %v", n, err)
		}
		if _, err := primaryAddress([]byte(`[{"primary":true,"more":` + list(n) + `}]`)); (err == nil) != ok {
			t.Errorf("an address with a list of %d: %v", n, err)
		}
	}
}

// The payload is counted before the signature is judged and read before go-oidc decodes
// it: a token nobody signed is no claim, and a signed one that does not read is.
func TestPublishedKeys_RefusesAPayloadThatDoesNotRead(t *testing.T) {
	t.Parallel()
	k := ecKey(t, elliptic.P256())
	set := publishedKeys{set: oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{k.Public()}}}
	for given, ok := range map[string]bool{`{"aud":"a"}`: true, `{"aud":"a","aud":"b"}`: false, `[]`: false} {
		payload, err := set.VerifySignature(t.Context(), signJOSE(t, "ES256", k, given, nil))
		if (err == nil) != ok || string(payload) != given || string(set.payload) != given {
			t.Errorf("%s: %s, %v", given, payload, err)
		}
	}
	set.payload = nil
	if _, err := set.VerifySignature(t.Context(), signJOSE(t, "ES256", ecKey(t, elliptic.P256()), `{"aud":"a","aud":"b"}`, nil)); err == nil || set.payload != nil {
		t.Errorf("a payload of another key: %q, %v", set.payload, err)
	}
}
