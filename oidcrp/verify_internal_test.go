package oidcrp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/audit"
)

// signJOSE makes compact tokens with go-jose.
func signJOSE(t *testing.T, alg string, k any, payload string, options *jose.SignerOptions) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: k}, options)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.Sign([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	out, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func publicOf(k any) crypto.PublicKey { return k.(crypto.Signer).Public() } //nolint:errcheck,forcetypeassert // every key here signs

func reasonOf(t *testing.T, err error) audit.Reason {
	t.Helper()
	var no *refusal
	if err == nil || !errors.As(err, &no) {
		t.Fatalf("error %v, want a refusal", err)
	}
	return no.reason
}

// waiting is a context that calls next each time somebody waits on it.
type waiting struct {
	context.Context //nolint:containedctx // it is one

	next func()
}

func (w waiting) Done() <-chan struct{} { w.next(); return nil }

// CWE-407: a token without a kid is checked against the 4 keys of the held set and the 4
// of the set that is read again, 8 in all. The key that signed is accepted in the eighth
// place and refused in the ninth, although the third set is at hand by then: another
// sign-in has read it, so taking it would spend no floor.
func TestSigned_AtMostEightChecks(t *testing.T) {
	t.Parallel()
	pair := func() (crypto.PublicKey, ed25519.PrivateKey) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return public, private
	}
	signer, private := pair()
	raw := signJOSE(t, algEdDSA, private, `{"iss":"https://a.test"}`, nil)
	p := Provider{ID: "p", Issuer: "https://a.test", Algorithms: []string{algEdDSA}}
	at := place{kind: keysDocument, url: "https://a.test/keys"}
	for signerAt, accepted := range map[int]bool{4: true, 5: true, 8: true, 9: false} {
		sets := make([]*document, 3)
		for i := range sets {
			sets[i] = &document{fetched: instant}
			for n := range maxTried {
				public, _ := pair()
				if i*maxTried+n+1 == signerAt {
					public = signer
				}
				sets[i].keys = append(sets[i].keys, signingKey{public: public})
			}
		}
		c := &Client{documents: newDocuments(time.Hour)}
		c.documents.hold(p.ID, at, sets[0])
		ended := make(chan struct{})
		close(ended)
		c.documents.inflight[at] = &fetching{done: ended, doc: sets[1]}
		reads := 0
		payload, err := c.signed(waiting{t.Context(), func() { reads++; c.documents.hold(p.ID, at, sets[2]) }}, p, metadata{jwks: at.url}, raw, instant)
		if accepted {
			if err != nil || payload == nil {
				t.Errorf("signed by key %d: %v", signerAt, err)
			}
			continue
		}
		if payload != nil || reasonOf(t, err) != audit.ReasonSignature || reads != 1 {
			t.Errorf("signed by key %d: payload %q, %v, the set was read again %d times", signerAt, payload, err, reads)
		}
	}
}

// verified peeks and verifies as signed does, without a provider.
func verified(ctx context.Context, raw string, keys []signingKey, algorithms ...string) ([]byte, error) {
	header, err := peek(raw, "https://a.test", algorithms)
	if err != nil {
		return nil, err
	}
	return verifyIDToken(ctx, raw, fitting(keys, header, ExactIssuer), algorithms)
}

// A refusal that no one settled names its step, and matches no sentinel.
func TestRefusal_BeforeItIsSettled(t *testing.T) {
	t.Parallel()
	err := refuse(audit.ReasonClaims, "step")
	if err.Error() != "oidcrp: step" || errors.Is(err, ErrInvalidCallback) || errors.Is(err, ErrRefused) {
		t.Errorf("%v", err)
	}
}

// RFC 7515 appendices A.2 and A.3: the header, payload and signature as octets.
func TestVerify_RFC7515Vectors(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding.EncodeToString
	payload := []byte("{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}")
	for alg, v := range map[string]struct {
		public    crypto.PublicKey
		signature []byte
	}{
		"RS256": {vectorA2Key(), vectorA2Signature}, "ES256": {vectorA3Key(t), vectorA3Signature},
	} {
		raw := enc([]byte(`{"alg":"`+alg+`"}`)) + "." + enc(payload) + "." + enc(v.signature)
		got, err := verified(t.Context(), raw, []signingKey{{public: v.public}}, "RS256", "ES256")
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("%s: %q, %v", alg, got, err)
		}
		flipped := append([]byte{}, v.signature...)
		flipped[7] ^= 1
		_, err = verified(t.Context(), enc([]byte(`{"alg":"`+alg+`"}`))+"."+enc(payload)+"."+enc(flipped), []signingKey{{public: v.public}}, alg)
		if reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s: a flipped bit: %v", alg, err)
		}
	}
}

func TestVerify_EachAlgorithm(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	family := map[string]any{
		"RS256": rsaKey, "RS384": rsaKey, "RS512": rsaKey, "PS256": rsaKey, "PS384": rsaKey, "PS512": rsaKey,
		"ES256": ecKey(t, elliptic.P256()), "ES384": ecKey(t, elliptic.P384()), "ES512": ecKey(t, elliptic.P521()), "EdDSA": edKey,
	}
	if len(family) != len(signingAlgorithms) {
		t.Fatal("an algorithm has no row")
	}
	all := make([]signingKey, 0, len(family))
	for alg, k := range family {
		if k != any(rsaKey) || alg == "RS256" { // the RSA key once: six that fit are too many
			all = append(all, signingKey{public: publicOf(k)})
		}
	}
	for _, alg := range signingAlgorithms {
		raw := signJOSE(t, alg, family[alg], `{"sub":"s"}`, nil)
		if got, err := verified(t.Context(), raw, all, signingAlgorithms...); err != nil || string(got) != `{"sub":"s"}` {
			t.Errorf("%s: %q, %v", alg, got, err)
		}
		var others []string
		for _, other := range signingAlgorithms {
			if other != alg {
				others = append(others, other)
			}
		}
		if _, err := verified(t.Context(), raw, all, others...); reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s under a list without it: %v", alg, err)
		}
		// The library refuses the algorithm too, should this package forget.
		if _, err := verifyIDToken(t.Context(), raw, []signingKey{{public: publicOf(family[alg])}}, others); reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s under a list without it, in the library: %v", alg, err)
		}
		for other, k := range family {
			if other == alg || (strings.ContainsAny(alg[:1], "RP") && strings.ContainsAny(other[:1], "RP")) { // one key
				continue
			}
			if _, err := verified(t.Context(), raw, []signingKey{{public: publicOf(k)}}, signingAlgorithms...); reasonOf(t, err) != audit.ReasonSignature {
				t.Errorf("%s with the key of %s: %v", alg, other, err)
			}
		}
	}
}

// RFC 7515 section 3.1: a signed token has one spelling.
func TestVerify_OneSpelling(t *testing.T) {
	t.Parallel()
	k := ecKey(t, elliptic.P256())
	fit := []signingKey{{public: k.Public()}}
	raw := signJOSE(t, "ES256", k, `{"sub":"s1"}`, nil)
	if _, err := verified(t.Context(), raw, fit, "ES256"); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(raw, ".")
	// 64 bytes of signature end in a character with four unused bits.
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", raw[len(raw)-1])
	bent := raw[:len(raw)-1] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last|1])
	table := map[string]string{
		"padding": raw + "==", "a final newline": raw + "\n", "a newline inside": parts[0] + "\n." + parts[1] + "." + parts[2],
		"a carriage return": parts[0] + "." + parts[1][:4] + "\r" + parts[1][4:] + "." + parts[2],
		"a space":           " " + raw, "a fourth segment": raw + ".", "a fourth segment with text": raw + ".AA", "two segments": parts[0] + "." + parts[1], "an unused bit": bent,
		"no header": "." + parts[1] + "." + parts[2], "no payload": parts[0] + ".." + parts[2], "no signature": parts[0] + "." + parts[1] + ".",
		"JSON":     `{"protected":"` + parts[0] + `","payload":"` + parts[1] + `","signature":"` + parts[2] + `"}`,
		"standard": strings.ReplaceAll(parts[0], "_", "/") + "+." + parts[1] + "." + parts[2],
		"empty":    "", "dots": "..",
	}
	for name, given := range table {
		if _, err := verified(t.Context(), given, fit, "ES256"); reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s: %v", name, err)
		}
		// The library refuses most of these forms too; here this package alone does.
		if read, err := peek(given, "", []string{"ES256"}); reasonOf(t, err) != audit.ReasonSignature || read != (rawToken{}) {
			t.Errorf("%s: read as %+v, %v", name, read, err)
		}
	}
}

// RFC 7515 section 4.1.11. go-jose would accept b64, which changes what is signed.
func TestVerify_CriticalHeaderRefused(t *testing.T) {
	t.Parallel()
	k := ecKey(t, elliptic.P256())
	fit := []signingKey{{public: k.Public()}}
	for name, options := range map[string]*jose.SignerOptions{
		"b64":     (&jose.SignerOptions{}).WithBase64(false),
		"unknown": (&jose.SignerOptions{}).WithHeader("exp", 1).WithCritical("exp"),
	} {
		raw := signJOSE(t, "ES256", k, `{"sub":"s"}`, options)
		parts := strings.Split(raw, ".")
		if name == "b64" { // the library serializes the payload as it is; a parser takes it encoded
			raw = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"s"}`)) + "." + parts[len(parts)-1]
		}
		if _, err := verified(t.Context(), raw, fit, "ES256"); reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerify_HeaderNamesRepeated(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding.EncodeToString
	for name, header := range map[string]string{
		"alg twice": `{"alg":"ES256","alg":"none"}`, "kid twice": `{"alg":"ES256","kid":"a","kid":"b"}`,
		"kid null": `{"alg":"ES256","kid":null}`, "kid a number": `{"alg":"ES256","kid":1}`, "no alg": `{}`, "alg a list": `{"alg":["ES256"]}`,
		"alg in another case": `{"ALG":"ES256"}`, "an array": `[]`, "es256": `{"alg":"es256"}`,
	} {
		raw := enc([]byte(header)) + "." + enc([]byte(`{}`)) + "." + enc([]byte("signature"))
		if _, err := peek(raw, "", []string{"ES256"}); reasonOf(t, err) != audit.ReasonSignature {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What the pinned releases of go-oidc and go-jose do by themselves. No code of
// this package depends on it. When an upgrade fails here, look again at the rule
// the message names.
func TestVerify_LibraryBehavior(t *testing.T) {
	t.Parallel()
	k := ecKey(t, elliptic.P256())
	now := time.Unix(2246936767, 0)
	const issuer = "https://a.test"
	try := func(configured, payload string, edit func(*oidc.Config)) error {
		cfg := &oidc.Config{ClientID: "c", SupportedSigningAlgs: []string{"ES256"}, Now: func() time.Time { return now }}
		if edit != nil {
			edit(cfg)
		}
		set := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{k.Public()}}
		_, err := oidc.NewVerifier(configured, set, cfg).Verify(t.Context(), signJOSE(t, "ES256", k, payload, nil))
		return err
	}
	claims := func(iss, more string) string {
		return `{"iss":"` + iss + `","aud":"c","sub":"s","exp":` + strconv.FormatInt(now.Unix()+300, 10) + more + `}`
	}
	at := func(name string, d time.Duration) string {
		return `,"` + name + `":` + strconv.FormatInt(now.Add(d).Unix(), 10)
	}
	const template = "https://a.test/{tenantid}/v2.0"
	for name, tc := range map[string]struct {
		configured, payload string
		edit                func(*oidc.Config)
		ok                  bool
		rule                string
	}{
		"nbf 5m ahead":    {issuer, claims(issuer, at("nbf", 5*time.Minute)), nil, true, "nbf"},
		"nbf 5m1s ahead":  {issuer, claims(issuer, at("nbf", 5*time.Minute+time.Second)), nil, false, "nbf"},
		"exp now":         {issuer, claims(issuer, at("exp", 0)), nil, true, "exp"},
		"exp 1s ago":      {issuer, claims(issuer, at("exp", -time.Second)), nil, false, "exp"},
		"iat 1h ahead":    {issuer, claims(issuer, at("iat", time.Hour)), nil, true, "iat"},
		"no iat":          {issuer, claims(issuer, ""), nil, true, "iat"},
		"google's alias":  {"https://accounts.google.com", claims("accounts.google.com", ""), nil, true, "iss"},
		"google reversed": {"accounts.google.com", claims("https://accounts.google.com", ""), nil, false, "iss"},
		"another alias":   {issuer, claims("a.test", ""), nil, false, "iss"},
		"a template":      {template, claims("https://a.test/t/v2.0", ""), nil, false, "iss"},
		"SkipIssuerCheck": {issuer, claims("https://b.test", ""), func(c *oidc.Config) { c.SkipIssuerCheck = true }, true, "iss"},
		"a foreign client": {
			issuer, strings.Replace(claims(issuer, ""), `"c"`, `"d"`, 1), nil, false, "aud"},
		"SkipClientIDCheck": {
			issuer, strings.Replace(claims(issuer, ""), `"c"`, `"d"`, 1), func(c *oidc.Config) { c.SkipClientIDCheck = true }, true, "aud"},
		"SkipExpiryCheck, exp": {issuer, claims(issuer, at("exp", -time.Hour)), func(c *oidc.Config) { c.SkipExpiryCheck = true }, true, "exp"},
		"SkipExpiryCheck, nbf": {issuer, claims(issuer, at("nbf", time.Hour)), func(c *oidc.Config) { c.SkipExpiryCheck = true }, true, "nbf"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := try(tc.configured, tc.payload, tc.edit); (err == nil) != tc.ok {
				t.Errorf("accepted %v (%v), measured %v with v3.22.0: look again at the check of %s in judge", err == nil, err, tc.ok, tc.rule)
			}
		})
	}

	verify := func(payload string) (*oidc.IDToken, error) {
		set := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{k.Public()}}
		return oidc.NewVerifier("", set, &oidc.Config{
			SkipIssuerCheck: true, SkipClientIDCheck: true, SkipExpiryCheck: true, SupportedSigningAlgs: []string{"ES256"},
		}).Verify(t.Context(), signJOSE(t, "ES256", k, payload, nil))
	}
	const readsPayload = "claims are read from the payload by members, never from the fields of the library"
	for name, tc := range map[string]struct {
		payload string
		as      func(*oidc.IDToken) bool
	}{
		"names ignore case":        {`{"sub":"a","SUB":"b"}`, func(id *oidc.IDToken) bool { return id.Subject == "b" }},
		"the last of two is kept":  {`{"sub":"a","sub":"b"}`, func(id *oidc.IDToken) bool { return id.Subject == "b" }},
		"null is a token":          {`null`, func(id *oidc.IDToken) bool { return id.Subject == "" }},
		"a null aud is an aud":     {`{"aud":null}`, func(id *oidc.IDToken) bool { return len(id.Audience) == 1 && id.Audience[0] == "" }},
		"a text is a time":         {`{"exp":"1"}`, func(id *oidc.IDToken) bool { return id.Expiry.Unix() == 1 }},
		"a fraction is cut":        {`{"exp":1.9}`, func(id *oidc.IDToken) bool { return id.Expiry.Unix() == 1 }},
		"an email claim is no one": {`{"email":"a@b.test"}`, func(id *oidc.IDToken) bool { return id.Subject == "" }},
	} {
		if id, err := verify(tc.payload); err != nil || !tc.as(id) {
			t.Errorf("%s: %+v, %v: %s", name, id, err, readsPayload)
		}
	}
	// What the library refuses by itself is an error after the signature was verified.
	for name, payload := range map[string]string{
		"a numeric aud": `{"aud":1}`, "a text that is no time, in capitals, beside a good one": `{"exp":1,"EXP":"x"}`,
		"a claim whose source is missing": `{"_claim_names":{"a":"b"}}`, "sources that are no object": `{"_claim_sources":1}`,
	} {
		if _, err := verify(payload); err == nil {
			t.Errorf("%s is accepted: look again at publishedKeys and the package comment", name)
		}
	}

	// go-jose takes more than one spelling of a token, and reads a set as a whole.
	raw := signJOSE(t, "ES256", k, `{}`, nil)
	jws, err := jose.ParseSignedCompact(raw[:9]+"\n"+raw[9:], []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Errorf("a newline in a token: %v: look again at peek, which refuses it", err)
	} else if _, err = jws.Verify(k.Public()); err != nil {
		t.Errorf("a newline in a token: %v", err)
	}
	good := jwk(t, k.Public(), "good", nil)
	for name, bad := range map[string]string{"an unknown kty": `{"kty":"XX"}`, "a null": `null`} {
		var set jose.JSONWebKeySet
		if err := json.Unmarshal([]byte(`{"keys":[`+good+`,`+bad+`]}`), &set); err == nil {
			t.Errorf("%s no longer fails a whole key set: look again at parseKeys, which reads key by key", name)
		}
	}
	var one jose.JSONWebKey
	if err := one.UnmarshalJSON([]byte(jwk(t, modulus(t, 1024), "k", nil))); err != nil || !one.Valid() {
		t.Errorf("RSA of 1024 bits is refused by the library (%v): the bound of parseKey is ours either way", err)
	}
	if err := one.UnmarshalJSON([]byte(jwk(t, k, "k", nil))); err != nil || one.IsPublic() {
		t.Errorf("a private key is not read (%v): look again at the types of parseKey", err)
	}
}

// Google is the one issuer for which the library accepts another spelling. This
// package accepts it because the data of the preset names it, and only then.
func TestJudge_GoogleSpellingNeedsAlias(t *testing.T) {
	t.Parallel()
	c := &Client{cfg: Config{ClockSkew: time.Minute}}
	f := flow{Nonce: repeated("n"), BegunAt: instant.UnixMicro()}
	payload := func(iss string) []byte {
		at := strconv.FormatInt(instant.Unix(), 10)
		return []byte(`{"iss":"` + iss + `","aud":"c","sub":"s","iat":` + at + `,"exp":` + at + `,"nonce":"` + f.Nonce + `"}`)
	}
	const google = "https://accounts.google.com"
	for name, tc := range map[string]struct {
		p   Provider
		iss string
		ok  bool
	}{
		"the preset": {Google(), "accounts.google.com", true}, "the preset, in full": {Google(), google, true},
		"no alias": {GenericOIDC(google), "accounts.google.com", false}, "no alias, in full": {GenericOIDC(google), google, true},
	} {
		tc.p.ClientID = "c"
		id, err := c.judge(tc.p, f, "", payload(tc.iss), instant)
		if tc.ok {
			if err != nil || id.issuer != google {
				t.Errorf("%s: issuer %q, %v", name, id.issuer, err)
			}
			continue
		}
		if reasonOf(t, err) != audit.ReasonClaims {
			t.Errorf("%s: %v", name, err)
		}
	}
}
