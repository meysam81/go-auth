package jwtx_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

func TestVerify_AcceptsEveryAlgorithm(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		token, _ := issue(t, mustIssuer[custom](t, config(s.keys)), jwtx.Claims[custom]{Subject: "u1"}, t0)
		accepted(t, v, token, "issued")
		accepted(t, v, s.token(goodPayload()), "forged with the right key")
		accepted(t, v, forge(s.sign, " "+strings.ReplaceAll(goodHeader(s.name).String(), ",", "\n,\t")+"\r\n", goodPayload().String()), "with white space")
	})
}

// Attack: the token says it needs no signature (RFC 7515 appendix A.5, RFC 7518
// section 3.6, RFC 8725 section 2.1).
func TestVerify_UnsecuredTokenRefused(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		refused(t, v, b64([]byte(`{"alg":"none"}`))+"."+b64(vectorPayload)+".", "segments", "the published token")
		_, _, old := segments(t, s.token(goodPayload()))
		for _, alg := range []string{"none", "None", "NONE", "nOnE"} {
			header := goodHeader(alg).String()
			input := b64([]byte(header)) + "." + b64([]byte(goodPayload().String()))
			refused(t, v, input+".", "segments", alg+" without a signature")
			refused(t, v, input, "segments", alg+" without a third part")
			refused(t, v, input+"."+b64(old), "alg", alg+" with the old signature")
			refused(t, v, forge(s.sign, header, goodPayload().String()), "alg", alg+" with an authentic signature")
		}
	})
}

// Attack: an HMAC made with the public key as the secret, for a verifier that
// lets the token choose the algorithm (RFC 8725 sections 2.1 and 3.1).
func TestVerify_KeyConfusionRefused(t *testing.T) {
	t.Parallel()

	ec, ed, rs := &ecKeys()[0].PublicKey, edKeys()[0].Public(), &rsaKeys()[0].PublicKey
	block := func(label string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
	}
	pkix := func(k crypto.PublicKey) []byte { return must(x509.MarshalPKIXPublicKey(k)) }
	for alg, secrets := range map[string]map[string][]byte{
		"RS256": {
			"PKIX DER": pkix(rs), "PKIX PEM": block("PUBLIC KEY", pkix(rs)), "PKIX PEM, trimmed": bytes.TrimSpace(block("PUBLIC KEY", pkix(rs))),
			"PKCS #1 DER": x509.MarshalPKCS1PublicKey(rs), "PKCS #1 PEM": block("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(rs)),
			"modulus": rs.N.Bytes(),
		},
		"ES256": {"PKIX DER": pkix(ec), "PKIX PEM": block("PUBLIC KEY", pkix(ec)), "point": must(ec.Bytes())},
		"EdDSA": {"PKIX DER": pkix(ed), "PKIX PEM": block("PUBLIC KEY", pkix(ed)), "key": ed.(ed25519.PublicKey)}, //nolint:errcheck // the type is fixed
	} {
		s := suites()[slices.IndexFunc(suites(), func(s suite) bool { return s.name == alg })]
		v := mustVerifier[custom](t, config(s.keys))
		for name, secret := range secrets {
			refused(t, v, forge(signHMAC(secret), goodHeader("HS256").String(), goodPayload().String()), "alg", alg+" key as "+name)
			refused(t, v, forge(signHMAC(secret), goodHeader(alg).String(), goodPayload().String()), "signature", alg+" key as "+name+", alg kept")
		}
		refused(t, v, forge(signHMAC(nil), goodHeader("HS256").String(), goodPayload().String()), "alg", "an empty secret")
	}
}

// The signature is authentic each time, so only the comparison of alg with the
// key's own can refuse (RFC 8725 section 3.1).
func TestVerify_AlgMustBeTheKeys(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for _, alg := range []string{
			"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "ES512", "EdDSA", "Ed25519",
			strings.ToLower(s.name), strings.ToUpper(s.name) + " ", s.name + " ", " " + s.name, s.name + `\u0000`, "",
		} {
			if alg != s.name {
				refused(t, v, forge(s.sign, goodHeader(alg).String(), goodPayload().String()), "alg", "alg "+alg)
			}
		}
	})
}

// RFC 7515 section 4.1.4, RFC 8725 section 3.10: a kid is looked up, never used
// as a path or a query.
func TestVerify_Kid(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for _, kid := range []string{"k2", "", "K1", "k1 ", "../k1", "/dev/null", `k1\"`, `k1\u0000`, "' OR 1=1 --", strings.Repeat("k", 4000)} {
			refused(t, v, forge(s.sign, goodHeader(s.name).with("kid", `"`+kid+`"`).String(), goodPayload().String()), "kid", "kid "+kid)
		}
		refused(t, v, forge(s.sign, goodHeader(s.name).without("kid").String(), goodPayload().String()), "header", "no kid")
	})

	v := mustVerifier[custom](t, config(mustSet(t,
		active("k1", jwtx.ES256, ecKeys()[0]), verifyOnly("k2", jwtx.ES256, ecKeys()[1]), verifyOnly("k3", jwtx.EdDSA, edKeys()[0]))))
	swapped := func(alg, kid string, sign signFunc) string {
		return forge(sign, goodHeader(alg).with("kid", `"`+kid+`"`).String(), goodPayload().String())
	}
	accepted(t, v, swapped("ES256", "k2", signES256(ecKeys()[1])), "k2 by its own key")
	refused(t, v, swapped("ES256", "k2", signES256(ecKeys()[0])), "signature", "k1's signature under the kid of k2")
	refused(t, v, swapped("ES256", "k3", signES256(ecKeys()[0])), "alg", "k1's signature under the kid of a key of another algorithm")
	refused(t, v, swapped("EdDSA", "k3", signES256(ecKeys()[0])), "signature", "k1's signature as an EdDSA one")
	refused(t, v, swapped("EdDSA", "k1", signEdDSA(edKeys()[0])), "alg", "k3's signature under the kid of k1")
}

// Attack: a token of one kind presented where another is expected (RFC 8725
// sections 2.8, 3.11 and 3.12).
func TestVerify_CrossFamilyRefused(t *testing.T) {
	t.Parallel()

	for _, s := range suites()[1:] {
		v, cfg := mustVerifier[custom](t, config(s.keys)), config(s.keys)
		cfg.Family = "refresh"
		token, _ := issue(t, mustIssuer[custom](t, cfg), jwtx.Claims[custom]{Subject: "u1"}, t0)
		accepted(t, mustVerifier[custom](t, cfg), token, "its own family")
		refused(t, v, token, "typ", s.name+": another family over the same keys")
	}
	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for _, typ := range []string{"JWT", "jwt", "at+jwt", family, "application/" + family + "+jwt", "ACCESS+JWT", family + "+JWT", family + "+jwt ", ""} {
			refused(t, v, forge(s.sign, goodHeader(s.name).with("typ", `"`+typ+`"`).String(), goodPayload().String()), "typ", "typ "+typ)
		}
	})
	// Two ring families also have two subkeys, which a forged typ does not change:
	// each verifier takes the tag of its own family and refuses the other's.
	ring := mustRing(t, ringKey("k1", 0, keyring.Active))
	for _, name := range []string{family, "refresh"} {
		cfg := config(mustRingKeys(t, ring, name))
		cfg.Family = name
		v, header := mustVerifier[custom](t, cfg), goodHeader("HS256").with("typ", `"`+name+`+jwt"`).String()
		for _, signs := range []string{family, "refresh"} {
			token := forge(rawTag(ringSecrets()[0], signs), header, goodPayload().String())
			if signs == name {
				accepted(t, v, token, "the subkey of "+name)
				continue
			}
			refused(t, v, token, "signature", "the subkey of "+signs+" at "+name)
		}
	}
}

// RFC 7515 sections 4 and 4.1.11: a header this package does not write is one it
// does not understand.
func TestVerify_HeaderExactMembers(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		header := func(o object, what string) {
			t.Helper()
			refused(t, v, forge(s.sign, o.String(), goodPayload().String()), "header", what)
		}
		good := goodHeader(s.name)
		for _, name := range []string{"crit", "jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256", "cty", "b64", "zip", "enc", "Alg", "KID", "nonce", ""} {
			for _, value := range []string{`"x"`, `["exp"]`, "null", "true"} {
				header(good.add(name, value), "extra "+name)
				header(append(object{{name, value}}, good...), "extra "+name+" first")
			}
		}
		for _, name := range []string{"alg", "kid", "typ"} {
			header(good.without(name), "no "+name)
			header(good.rename(name, strings.ToUpper(name)), name+" in upper case")
			header(good.rename(name, name, strings.ToUpper(name)), name+" in both cases")
			for _, value := range []string{"1", "null", "[" + good.value(name) + "]", `{"a":` + good.value(name) + "}", "true"} {
				header(good.with(name, value), name+" as "+value)
			}
		}
	})
}

// RFC 7515 appendix E: an extension that is not understood must refuse.
func TestVerify_CritVectorRefused(t *testing.T) {
	t.Parallel()

	const crit = `"crit":["http://example.invalid/UNDEFINED"],` + "\r\n" + ` "http://example.invalid/UNDEFINED":true`
	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		refused(t, v, b64([]byte(`{"alg":"none",`+"\r\n "+crit+"\r\n}"))+"."+b64([]byte("FAIL"))+".", "segments", "the published token")
		header := strings.TrimSuffix(goodHeader(s.name).String(), "}")
		refused(t, v, forge(s.sign, header+","+crit+"}", goodPayload().String()), "header", "its header with an authentic signature")
	})
}

// Attack: the token brings its own key (RFC 8725 section 3.10, the class of
// CVE-2018-0114).
func TestVerify_EmbeddedKeyRefused(t *testing.T) {
	t.Parallel()

	v := mustVerifier[custom](t, config(suites()[1].keys))
	point := must(ecKeys()[1].PublicKey.Bytes())
	jwk := `{"kty":"EC","crv":"P-256","x":"` + b64(point[1:33]) + `","y":"` + b64(point[33:]) + `","kid":"k1"}`
	for _, kid := range []string{"k1", "evil"} {
		header := goodHeader("ES256").with("kid", `"`+kid+`"`)
		refused(t, v, forge(signES256(ecKeys()[1]), header.add("jwk", jwk).String(), goodPayload().String()), "header", "jwk under the kid "+kid)
		refused(t, v, forge(signES256(ecKeys()[1]), header.add("jku", `"https://evil.example/keys"`).String(), goodPayload().String()), "header", "jku under the kid "+kid)
	}
	refused(t, v, forge(signES256(ecKeys()[1]), goodHeader("ES256").String(), goodPayload().String()), "signature", "another key under a known kid")
}

// Attack: two readers of one header take different members (RFC 7515 section 4).
func TestVerify_DuplicateHeaderMemberRefused(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		good := goodHeader(s.name)
		for name, escaped := range map[string]string{"alg": `\u0061lg`, "kid": `\u006bid`, "typ": `t\u0079p`} {
			own, missing := good.value(name), "typ"
			if name == missing {
				missing = "kid"
			}
			for what, o := range map[string]object{
				"equal":              good.add(name, own),
				"other after":        good.add(name, `"none"`),
				"other before":       append(object{{name, `"none"`}}, good...),
				"escaped after":      good.add(escaped, `"none"`),
				"escaped before":     append(object{{escaped, `"none"`}}, good...),
				"instead of another": good.without(missing).add(name, own),
			} {
				refused(t, v, forge(s.sign, o.String(), goodPayload().String()), "header", name+" twice, "+what)
			}
		}
	})
}

// notObjects are texts that are not one JSON object, made from one that is.
func notObjects(good string) map[string]string {
	inner := strings.TrimSuffix(strings.TrimPrefix(good, "{"), "}")
	return map[string]string{
		"null": "null", "an array": "[" + good + "]", "an array of names and values": "[" + strings.ReplaceAll(inner, `":`, `",`) + "]", "a string": `"x"`, "a number": "1", "true": "true", "a space": " ",
		"truncated": strings.TrimSuffix(good, "}"), "cut in half": good[:len(good)/2], "an open brace": "{", "two objects": good + good,
		"two objects, a space": good + " " + good, "bytes after": good + "x", "a brace after": good + "}", "a NUL after": good + "\x00",
		"a comma at the end": "{" + inner + ",}", "a comma at the start": "{," + inner + "}", "a missing comma": strings.Replace(good, `,"`, ` "`, 1),
		"a missing colon": strings.Replace(good, `":`, `" `, 1), "a missing value": "{" + inner + `,"x":}`, "a bare name": "{x:1," + inner + "}",
		"a number as a name": "{1:1," + inner + "}", "a wrong bracket": "{" + inner + "]", "a comment": "{/**/" + inner + "}",
		"single quotes": strings.ReplaceAll(good, `"`, `'`), "a control byte in a name": "{\"a\nb\":1," + inner + "}",
	}
}

// RFC 7515 section 4, RFC 7519 section 7.2: the header is one JSON object.
func TestVerify_HeaderMustBeOneObject(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for name, header := range notObjects(goodHeader(s.name).String()) {
			refused(t, v, forge(s.sign, header, goodPayload().String()), "header", name)
		}
	})
}

// wide writes s in UTF-16 or UTF-32, with or without a byte order mark.
func wide(s string, order binary.AppendByteOrder, size int, mark bool) string {
	if mark {
		s = "\ufeff" + s
	}
	var out []byte
	for _, r := range s {
		if size == 4 {
			out = order.AppendUint32(out, uint32(r))
			continue
		}
		for _, u := range utf16.AppendRune(nil, r) {
			out = order.AppendUint16(out, u)
		}
	}
	return string(out)
}

// encodings are other encodings of one text.
func encodings(s string) map[string]string {
	out := map[string]string{"UTF-8 with a mark": "\ufeff" + s}
	for name, order := range map[string]binary.AppendByteOrder{"big": binary.BigEndian, "little": binary.LittleEndian} {
		for _, size := range []int{2, 4} {
			for _, mark := range []bool{false, true} {
				out[fmt.Sprintf("UTF-%d %s endian, mark %v", 8*size, name, mark)] = wide(s, order, size, mark)
			}
		}
	}
	return out
}

// invalidUTF8 are byte sequences that encoding/json would read as U+FFFD.
var invalidUTF8 = map[string]string{
	"a lone 0xff": "\xff", "a lone continuation byte": "\x80", "a truncated sequence": "\xe2\x82", "an overlong slash": "\xc0\xaf", "an encoded surrogate": "\xed\xa0\x80",
}

// Attack: two encodings, two readings (RFC 8725 sections 2.6 and 3.7, RFC 7515
// section 5.2).
func TestVerify_NonUTF8HeaderRefused(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		good := goodHeader(s.name)
		for name, header := range encodings(good.String()) {
			refused(t, v, forge(s.sign, header, goodPayload().String()), "header", name)
		}
		for name, bad := range invalidUTF8 {
			for _, member := range []string{"alg", "kid", "typ"} {
				value := strings.TrimSuffix(good.value(member), `"`) + bad + `"`
				refused(t, v, forge(s.sign, good.with(member, value).String(), goodPayload().String()), "header", name+" in "+member)
			}
			refused(t, v, forge(s.sign, good.rename("typ", "typ"+bad).String(), goodPayload().String()), "header", name+" in a name")
		}
	})
}

// RFC 7515 section 7.1: exactly three parts, none empty.
func TestVerify_Segments(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		token := s.token(goodPayload())
		p := strings.Split(token, ".")
		for name, bad := range map[string]string{
			"empty": "", "one dot": ".", "two dots": "..", "one part": p[0], "two parts": p[0] + "." + p[1], "no header": "." + p[1] + "." + p[2],
			"no payload": p[0] + ".." + p[2], "no signature": p[0] + "." + p[1] + ".", "four parts": token + "." + p[2],
			"five parts, as an encrypted token": strings.Join([]string{p[0], p[1], p[1], p[1], p[2]}, "."),
			"a leading dot":                     "." + token, "a trailing dot": token + ".", "only dots": strings.Repeat(".", 8000),
			"the general JSON form":   `{"payload":"` + p[1] + `","signatures":[{"protected":"` + p[0] + `","signature":"` + p[2] + `"}]}`,
			"the flattened JSON form": `{"payload":"` + p[1] + `","protected":"` + p[0] + `","signature":"` + p[2] + `"}`,
		} {
			refused(t, v, bad, "segments", name)
		}
	})
}

const urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789-_"

// Attack: many spellings of one token pass a denylist or a cache by its bytes
// (RFC 7515 section 2 and appendix C). Go's decoder skips CR and LF, also in
// strict mode.
func TestVerify_OneSpellingPerToken(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		token := s.token(goodPayload())
		for i := range 3 {
			change := func(f func(part string) string) string {
				p := strings.Split(token, ".")
				p[i] = f(p[i])
				return strings.Join(p, ".")
			}
			for _, bad := range []string{"=", "==", "\r", "\n", "\r\n", " ", "\t", "+", "/", "\x00", "\u00e9", "\x80", "%", ",", ":", "@", "[", "^", "`", "{", "~", "\u0100"} {
				where := fmt.Sprintf("%q in part %d", bad, i)
				refused(t, v, change(func(p string) string { return p + bad }), "alphabet", where+", at the end")
				refused(t, v, change(func(p string) string { return bad + p }), "alphabet", where+", at the start")
				refused(t, v, change(func(p string) string { return p[:5] + bad + p[5:] }), "alphabet", where+", inside")
			}
			refused(t, v, change(func(p string) string { return p[:len(p)/4*4] + "A" }), "encoding", fmt.Sprintf("part %d of length 1 mod 4", i))
		}
		for name, bad := range map[string]string{
			"a space before": " " + token, "a space after": token + " ", "a newline after": token + "\n", "a scheme": "Bearer " + token, "quotes": `"` + token + `"`,
		} {
			refused(t, v, bad, "alphabet", name)
		}
	})

	// White space after the object moves each length through 0, 1 and 2 mod 3, so
	// every count of unused bits is met.
	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		seen := map[int]bool{}
		for pad := range 3 {
			token := forge(s.sign, goodHeader(s.name).String()+strings.Repeat(" ", pad), goodPayload().String()+strings.Repeat(" ", pad))
			accepted(t, v, token, "padded with spaces")
			for i, part := range strings.Split(token, ".") {
				free := map[int]int{0: 0, 2: 4, 3: 2}[len(part)%4]
				seen[free] = true
				last := strings.IndexByte(urlAlphabet, part[len(part)-1])
				for bits := 1; bits < 1<<free; bits++ {
					p := strings.Split(token, ".")
					p[i] = part[:len(part)-1] + string(urlAlphabet[last|bits])
					refused(t, v, strings.Join(p, "."), "encoding", fmt.Sprintf("part %d with the unused bits %b", i, bits))
				}
			}
		}
		if len(seen) != 3 {
			t.Errorf("met the counts of unused bits %v, want 0, 2 and 4", seen)
		}
	})
}

// RFC 7515 section 7.1: each part is encoded once, and a reader that decodes
// until it understands has two readings of one token.
func TestVerify_DoublyEncodedRefused(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		token := s.token(goodPayload())
		header, payload := goodHeader(s.name).String(), goodPayload().String()
		p := strings.Split(token, ".")
		refused(t, v, b64([]byte(token)), "segments", "the whole token")
		refused(t, v, strings.ReplaceAll(token, ".", "%2E"), "segments", "percent-encoded dots")
		refused(t, v, token+"%3D", "alphabet", "percent-encoded padding")
		refused(t, v, forge(s.sign, b64([]byte(header)), payload), "header", "the header")
		refused(t, v, forge(s.sign, header, b64([]byte(payload))), "payload", "the payload")
		refused(t, v, forge(s.sign, header, string(must(json.Marshal(payload)))), "payload", "the payload as a string")
		refused(t, v, p[0]+"."+p[1]+"."+b64([]byte(p[2])), "signature", "the signature")
	})
}

// sized is an authentic token of exactly n bytes.
func (s *suite) sized(tb testing.TB, n int) string {
	tb.Helper()
	enc := func(b string) int { return (len(b)*8 + 5) / 6 }
	_, _, sig := segments(tb, s.token(goodPayload()))
	for pad := range 4 {
		header := goodHeader(s.name).String() + strings.Repeat(" ", pad)
		body := goodPayload().String()
		for fill := n*3/4 - len(header) - len(body) - len(sig) - 8; ; fill++ {
			payload := body + strings.Repeat(" ", fill)
			size := enc(header) + enc(payload) + enc(string(sig)) + 2
			if size == n {
				return forge(s.sign, header, payload)
			}
			if size > n {
				break
			}
		}
	}
	tb.Fatalf("no token of %d bytes", n)
	return ""
}

// Attack: a token that is all work for its reader (CWE-400).
func TestVerify_SizeLimit(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		accepted(t, v, s.sized(t, 8191), "8191 bytes")
		accepted(t, v, s.sized(t, 8192), "8192 bytes")
		refused(t, v, s.sized(t, 8193), "size", "8193 bytes")
		refused(t, v, s.sized(t, 8196), "size", "8196 bytes")
		refused(t, v, strings.Repeat("a", 1<<20), "size", "1 MiB")
		refused(t, v, strings.Repeat(".", 1<<20), "size", "1 MiB of dots")
	})
}

// Attack: a token of the full size whose header has a thousand members, or that
// is nothing but dots, costs its reader far more than its bytes (CWE-400).
//
//nolint:paralleltest // it counts what the whole process allocates
func TestVerify_RefusalCostIsBounded(t *testing.T) {
	const runs, limit = 50, 64 << 10
	s := suites()[0]
	v := mustVerifier[custom](t, config(s.keys))
	members := goodHeader(s.name)
	for n := range 700 {
		members = members.add(strconv.Itoa(n), "1")
	}
	for name, tc := range map[string]struct{ token, reason string }{
		"members":           {forge(s.sign, members.String(), "{}"), "header"},
		"one deep member":   {forge(s.sign, goodHeader(s.name).add("a", strings.Repeat("[", 2500)+strings.Repeat("]", 2500)).String(), "{}"), "header"},
		"nothing but dots":  {strings.Repeat(".", 8192), "segments"},
		"a part and a tail": {s.token(goodPayload()) + strings.Repeat(".", 7000), "segments"},
	} {
		secret := keyring.NewSecret(tc.token)
		refused(t, v, tc.token, tc.reason, name)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			if _, err := v.Verify(secret, t0); err == nil {
				t.Fatalf("%s: accepted", name)
			}
		}
		runtime.ReadMemStats(&after)
		if got := (after.TotalAlloc - before.TotalAlloc) / runs; got > limit {
			t.Errorf("%s: a refusal of %d bytes allocates %d bytes, want at most %d", name, len(tc.token), got, limit)
		}
	}
}

// Attack: a short tag is guessed (CWE-328), a wrong length panics or is cut.
func TestVerify_SignatureLength(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		token := s.token(goodPayload())
		_, _, sig := segments(t, token)
		input := token[:strings.LastIndexByte(token, '.')+1]
		refused(t, v, input, "segments", "no signature")
		for name, bad := range map[string][]byte{
			"one byte": {0}, "one byte short": sig[:len(sig)-1], "one byte long": append(bytes.Clone(sig), 0), "a zero in front": append([]byte{0}, sig...),
			"a zero between the halves": slices.Concat(sig[:len(sig)/2], []byte{0}, sig[len(sig)/2:]),
			"twice":                     append(bytes.Clone(sig), sig...), "half": sig[:len(sig)/2], "zeros": make([]byte, len(sig)), "ones": bytes.Repeat([]byte{0xff}, len(sig)),
		} {
			refused(t, v, input+b64(bad), "signature", name)
		}
		if s.name == "HS256" {
			for n := 1; n < len(sig); n++ {
				refused(t, v, input+b64(sig[:n]), "signature", fmt.Sprintf("%d bytes of the tag", n))
			}
		}
	})
}

// resign replaces the signature of an authentic token with f of it.
func (s *suite) resign(t *testing.T, f func(input, sig []byte) []byte) string {
	t.Helper()
	token := s.token(goodPayload())
	_, _, sig := segments(t, token)
	input := token[:strings.LastIndexByte(token, '.')]
	return input + "." + b64(f([]byte(input), sig))
}

func halves(sig []byte) (r, s *big.Int) {
	return new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
}

// RFC 7518 section 3.4, and the class of CVE-2022-21449: a signature of zeros
// that verifies for every message.
func TestVerify_ECDSASignatureForm(t *testing.T) {
	t.Parallel()

	es := suites()[1]
	v := mustVerifier[custom](t, config(es.keys))
	refused(t, v, es.resign(t, func(_, sig []byte) []byte {
		r, s := halves(sig)
		return must(asn1.Marshal(struct{ R, S *big.Int }{r, s}))
	}), "signature", "DER")
	refused(t, v, es.resign(t, func(_, sig []byte) []byte { return append(bytes.Clone(sig[32:]), sig[:32]...) }), "signature", "R and S swapped")
	zero, one, n := new(big.Int), big.NewInt(1), elliptic.P256().Params().N
	past := new(big.Int).Add(n, one)
	for _, x := range []*big.Int{zero, n, past} {
		refused(t, v, es.resign(t, func(_, sig []byte) []byte { _, s := halves(sig); return fixedWidth(x, s) }), "signature", "r = "+x.String())
		refused(t, v, es.resign(t, func(_, sig []byte) []byte { r, _ := halves(sig); return fixedWidth(r, x) }), "signature", "s = "+x.String())
		for _, y := range []*big.Int{zero, one, n, past} {
			refused(t, v, es.resign(t, func(_, _ []byte) []byte { return fixedWidth(x, y) }), "signature", "r, s = "+x.String()+", "+y.String())
		}
	}
}

// Two signatures verify for one ECDSA token, so its bytes are not an identifier
// and its jti is. This holds what the package documents.
func TestVerify_ECDSATwinIsKnown(t *testing.T) {
	t.Parallel()

	es := suites()[1]
	v := mustVerifier[custom](t, config(es.keys))
	twin := es.resign(t, func(_, sig []byte) []byte {
		r, s := halves(sig)
		return fixedWidth(r, s.Sub(elliptic.P256().Params().N, s))
	})
	if c := accepted(t, v, twin, "(r, n - s)"); c.ID != "t1" {
		t.Errorf("the twin carries the id %q", c.ID)
	}
}

// RFC 8032 section 5.1.7: S is below the group order, or one signature has two forms.
func TestVerify_EdDSANonCanonicalRefused(t *testing.T) {
	t.Parallel()

	ed := suites()[2]
	order := new(big.Int).SetBytes([]byte{0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed})
	order.SetBit(order, 252, 1)
	refused(t, mustVerifier[custom](t, config(ed.keys)), ed.resign(t, func(input, sig []byte) []byte {
		half := bytes.Clone(sig[32:])
		slices.Reverse(half)
		sum := new(big.Int).SetBytes(half)
		sum.Add(sum, order).FillBytes(half)
		slices.Reverse(half)
		out := append(bytes.Clone(sig[:32]), half...)
		// The same S under the group order is the signature itself.
		if !ed25519.Verify(edKeys()[0].Public().(ed25519.PublicKey), input, sig) || bytes.Equal(out, sig) { //nolint:errcheck // the type is fixed
			t.Error("the test does not start from a valid signature")
		}
		return out
	}), "signature", "S + L")
}

// RFC 8017 section 8.2.2: one padding, one digest, and a signature below the
// modulus and as long as it.
func TestVerify_RSASignatureForms(t *testing.T) {
	t.Parallel()

	rs, private := suites()[3], rsaKeys()[0]
	v := mustVerifier[custom](t, config(rs.keys))
	refused(t, v, rs.resign(t, func(input, _ []byte) []byte {
		sum := sha256.Sum256(input)
		return must(rsa.SignPSS(rand.Reader, private, crypto.SHA256, sum[:], nil))
	}), "signature", "PSS")
	refused(t, v, rs.resign(t, func(input, _ []byte) []byte {
		sum := sha512.Sum384(input)
		return must(rsa.SignPKCS1v15(nil, private, crypto.SHA384, sum[:]))
	}), "signature", "SHA-384")
	refused(t, v, rs.resign(t, func(_, sig []byte) []byte {
		return new(big.Int).Add(new(big.Int).SetBytes(sig), private.N).FillBytes(make([]byte, 257))
	}), "signature", "the signature plus the modulus")
}

// RFC 7515 section 5.2: the signature covers every bit of the header and of the
// payload.
func TestVerify_EveryBitFlip(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		header, payload, sig := segments(t, s.token(goodPayload()))
		for n, part := range [][]byte{header, payload, sig} {
			if s.name == "RS256" && n < 2 {
				continue
			}
			for bit := range len(part) * 8 {
				part[bit/8] ^= 1 << (bit % 8)
				token := b64(header) + "." + b64(payload) + "." + b64(sig)
				if _, err := v.Verify(keyring.NewSecret(token), t0); err == nil {
					t.Errorf("accepted with bit %d of part %d flipped", bit, n)
				}
				part[bit/8] ^= 1 << (bit % 8)
			}
		}
		accepted(t, v, b64(header)+"."+b64(payload)+"."+b64(sig), "nothing flipped")
	})
}

// A payload is not read before its signature holds (RFC 8725 section 3.3), so
// nobody without the key learns what a verifier expects.
func TestVerify_PayloadUnreadBeforeSignature(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for _, payload := range []string{
			"not JSON", goodPayload().with("aud", `"other"`).String(), goodPayload().with("exp", unix(t0.Add(-1))).String(), goodPayload().String(),
		} {
			refused(t, v, forge(s.other, goodHeader(s.name).String(), payload), "signature", payload)
		}
	})
}

// RFC 7515 appendix A.1, the token of RFC 7519 section 3.1: it names no key and
// no family.
func TestVerify_VectorA1Refused(t *testing.T) {
	t.Parallel()

	token := b64(vectorA1Header) + "." + b64(vectorPayload) + "." + b64(vectorA1Tag)
	eachSuite(t, func(t *testing.T, _ suite, v *jwtx.Verifier[custom]) {
		refused(t, v, token, "header", "the published token")
	})
}
