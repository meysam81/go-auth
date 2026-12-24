package jwtx_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// signFunc signs an input as one algorithm does, with the standard library and
// nothing of the package under test.
type signFunc func(input []byte) []byte

func signES256(k *ecdsa.PrivateKey) signFunc {
	return func(input []byte) []byte {
		sum := sha256.Sum256(input)
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			panic(err)
		}
		return fixedWidth(r, s)
	}
}

func fixedWidth(r, s *big.Int) []byte {
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func signEdDSA(k ed25519.PrivateKey) signFunc {
	return func(input []byte) []byte { return ed25519.Sign(k, input) }
}

func signRS256(k *rsa.PrivateKey) signFunc {
	return func(input []byte) []byte {
		sum := sha256.Sum256(input)
		return must(rsa.SignPKCS1v15(nil, k, crypto.SHA256, sum[:]))
	}
}

func signHMAC(secret []byte) signFunc {
	return func(input []byte) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write(input)
		return mac.Sum(nil)
	}
}

// rawTag signs as a ring key does: HMAC-SHA-256 under the subkey that
// HKDF-SHA-256 derives from the master secret for one family.
func rawTag(secret []byte, name string) signFunc {
	return signHMAC(must(hkdf.Key(sha256.New, secret, nil, "go-auth/keyring/v1/mac/jwtx."+name, 32)))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// forge signs any header and payload, so the signature is authentic and only
// the check a test names can refuse.
func forge(sign signFunc, header, payload string) string {
	input := b64([]byte(header)) + "." + b64([]byte(payload))
	return input + "." + b64(sign([]byte(input)))
}

// suite is one algorithm: a set with the signing key k1, the right way to sign
// for it, and a key of the same type that is not in the set.
type suite struct {
	name        string
	keys        *jwtx.KeySet
	sign, other signFunc
}

var suites = sync.OnceValue(func() []suite {
	ec, ed, rs := ecKeys(), edKeys(), rsaKeys()
	ring := must(keyring.New(ringKey("k1", 0, keyring.Active)))
	return []suite{
		{"HS256", must(jwtx.RingKeys(ring, family)), rawTag(ringSecrets()[0], family), rawTag(ringSecrets()[1], family)},
		{"ES256", must(jwtx.NewKeySet(active("k1", jwtx.ES256, ec[0]))), signES256(ec[0]), signES256(ec[1])},
		{"EdDSA", must(jwtx.NewKeySet(active("k1", jwtx.EdDSA, ed[0]))), signEdDSA(ed[0]), signEdDSA(ed[1])},
		{"RS256", must(jwtx.NewKeySet(active("k1", jwtx.RS256, rs[0]))), signRS256(rs[0]), signRS256(rs[1])},
	}
})

// eachSuite runs f once per algorithm.
func eachSuite(t *testing.T, f func(t *testing.T, s suite, v *jwtx.Verifier[custom])) {
	t.Helper()
	for _, s := range suites() {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			f(t, s, mustVerifier[custom](t, config(s.keys)))
		})
	}
}

func mustVerifier[T any](tb testing.TB, cfg jwtx.Config) *jwtx.Verifier[T] {
	tb.Helper()
	v, err := jwtx.NewVerifier[T](cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return v
}

func mustIssuer[T any](tb testing.TB, cfg jwtx.Config) *jwtx.Issuer[T] {
	tb.Helper()
	i, err := jwtx.NewIssuer[T](cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return i
}

// t0 is the instant of every test token.
var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// object is a JSON object as a list of members, so a test can repeat, drop,
// misspell or mistype one. A name and a value are written as they are.
type object []struct{ name, value string }

func (o object) String() string {
	out := make([]string, len(o))
	for i, m := range o {
		out[i] = `"` + m.name + `":` + m.value
	}
	return "{" + strings.Join(out, ",") + "}"
}

// with replaces the first member of that name, or adds one at the end.
func (o object) with(name, value string) object {
	out := slices.Clone(o)
	for i := range out {
		if out[i].name == name {
			out[i].value = value
			return out
		}
	}
	return out.add(name, value)
}

// add puts one more member at the end.
func (o object) add(name, value string) object {
	return append(slices.Clone(o), object{{name, value}}...)
}

func (o object) without(name string) object { return o.rename(name) }

// rename puts the member back once under each new name.
func (o object) rename(name string, to ...string) object {
	var out object
	for _, m := range o {
		if m.name != name {
			out = append(out, m)
			continue
		}
		for _, n := range to {
			out = append(out, object{{n, m.value}}...)
		}
	}
	return out
}

func (o object) value(name string) string {
	return o[slices.IndexFunc(o, func(m struct{ name, value string }) bool { return m.name == name })].value
}

func goodHeader(alg string) object {
	return object{{"alg", `"` + alg + `"`}, {"kid", `"k1"`}, {"typ", `"` + family + `+jwt"`}}
}

func unix(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

func goodPayload() object {
	return object{
		{"iss", `"` + issuer + `"`}, {"aud", `"` + audience + `"`}, {"sub", `"u1"`}, {"jti", `"t1"`},
		{"iat", unix(t0)}, {"exp", unix(t0.Add(lifetime))}, {"gav", "1"},
	}
}

// token is an authentic token of s with any payload.
func (s *suite) token(payload object) string {
	return forge(s.sign, goodHeader(s.name).String(), payload.String())
}

// accepted verifies a token at t0.
func accepted[T any](tb testing.TB, v *jwtx.Verifier[T], token, what string) jwtx.Claims[T] {
	tb.Helper()
	c, err := v.Verify(keyring.NewSecret(token), t0)
	if err != nil {
		tb.Fatalf("%s: Verify = %v; want it accepted", what, err)
	}
	return c
}

// refusedAt wants the one sentinel, the named check and zero claims.
func refusedAt[T any](tb testing.TB, v *jwtx.Verifier[T], token string, now time.Time, reason, what string) {
	tb.Helper()
	c, err := v.Verify(keyring.NewSecret(token), now)
	if !errors.Is(err, jwtx.ErrInvalidToken) {
		tb.Errorf("%s: Verify = %v; want ErrInvalidToken", what, err)
		return
	}
	if got := strings.TrimPrefix(err.Error(), "jwtx: invalid token: "); got != reason {
		tb.Errorf("%s: refused by the check %q, want %q", what, got, reason)
	}
	if !reflect.DeepEqual(c, jwtx.Claims[T]{}) {
		tb.Errorf("%s: refused with claims %+v", what, c)
	}
}

func refused[T any](tb testing.TB, v *jwtx.Verifier[T], token, reason, what string) {
	tb.Helper()
	refusedAt(tb, v, token, t0, reason, what)
}

// segments decodes the three parts of a token.
func segments(tb testing.TB, token string) (header, payload, signature []byte) {
	tb.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		tb.Fatalf("a token of %d parts", len(parts))
	}
	var out [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.Strict().DecodeString(p)
		if err != nil {
			tb.Fatal(err)
		}
		out[i] = b
	}
	return out[0], out[1], out[2]
}
