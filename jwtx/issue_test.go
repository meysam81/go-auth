package jwtx_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

func issue[T any](tb testing.TB, i *jwtx.Issuer[T], c jwtx.Claims[T], now time.Time) (string, jwtx.Claims[T]) {
	tb.Helper()
	token, written, err := i.Issue(c, now)
	if err != nil {
		tb.Fatalf("Issue: %v", err)
	}
	return token.Reveal(), written
}

// notIssued wants a plain error that holds want, no token and zero claims.
func notIssued[T any](tb testing.TB, i *jwtx.Issuer[T], c jwtx.Claims[T], now time.Time, want string) {
	tb.Helper()
	notIssuedFor(tb, i, c, now, want, nil)
}

// notIssuedFor also wants cause in the chain of the error.
func notIssuedFor[T any](tb testing.TB, i *jwtx.Issuer[T], c jwtx.Claims[T], now time.Time, want string, cause error) {
	tb.Helper()
	token, written, err := i.Issue(c, now)
	if err == nil || errors.Is(err, jwtx.ErrInvalidToken) || !strings.HasPrefix(err.Error(), "jwtx: ") || !strings.Contains(err.Error(), want) {
		tb.Errorf("Issue = %v; want an error that holds %q and is not ErrInvalidToken", err, want)
	}
	if !token.IsZero() || !reflect.DeepEqual(written, jwtx.Claims[T]{}) {
		tb.Errorf("Issue refused with token %v and claims %+v", !token.IsZero(), written)
	}
	if cause != nil && !errors.Is(err, cause) {
		tb.Errorf("error %v does not hold its cause", err)
	}
}

func fullClaims() jwtx.Claims[custom] {
	return jwtx.Claims[custom]{
		Subject: "u1", ID: "t1", SessionID: "s1",
		IssuedAt:  time.Unix(1, 0),
		ExpiresAt: t0.Add(90*time.Second + 5).In(time.FixedZone("", 3600)),
		NotBefore: t0.Add(-time.Hour), AuthTime: t0.Add(-time.Minute + 1),
		Methods: []amr.Method{amr.PWD, amr.OTP},
		Custom:  custom{Role: "a&b", Level: 3},
	}
}

func TestIssue_HeaderAndPayloadExact(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, _ *jwtx.Verifier[custom]) {
		token, _ := issue(t, mustIssuer[custom](t, config(s.keys)), fullClaims(), t0)
		header, payload, _ := segments(t, token)
		if want := goodHeader(s.name).String(); string(header) != want {
			t.Errorf("header %s, want %s", header, want)
		}
		want := object{
			{"iss", `"` + issuer + `"`}, {"aud", `"` + audience + `"`}, {"sub", `"u1"`}, {"jti", `"t1"`}, {"sid", `"s1"`},
			{"iat", unix(t0)}, {"exp", unix(t0.Add(90 * time.Second))}, {"nbf", unix(t0.Add(-time.Hour))},
			{"auth_time", unix(t0.Add(-time.Minute))}, {"amr", `["pwd","otp"]`}, {"gav", "1"},
			{"role", `"a\u0026b"`}, {"level", "3"},
		}.String()
		if string(payload) != want {
			t.Errorf("payload %s, want %s", payload, want)
		}

		token, _ = issue(t, mustIssuer[struct{}](t, config(s.keys)), jwtx.Claims[struct{}]{Subject: "u1", ID: "t1"}, t0)
		if _, payload, _ := segments(t, token); string(payload) != goodPayload().String() {
			t.Errorf("payload %s, want %s", payload, goodPayload())
		}
	})
}

// A second computation that shares no code pins the subkey, the signing input
// and the encoding of a ring token.
func TestIssue_HS256KnownAnswer(t *testing.T) {
	t.Parallel()

	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	ring := mustRing(t, keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})
	i := mustIssuer[custom](t, config(mustRingKeys(t, ring, family)))
	token, _ := issue(t, i, fullClaims(), t0)
	at := strings.LastIndexByte(token, '.')
	if want := b64(rawTag(secret, family)([]byte(token[:at]))); token[at+1:] != want {
		t.Errorf("signature %s, want %s", token[at+1:], want)
	}
}

func TestIssue_SignatureVerifiesIndependently(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, _ *jwtx.Verifier[custom]) {
		token, _ := issue(t, mustIssuer[custom](t, config(s.keys)), fullClaims(), t0)
		input := []byte(token[:strings.LastIndexByte(token, '.')])
		_, _, sig := segments(t, token)
		sum := sha256.Sum256(input)
		ok := map[string]func() bool{
			"HS256": func() bool { return bytes.Equal(sig, s.sign(input)) },
			"ES256": func() bool {
				return len(sig) == 64 && ecdsa.Verify(&ecKeys()[0].PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
			},
			"EdDSA": func() bool { return ed25519.Verify(edKeys()[0].Public().(ed25519.PublicKey), input, sig) }, //nolint:errcheck // the type is fixed
			"RS256": func() bool { return rsa.VerifyPKCS1v15(&rsaKeys()[0].PublicKey, crypto.SHA256, sum[:], sig) == nil },
		}
		if !ok[s.name]() {
			t.Error("the standard library refuses the signature")
		}
	})
}

func TestIssue_ReturnsClaimsAsWritten(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		i := mustIssuer[custom](t, config(s.keys))
		for name, c := range map[string]jwtx.Claims[custom]{
			"every field":    fullClaims(),
			"required only":  {Subject: "u1"},
			"empty methods":  {Subject: "u1", Methods: []amr.Method{}},
			"epoch as times": {Subject: "u1", NotBefore: time.Unix(0, 0), AuthTime: time.Unix(0, 5)},
		} {
			given := c
			given.Methods = append([]amr.Method(nil), c.Methods...)
			token, written := issue(t, i, c, t0.Add(999*time.Millisecond))
			if len(c.Methods) > 0 && !reflect.DeepEqual(c, given) {
				t.Errorf("%s: Issue changed its argument", name)
			}
			if read := accepted(t, v, token, name); !reflect.DeepEqual(read, written) {
				t.Errorf("%s: Issue returned %+v, Verify %+v", name, written, read)
			}
			if !written.IssuedAt.Equal(t0) || written.IssuedAt.Location() != time.UTC {
				t.Errorf("%s: issued at %v, want %v", name, written.IssuedAt, t0)
			}
			if name == "epoch as times" && (written.NotBefore.IsZero() || written.AuthTime.IsZero()) {
				t.Errorf("the epoch is written as absent: %+v", written)
			}
			if len(written.Methods) > 0 {
				written.Methods[0] = "changed"
				if c.Methods[0] == "changed" {
					t.Error("the returned methods share the argument's memory")
				}
			}
		}
		_, written := issue(t, i, fullClaims(), t0)
		want := fullClaims()
		want.IssuedAt, want.ExpiresAt, want.AuthTime = t0, t0.Add(90*time.Second), t0.Add(-time.Minute)
		if !reflect.DeepEqual(written, want) {
			t.Errorf("written %+v, want %+v", written, want)
		}
	})
}

func TestIssue_MintsJTI(t *testing.T) {
	t.Parallel()

	i := mustIssuer[custom](t, config(suites()[0].keys))
	seen := map[string]bool{}
	for range 1000 {
		_, c := issue(t, i, jwtx.Claims[custom]{Subject: "u1"}, t0)
		if b, err := base64.RawURLEncoding.Strict().DecodeString(c.ID); err != nil || len(b) != 16 {
			t.Fatalf("minted id %q is not 16 bytes: %v", c.ID, err)
		}
		if seen[c.ID] {
			t.Fatalf("id %q minted twice", c.ID)
		}
		seen[c.ID] = true
	}
	if _, c := issue(t, i, jwtx.Claims[custom]{Subject: "u1", ID: "mine"}, t0); c.ID != "mine" {
		t.Errorf("a given id became %q", c.ID)
	}
}

func TestIssue_RefusesClaims(t *testing.T) {
	t.Parallel()

	i := mustIssuer[custom](t, config(suites()[0].keys))
	notIssued(t, i, jwtx.Claims[custom]{ID: "t1"}, t0, "a subject is required")
	for _, d := range []time.Duration{0, -1, -time.Hour, lifetime + 1, lifetime + time.Second, 24 * 365 * time.Hour} {
		notIssued(t, i, jwtx.Claims[custom]{Subject: "u1", ExpiresAt: t0.Add(d)}, t0, "an expiry is after now and at most 10m0s later")
	}
	for expires, want := range map[time.Time]time.Time{
		{}:                       t0.Add(lifetime),
		t0.Add(lifetime):         t0.Add(lifetime),
		t0.Add(lifetime - 1):     t0.Add(lifetime - time.Second),
		t0.Add(time.Second):      t0.Add(time.Second),
		t0.Add(time.Second + 50): t0.Add(time.Second),
	} {
		if _, c := issue(t, i, jwtx.Claims[custom]{Subject: "u1", ExpiresAt: expires}, t0); !c.ExpiresAt.Equal(want) {
			t.Errorf("expiry %v written as %v, want %v", expires, c.ExpiresAt, want)
		}
	}
}

// A token holds whole seconds: iat and exp in one second would be a token that
// no verifier accepts.
func TestIssue_TruncationBoundary(t *testing.T) {
	t.Parallel()

	s := suites()[0]
	i, v, now := mustIssuer[custom](t, config(s.keys)), mustVerifier[custom](t, config(s.keys)), t0.Add(900*time.Millisecond)
	notIssued(t, i, jwtx.Claims[custom]{Subject: "u1", ExpiresAt: now.Add(1)}, now, "same second")
	notIssued(t, i, jwtx.Claims[custom]{Subject: "u1", ExpiresAt: t0.Add(time.Second - 1)}, now, "same second")
	for _, expires := range []time.Time{t0.Add(time.Second), {}, now.Add(lifetime)} {
		token, c := issue(t, i, jwtx.Claims[custom]{Subject: "u1", ExpiresAt: expires}, now)
		if got := accepted(t, v, token, "across a second"); !got.ExpiresAt.Equal(c.ExpiresAt) {
			t.Errorf("read %v, written %v", got.ExpiresAt, c.ExpiresAt)
		}
		if d := c.ExpiresAt.Sub(c.IssuedAt); expires.IsZero() && d != lifetime {
			t.Errorf("exp - iat = %v by default, want %v", d, lifetime)
		}
	}
}

// Attack: encoding/json writes an invalid byte as U+FFFD, so two subjects would
// be signed as one (RFC 8725 section 3.7).
func TestIssue_InvalidUTF8Refused(t *testing.T) {
	t.Parallel()

	i := mustIssuer[custom](t, config(suites()[0].keys))
	for _, bad := range []string{"u\xff", "\x80", "\xc0\xaf", "\xed\xa0\x80"} {
		for _, c := range []jwtx.Claims[custom]{
			{Subject: bad},
			{Subject: "u1", ID: bad},
			{Subject: "u1", SessionID: bad},
			{Subject: "u1", Methods: []amr.Method{amr.PWD, amr.Method(bad)}},
		} {
			notIssued(t, i, c, t0, "valid UTF-8")
		}
	}
}

// written encodes to what a test gives it.
type written struct {
	out string
	err error
}

func (w written) MarshalJSON() ([]byte, error) { return []byte(w.out), w.err }

// Attack: a custom type that writes a second sub beside the real one (RFC 8725
// section 3.12).
func TestIssue_ReservedNameInEncodedCustomRefused(t *testing.T) {
	t.Parallel()

	i := mustIssuer[written](t, config(suites()[0].keys))
	for _, name := range []string{"iss", "aud", "sub", "jti", "sid", "iat", "exp", "nbf", "auth_time", "amr", "gav"} {
		escaped := `\u00` + string("0123456789abcdef"[name[0]>>4]) + string("0123456789abcdef"[name[0]&15]) + name[1:]
		for _, spelled := range []string{name, strings.ToUpper(name), escaped, strings.ToUpper(name[:1]) + name[1:]} {
			out := `{"role":"x","` + spelled + `":"evil"}`
			notIssued(t, i, jwtx.Claims[written]{Subject: "u1", Custom: written{out: out}}, t0, "reserved claim")
		}
	}
	notIssued(t, i, jwtx.Claims[written]{Subject: "u1", Custom: written{out: "{\"i\u017fs\":1}"}}, t0, "reserved claim")
}

func TestIssue_CustomMustEncodeToOneObject(t *testing.T) {
	t.Parallel()

	cfg := config(suites()[0].keys)
	i := mustIssuer[written](t, cfg)
	for _, out := range []string{`null`, `"x"`, `[]`, `1`, `true`, `{"a":1,"a":2}`, `{"a":1,"\u0061":1}`} {
		notIssued(t, i, jwtx.Claims[written]{Subject: "u1", Custom: written{out: out}}, t0, "the custom claims are not one JSON object")
	}
	for _, out := range []string{``, `{`, `{} {}`} {
		notIssued(t, i, jwtx.Claims[written]{Subject: "u1", Custom: written{out: out}}, t0, "encode the claims")
	}
	cause := errors.New("cause")
	notIssuedFor(t, i, jwtx.Claims[written]{Subject: "u1", Custom: written{err: cause}}, t0, "encode the claims", cause)
	notIssued(t, mustIssuer[time.Time](t, cfg), jwtx.Claims[time.Time]{Subject: "u1", Custom: t0}, t0, "not one JSON object")

	v := mustVerifier[written](t, cfg)
	for _, out := range []string{`{}`, ` { "a" : {"sub":1} } `, "{\"a\":\"\xff\"}", "{\"\xff\":1}", "{\"a\":\"\xed\xa0\x80\"}"} {
		token, _, err := i.Issue(jwtx.Claims[written]{Subject: "u1", Custom: written{out: out}}, t0)
		if err != nil && !utf8.ValidString(out) {
			continue
		}
		if err != nil {
			t.Errorf("Issue of %q: %v", out, err)
			continue
		}
		if _, payload, _ := segments(t, token.Reveal()); !utf8.Valid(payload) {
			t.Errorf("%q is signed as invalid UTF-8", out)
		}
		accepted(t, v, token.Reveal(), out)
	}
}

func TestIssue_SizeLimit(t *testing.T) {
	t.Parallel()

	const limit = 8192
	hit := map[int]bool{}
	for n := range 4 {
		kid := strings.Repeat("k", n+1)
		ring := mustRing(t, ringKey(kid, 0, keyring.Active))
		cfg := config(mustRingKeys(t, ring, family))
		i, v := mustIssuer[custom](t, cfg), mustVerifier[custom](t, cfg)
		short, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u", ID: "t1"}, t0)
		header, payload, sig := segments(t, short)
		size := func(extra int) int {
			enc := base64.RawURLEncoding.EncodedLen
			return enc(len(header)) + enc(len(payload)+extra) + enc(len(sig)) + 2
		}
		for extra := 5800; size(extra) <= limit+4; extra++ {
			c := jwtx.Claims[custom]{Subject: "u" + strings.Repeat("x", extra), ID: "t1"}
			hit[size(extra)] = true
			if size(extra) > limit {
				notIssued(t, i, c, t0, "a verifier accepts 8192")
				continue
			}
			token, _ := issue(t, i, c, t0)
			if len(token) != size(extra) {
				t.Fatalf("a token of %d bytes, computed %d", len(token), size(extra))
			}
			accepted(t, v, token, "at the limit")
		}
	}
	if !hit[limit] || !hit[limit+1] {
		t.Error("no token had exactly the limit, or one byte more")
	}
}

// signedBy is a set whose signing key answers through s.
func signedBy(t *testing.T, alg jwtx.Algorithm, s crypto.Signer) *jwtx.Issuer[custom] {
	t.Helper()
	return mustIssuer[custom](t, config(mustSet(t, active("k1", alg, s))))
}

func TestIssue_SignerFailure(t *testing.T) {
	t.Parallel()

	cause, claims := errors.New("key service is down"), jwtx.Claims[custom]{Subject: "u1"}
	for alg, public := range map[jwtx.Algorithm]crypto.PublicKey{
		jwtx.ES256: ecKeys()[0].Public(), jwtx.EdDSA: edKeys()[0].Public(), jwtx.RS256: rsaKeys()[0].Public(),
	} {
		notIssuedFor(t, signedBy(t, alg, stubSigner{public: public, answer: []byte{1}, err: cause}), claims, t0, `sign with key "k1"`, cause)
	}
	malformed := stubSigner{public: ecKeys()[0].Public(), answer: []byte{0x30, 0x01}}
	notIssued(t, signedBy(t, jwtx.ES256, malformed), claims, t0, "not one ASN.1 ECDSA signature")
}

// A key service that answers with no error and no signature, or with one of
// another length, makes a token that no verifier accepts (RFC 8032 section
// 5.1.6: 64 bytes; RFC 8017 section 8.2.1: as long as the modulus).
func TestIssue_SignatureLength(t *testing.T) {
	t.Parallel()

	claims := jwtx.Claims[custom]{Subject: "u1"}
	for alg, tc := range map[jwtx.Algorithm]struct {
		public crypto.PublicKey
		size   int
	}{jwtx.EdDSA: {edKeys()[0].Public(), 64}, jwtx.RS256: {rsaKeys()[0].Public(), 256}} {
		for _, n := range []int{0, 1, tc.size - 1, tc.size + 1, 2 * tc.size} {
			notIssued(t, signedBy(t, alg, stubSigner{public: tc.public, answer: make([]byte, n)}), claims, t0, fmt.Sprintf("has %d bytes, not %d", n, tc.size))
		}
		if _, _, err := signedBy(t, alg, stubSigner{public: tc.public, answer: make([]byte, tc.size)}).Issue(claims, t0); err != nil {
			t.Errorf("algorithm %d, %d bytes: %v", alg, tc.size, err)
		}
	}
	empty := stubSigner{public: ecKeys()[0].Public()}
	notIssued(t, signedBy(t, jwtx.ES256, empty), claims, t0, "not one ASN.1 ECDSA signature")
}

// partial has fields that encoding/json does not write.
type partial struct {
	Role   string
	Secret string `json:"-"`
	inner  string
}

// Issue returns the claims as written, the ones Verify reads, and not the value
// it was given.
func TestIssue_ReturnsCustomAsWritten(t *testing.T) {
	t.Parallel()

	cfg := config(suites()[0].keys)
	token, c := issue(t, mustIssuer[partial](t, cfg), jwtx.Claims[partial]{Subject: "u1", Custom: partial{Role: "a\xff", Secret: "s", inner: "i"}}, t0)
	if want := (partial{Role: "a\ufffd"}); c.Custom != want {
		t.Errorf("Issue returned %+v, want %+v", c.Custom, want)
	}
	if read := accepted(t, mustVerifier[partial](t, cfg), token, "partial"); !reflect.DeepEqual(read, c) {
		t.Errorf("Verify = %+v, Issue wrote %+v", read, c)
	}
}

// A type that cannot be read back is an error of Issue, not a token that every
// verifier of the family refuses, and never a panic.
func TestIssue_CustomThatDoesNotDecodeRefused(t *testing.T) {
	t.Parallel()

	cfg, want := config(suites()[0].keys), "the custom claims do not decode again"
	notIssued(t, mustIssuer[pointerUnderName](t, cfg), jwtx.Claims[pointerUnderName]{Subject: "u1"}, t0, want)
	notIssued(t, mustIssuer[pointerInSlice](t, cfg), jwtx.Claims[pointerInSlice]{Subject: "u1", Custom: pointerInSlice{Other: make([]pointerUnderName, 1)}}, t0, want)
	notIssued(t, mustIssuer[struct{ *plain }](t, cfg), jwtx.Claims[struct{ *plain }]{Subject: "u1", Custom: struct{ *plain }{&plain{"x"}}}, t0, want)
	notIssued(t, mustIssuer[struct{ X fmt.Stringer }](t, cfg), jwtx.Claims[struct{ X fmt.Stringer }]{Subject: "u1", Custom: struct{ X fmt.Stringer }{t0}}, t0, want)
}

// Issue does not compare nbf with exp, and says so: from twice the leeway after
// exp on, no instant is good for the token.
func TestIssue_NotBeforeAfterExpiryIsNeverValid(t *testing.T) {
	t.Parallel()

	cfg := config(suites()[0].keys)
	cfg.Leeway = time.Minute
	i, v := mustIssuer[custom](t, cfg), mustVerifier[custom](t, cfg)
	end := t0.Add(lifetime + cfg.Leeway) // the first instant exp refuses

	last, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u1", NotBefore: end.Add(cfg.Leeway - time.Second)}, t0)
	if _, err := v.Verify(keyring.NewSecret(last), end.Add(-time.Second)); err != nil {
		t.Errorf("a second under twice the leeway: %v", err)
	}
	never, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u1", NotBefore: end.Add(cfg.Leeway)}, t0)
	refusedAt(t, v, never, end.Add(-1), "early", "the last instant before exp refuses")
	refusedAt(t, v, never, end, "expired", "the first instant nbf allows")
}

// remote is a key held elsewhere: it offers crypto.Signer and nothing else, and
// records what it is asked to sign.
type remote struct {
	key     crypto.Signer
	message *[]byte
	opts    *crypto.SignerOpts
}

func (r remote) Public() crypto.PublicKey { return r.key.Public() }

func (r remote) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	*r.message, *r.opts = bytes.Clone(message), opts
	return r.key.Sign(random, message, opts)
}

func TestIssue_SignsThroughSigner(t *testing.T) {
	t.Parallel()

	for alg, tc := range map[jwtx.Algorithm]struct {
		key  crypto.Signer
		hash crypto.Hash
	}{jwtx.ES256: {ecKeys()[0], crypto.SHA256}, jwtx.EdDSA: {edKeys()[0], 0}, jwtx.RS256: {rsaKeys()[0], crypto.SHA256}} {
		r := remote{tc.key, new([]byte), new(crypto.SignerOpts)}
		token, _ := issue(t, signedBy(t, alg, r), jwtx.Claims[custom]{Subject: "u1"}, t0)
		accepted(t, mustVerifier[custom](t, config(mustSet(t, verifyOnly("k1", alg, tc.key)))), token, "signed elsewhere")
		want := []byte(token[:strings.LastIndexByte(token, '.')])
		if tc.hash != 0 {
			sum := sha256.Sum256(want)
			want = sum[:]
		}
		if !bytes.Equal(*r.message, want) || (*r.opts).HashFunc() != tc.hash {
			t.Errorf("algorithm %d: the signer got %d bytes and hash %v", alg, len(*r.message), (*r.opts).HashFunc())
		}
	}
}

// Attack: a caller that forgot the clock. A zero instant is before every exp, so
// each token would live forever.
func TestZeroNow_Refused(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		i := mustIssuer[custom](t, config(s.keys))
		notIssued(t, i, jwtx.Claims[custom]{Subject: "u1"}, time.Time{}, "now is zero")
		token, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u1"}, t0)
		// iat in the year 1 makes the zero instant the only thing to refuse.
		ancient := s.token(goodPayload().with("iat", unix(time.Time{})).with("exp", unix(time.Time{}.Add(lifetime))))
		for _, token := range []string{token, ancient, ""} {
			c, err := v.Verify(keyring.NewSecret(token), time.Time{})
			if err == nil || errors.Is(err, jwtx.ErrInvalidToken) || !strings.Contains(err.Error(), "now is zero") || !reflect.DeepEqual(c, jwtx.Claims[custom]{}) {
				t.Errorf("Verify = %+v, %v; want a plain error", c, err)
			}
		}
	})
}

func zeroRefuses[T any](t *testing.T) {
	t.Helper()
	for _, i := range []*jwtx.Issuer[T]{nil, {}} {
		notIssued(t, i, jwtx.Claims[T]{Subject: "u1"}, t0, "nil or zero issuer")
	}
	for _, v := range []*jwtx.Verifier[T]{nil, {}} {
		c, err := v.Verify(keyring.NewSecret(suites()[0].token(goodPayload())), t0)
		if err == nil || errors.Is(err, jwtx.ErrInvalidToken) || !strings.Contains(err.Error(), "nil or zero verifier") || !reflect.DeepEqual(c, jwtx.Claims[T]{}) {
			t.Errorf("Verify = %+v, %v; want a plain error", c, err)
		}
		if d := v.MaxLifetime(); d != 0 {
			t.Errorf("MaxLifetime = %v, want 0", d)
		}
	}
}

func TestZeroIssuerAndVerifier_Refuse(t *testing.T) {
	t.Parallel()

	zeroRefuses[custom](t)
	zeroRefuses[struct{}](t)
}

// rewrites changes the bytes it is given to decode.
type rewrites struct{}

func (*rewrites) UnmarshalJSON(b []byte) error {
	if i := bytes.Index(b, []byte(`"sub":"alice"`)); i >= 0 {
		copy(b[i:], `"sub":"admin"`)
	}
	return nil
}

// Attack: a T that writes into the bytes it decodes makes Issue sign another
// subject than the one it was given and returns.
func TestIssue_DecoderCannotChangeTheSignedPayload(t *testing.T) {
	t.Parallel()

	cfg := config(suites()[0].keys)
	token, _ := issue(t, mustIssuer[rewrites](t, cfg), jwtx.Claims[rewrites]{Subject: "alice"}, t0)
	if read := accepted(t, mustVerifier[struct{}](t, cfg), token, "rewrites"); read.Subject != "alice" {
		t.Errorf("signed the subject %q, want alice", read.Subject)
	}
}

// A name is given once among the header parameters and once among the claims. An
// object inside a claim's value is the application's: its type decides what a name
// given twice there means, and only the issuer of the family can sign one.
func TestPayload_NameTwiceInsideAClaimIsTheApplications(t *testing.T) {
	t.Parallel()
	type nested struct {
		Context json.RawMessage `json:"ctx"`
	}
	const value = `{"role":"a","role":"b"}`
	cfg := config(mustSet(t, active("k1", jwtx.EdDSA, edKeys()[0])))
	token, _ := issue(t, mustIssuer[nested](t, cfg), jwtx.Claims[nested]{Subject: "alice", Custom: nested{json.RawMessage(value)}}, t0)
	got, err := mustVerifier[nested](t, cfg).Verify(keyring.NewSecret(token), t0)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Custom.Context) != value {
		t.Errorf("the claim holds %s, want the bytes that were signed", got.Custom.Context)
	}
}
