package jwtx_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Every token of this file has an authentic signature, so only the check a test
// names can refuse it.

var requiredClaims = []string{"iss", "aud", "sub", "jti", "gav", "iat", "exp"}

// RFC 8725 section 3.10: what a verifier relies on must be there.
func TestVerify_RequiredClaimMissing(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		for _, name := range requiredClaims {
			refused(t, v, s.token(goodPayload().without(name)), name, "no "+name)
		}
	})
	s := suites()[0]
	refused(t, mustVerifier[custom](t, config(s.keys)), s.token(nil), "iss", "no claim at all")
}

// claimTokens verifies payloads under the first algorithm: the claim checks do
// not depend on it.
func claimTokens(t *testing.T) (s suite, v *jwtx.Verifier[custom]) {
	t.Helper()
	s = suites()[0]
	return s, mustVerifier[custom](t, config(s.keys))
}

// RFC 8725 section 3.8.
func TestVerify_Issuer(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for _, iss := range []string{"https://other.example", strings.ToUpper(issuer), issuer + "/", issuer[:len(issuer)-1], issuer + ".evil.example", "", " " + issuer, issuer + `\u0000`} {
		refused(t, v, s.token(goodPayload().with("iss", `"`+iss+`"`)), "iss", "iss "+iss)
	}
}

// Attack: a token for another service is replayed here (RFC 8725 section 3.9).
func TestVerify_Audience(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	own := `"` + audience + `"`
	for _, aud := range []string{`"other"`, `"ap"`, `"api2"`, `"API"`, `""`, "[" + own + "]", "[" + own + `,"other"]`, `["other",` + own + "]", "[]", "[[" + own + "]]"} {
		refused(t, v, s.token(goodPayload().with("aud", aud)), "aud", "aud "+aud)
	}
}

// RFC 7519 sections 4.1.2 and 4.1.7: an empty subject or id names nobody and
// nothing.
func TestVerify_SubjectAndIDNonEmpty(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for _, name := range []string{"sub", "jti"} {
		refused(t, v, s.token(goodPayload().with(name, `""`)), name, "an empty "+name)
	}
}

// RFC 7519 section 4.1: each claim has one type, and no other is converted.
func TestVerify_WrongClaimType(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	now := unix(t0)
	notText := []string{"1", "1.5", "true", "false", "null", "[]", `["x"]`, "{}", `{"x":"x"}`}
	notInteger := []string{`"1"`, `"` + now + `"`, now + ".0", "1.5", "1e9", "1E9", "true", "null", "[]", "[" + now + "]", "{}", "9223372036854775808", "-9223372036854775809"}
	for name, values := range map[string][]string{
		"iss": notText, "aud": notText, "sub": notText, "jti": notText, "sid": notText,
		"iat": notInteger, "exp": notInteger, "nbf": notInteger, "auth_time": notInteger, "gav": notInteger,
		"amr": {`"pwd"`, "1", "true", "null", "{}", `{"0":"pwd"}`, "[1]", `["pwd",1]`, "[null]", `[["pwd"]]`, `["pwd",null]`},
	} {
		for _, value := range values {
			refused(t, v, s.token(goodPayload().with(name, value)), name, name+" as "+value)
		}
	}
}

// Attack: encoding/json reads null as an absent claim, and the not-before of a
// token is never checked (RFC 7519 section 4.1.5).
func TestVerify_NullClaimIsNotAbsent(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for _, name := range []string{"nbf", "sid", "auth_time", "amr"} {
		refused(t, v, s.token(goodPayload().with(name, "null")), name, "a null "+name)
		accepted(t, v, s.token(goodPayload()), "no "+name)
	}
}

// Attack: encoding/json matches names without regard to case, so SUB would be
// read as sub (RFC 7519 section 10.1.1: claim names are case-sensitive).
func TestVerify_ClaimNameIsExact(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for _, name := range requiredClaims {
		upper := strings.ToUpper(name)
		refused(t, v, s.token(goodPayload().rename(name, upper)), name, upper+" alone")
		for _, o := range []object{goodPayload().add(upper, `"evil"`), append(object{{upper, `"evil"`}}, goodPayload()...)} {
			c := accepted(t, v, s.token(o), "both "+name+" and "+upper)
			if c.Subject != "u1" || c.ID != "t1" || !c.IssuedAt.Equal(t0) || !c.ExpiresAt.Equal(t0.Add(lifetime)) {
				t.Errorf("%s changed the claims to %+v", upper, c)
			}
		}
	}
	for _, o := range []object{{{"NBF", unix(t0.Add(time.Hour))}}, {{"SID", `"evil"`}}, {{"AMR", `["pwd"]`}}, {{"Auth_Time", "1"}}} {
		c := accepted(t, v, s.token(append(goodPayload(), o...)), o.String())
		if !c.NotBefore.IsZero() || c.SessionID != "" || c.Methods != nil || !c.AuthTime.IsZero() {
			t.Errorf("%s is read as the claim: %+v", o, c)
		}
	}
}

// Attack: two readers of one payload take different claims (RFC 7519 section 4).
func TestVerify_DuplicateClaimRefused(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	full := goodPayload().add("sid", `"s1"`).add("nbf", unix(t0)).add("auth_time", unix(t0)).add("amr", `["pwd"]`).add("role", `"x"`).add("unknown", "1")
	accepted(t, v, s.token(full), "each once")
	for _, m := range full {
		escaped := `\u00` + string("0123456789abcdef"[m.name[0]>>4]) + string("0123456789abcdef"[m.name[0]&15]) + m.name[1:]
		for _, o := range []object{
			full.add(m.name, m.value), full.add(m.name, `"evil"`), append(object{{m.name, `"evil"`}}, full...),
			full.add(escaped, `"evil"`), append(object{{escaped, m.value}}, full...),
		} {
			refused(t, v, s.token(o), "payload", m.name+" twice")
		}
	}
}

// RFC 8725 section 3.12: a token of another format is another kind of token.
func TestVerify_FormatVersion(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for _, gav := range []string{"0", "2", "-1", `"1"`, "1.0", "1e0", "10", "257", "4294967297"} {
		refused(t, v, s.token(goodPayload().with("gav", gav)), "gav", "gav "+gav)
	}
}

// Attack: a token that never ends, from an issuer that was configured, or
// broken into, to write one (CWE-613).
func TestVerify_MaximumLifetime(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		accepted(t, v, s.token(goodPayload().with("exp", unix(t0.Add(lifetime)))), "exactly the lifetime")
		refused(t, v, s.token(goodPayload().with("exp", unix(t0.Add(lifetime+time.Second)))), "lifetime", "one second more")
		refused(t, v, s.token(goodPayload().with("exp", unix(t0.AddDate(100, 0, 0)))), "lifetime", "a century")

		cfg := config(s.keys)
		cfg.Lifetime += time.Second
		cfg.Leeway = time.Minute
		long, _ := issue(t, mustIssuer[custom](t, cfg), jwtx.Claims[custom]{Subject: "u1"}, t0)
		refused(t, v, long, "lifetime", "an issuer with a longer lifetime")
		cfg.Lifetime = lifetime
		refused(t, mustVerifier[custom](t, cfg), long, "lifetime", "the leeway does not extend the maximum")
	})
}

// RFC 7519 sections 4.1.4 and 4.1.6: a token that ends before it was issued was
// never valid.
func TestVerify_ExpiryAfterIssue(t *testing.T) {
	t.Parallel()

	s := suites()[0]
	cfg := config(s.keys)
	cfg.Leeway = time.Minute
	v := mustVerifier[custom](t, cfg)
	for _, d := range []time.Duration{0, -time.Second, -time.Minute, -time.Hour} {
		refused(t, v, s.token(goodPayload().with("exp", unix(t0.Add(d)))), "order", "exp - iat = "+d.String())
	}
	accepted(t, v, s.token(goodPayload().with("exp", unix(t0.Add(time.Second)))), "one second")
}

// RFC 7519 sections 4.1.4 to 4.1.6, at the instant on each side of each bound.
func TestVerify_ClockBoundaries(t *testing.T) {
	t.Parallel()

	s := suites()[0]
	for _, leeway := range []time.Duration{0, 1500 * time.Millisecond, time.Minute} {
		cfg := config(s.keys)
		cfg.Leeway = leeway
		v := mustVerifier[custom](t, cfg)
		passes := func(token string, now time.Time, what string) {
			t.Helper()
			if _, err := v.Verify(keyring.NewSecret(token), now); err != nil {
				t.Errorf("leeway %v, %s: %v", leeway, what, err)
			}
		}
		token, expires := s.token(goodPayload()), t0.Add(lifetime)
		passes(token, expires.Add(leeway-1), "the last instant")
		refusedAt(t, v, token, expires.Add(leeway), "expired", "the expiry")
		refusedAt(t, v, token, expires.Add(leeway+1), "expired", "past the expiry")
		passes(token, t0.Add(-leeway), "the first instant")
		refusedAt(t, v, token, t0.Add(-leeway-1), "future", "before the issue")

		opens := t0.Add(2 * time.Minute)
		token = s.token(goodPayload().add("nbf", unix(opens)))
		passes(token, opens.Add(-leeway), "the not-before")
		refusedAt(t, v, token, opens.Add(-leeway-1), "early", "before the not-before")
	}
}

// Attack: the clock of a verifier is set back, or its issuer's forward, and a
// token of tomorrow is good today.
func TestVerify_ClockMovesBack(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, _ *jwtx.Verifier[custom]) {
		cfg := config(s.keys)
		cfg.Leeway = 5 * time.Second
		i, v := mustIssuer[custom](t, cfg), mustVerifier[custom](t, cfg)
		token, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u1"}, t0.Add(5*time.Second))
		accepted(t, v, token, "behind by the leeway")
		token, _ = issue(t, i, jwtx.Claims[custom]{Subject: "u1"}, t0.Add(6*time.Second))
		refused(t, v, token, "future", "behind by more")
	})
}

// Attack: a difference or an instant that wraps around (CWE-190).
func TestVerify_NumericDateOverflow(t *testing.T) {
	t.Parallel()

	const (
		least    = "-9223372036854775808"
		greatest = "9223372036854775807"
	)
	s, v := claimTokens(t)
	huge := "1" + strings.Repeat("0", 400)
	for _, tc := range []struct{ iat, exp, nbf, reason string }{
		// exp - iat wraps to -1 as an int64.
		{least, greatest, "0", "lifetime"},
		{least, "-1", "0", "lifetime"},
		{"-2", greatest, "0", "lifetime"},
		{least, "-9223372036854775807", "0", "expired"},
		{"9223372036854775806", greatest, "0", "future"},
		{greatest, least, "0", "order"},
		{unix(t0), greatest, "0", "lifetime"},
		{unix(t0), unix(t0.Add(lifetime)), greatest, "early"},
		{unix(t0), unix(t0.Add(lifetime)), "9223372036854775808", "nbf"},
		{unix(t0), unix(t0.Add(lifetime)), "-9223372036854775809", "nbf"},
		{unix(t0), "9223372036854775808", "0", "exp"},
		{"-9223372036854775809", unix(t0), "0", "iat"},
		{huge, unix(t0), "0", "iat"},
		{unix(t0), huge, "0", "exp"},
	} {
		refused(t, v, s.token(goodPayload().with("iat", tc.iat).with("exp", tc.exp).add("nbf", tc.nbf)), tc.reason, "iat "+tc.iat+", exp "+tc.exp+", nbf "+tc.nbf)
	}
	c := accepted(t, v, s.token(goodPayload().add("nbf", least).add("auth_time", greatest)), "the bounds where they are harmless")
	if c.AuthTime.Unix() != 1<<63-1 {
		t.Errorf("auth_time read as %d", c.AuthTime.Unix())
	}
}

// RFC 7519 section 7.2: the claims set is one JSON object.
func TestVerify_PayloadMustBeOneObject(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	bad := notObjects(goodPayload().String())
	bad["nested to the size limit"] = strings.Repeat("[", 5000)
	for name, payload := range bad {
		refused(t, v, forge(s.sign, goodHeader(s.name).String(), payload), "payload", name)
	}
	accepted(t, v, s.token(goodPayload().add("deep", strings.Repeat("[", 2500)+strings.Repeat("]", 2500))), "a deep claim nobody reads")
}

// Attack: invalid bytes read as U+FFFD, and two subjects become one (RFC 8725
// sections 2.6 and 3.7, RFC 7519 section 7.2).
func TestVerify_NonUTF8PayloadRefused(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	for name, payload := range encodings(goodPayload().String()) {
		refused(t, v, forge(s.sign, goodHeader(s.name).String(), payload), "payload", name)
	}
	full := goodPayload().add("sid", `"s1"`).add("amr", `["pwd"]`).add("role", `"x"`).add("unknown", `"y"`)
	for name, bad := range invalidUTF8 {
		for _, claim := range []string{"iss", "aud", "sub", "jti", "sid", "amr", "role", "unknown"} {
			value := full.value(claim)
			at := strings.LastIndexByte(value, '"')
			refused(t, v, s.token(full.with(claim, value[:at]+bad+value[at:])), "payload", name+" in "+claim)
		}
		refused(t, v, s.token(full.rename("unknown", "unknown"+bad)), "payload", name+" in a name")
	}
	const subject = "\u00e9\u20ac\U0001f511"
	if c := accepted(t, v, s.token(full.with("sub", `"`+subject+`"`)), "a subject outside ASCII"); c.Subject != subject {
		t.Errorf("subject %q, want %q", c.Subject, subject)
	}
}

func TestVerify_CustomClaims(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	if c := accepted(t, v, s.token(goodPayload().add("role", `"admin"`).add("level", "7")), "both"); c.Custom != (custom{"admin", 7}) {
		t.Errorf("custom claims %+v", c.Custom)
	}
	if c := accepted(t, v, s.token(goodPayload()), "none"); c.Custom != (custom{}) {
		t.Errorf("custom claims %+v from a token without any", c.Custom)
	}
	// RFC 7519 section 4: a claim nobody knows is ignored.
	accepted(t, v, s.token(goodPayload().add("other", `{"role":"admin"}`)), "an unknown claim")
	// The fields of T follow encoding/json, which ignores case.
	if c := accepted(t, v, s.token(goodPayload().add("ROLE", `"admin"`)), "another letter case"); c.Custom.Role != "admin" {
		t.Errorf("custom claims %+v", c.Custom)
	}
	for _, o := range []object{goodPayload().add("level", `"7"`), goodPayload().add("role", "7"), goodPayload().add("level", "1.5"), goodPayload().add("role", `"admin"`).add("level", "[]")} {
		refused(t, v, s.token(o), "custom", o.String())
	}
}

type plain struct{ X string }

// Types that encoding/json panics on when it reads the member "other", at any
// depth: it cannot set the pointer.
type (
	pointerUnderName struct {
		*plain `json:"other"`
	}
	pointerInField struct {
		Other pointerUnderName `json:"other"`
	}
	pointerInSlice struct {
		Other []pointerUnderName `json:"other"`
	}
	pointerInMap struct {
		Other map[string]*pointerUnderName `json:"other"`
	}
)

// panics is a type whose own method panics.
type panics struct{}

func (*panics) UnmarshalJSON([]byte) error { panic("the method panics") }

// Attack: a token that the family's own issuer signed stops every request that
// carries it (CWE-248). A type that cannot be read is a refusal.
func TestVerify_PanicInDecoderIsRefusal(t *testing.T) {
	t.Parallel()

	keepsRefusing[pointerUnderName](t, `null`, `{"X":"x"}`, `"x"`)
	keepsRefusing[pointerInField](t, `{"other":{}}`)
	keepsRefusing[pointerInSlice](t, `[{"other":{}}]`)
	keepsRefusing[pointerInMap](t, `{"a":{"other":{}}}`)
	keepsRefusing[panics](t, `1`)
}

func keepsRefusing[T any](t *testing.T, others ...string) {
	t.Helper()
	s := suites()[0]
	v := mustVerifier[T](t, config(s.keys))
	for _, other := range others {
		var zero T
		refused(t, v, s.token(goodPayload().add("other", other)), "custom", fmt.Sprintf("%T from %s", zero, other))
	}
}

func TestVerify_OptionalClaims(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	c := accepted(t, v, s.token(goodPayload()), "none")
	if want := (jwtx.Claims[custom]{Subject: "u1", ID: "t1", IssuedAt: t0, ExpiresAt: t0.Add(lifetime)}); !reflect.DeepEqual(c, want) {
		t.Errorf("claims %+v, want %+v", c, want)
	}
	c = accepted(t, v, s.token(goodPayload().add("sid", `"s1"`).add("nbf", unix(t0.Add(-time.Hour))).add("auth_time", unix(t0.Add(-time.Minute))).add("amr", `["pwd","otp"]`)), "all")
	want := jwtx.Claims[custom]{
		Subject: "u1", ID: "t1", SessionID: "s1", IssuedAt: t0, ExpiresAt: t0.Add(lifetime),
		NotBefore: t0.Add(-time.Hour), AuthTime: t0.Add(-time.Minute), Methods: []amr.Method{amr.PWD, amr.OTP},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("claims %+v, want %+v", c, want)
	}
}

// Attack: an error that tells an attacker which guess was closer, or that
// carries the token into a log (CWE-209, CWE-532).
func TestVerify_RefusalsMatchOneSentinel(t *testing.T) {
	t.Parallel()

	s, v := claimTokens(t)
	good := goodPayload()
	header := func(o object) string { return forge(s.sign, o.String(), good.String()) }
	for reason, token := range map[string]string{
		"size": strings.Repeat("a", 8193), "segments": "a.b", "alphabet": "aA.aA.aA=", "encoding": "a.b.c",
		"header": header(goodHeader("HS256").without("typ")), "kid": header(goodHeader("HS256").with("kid", `"secret-looking"`)),
		"alg": header(goodHeader("none")), "typ": header(goodHeader("HS256").with("typ", `"JWT"`)),
		"signature": forge(s.other, goodHeader("HS256").String(), good.String()), "payload": forge(s.sign, goodHeader("HS256").String(), "null"),
		"iss": s.token(good.without("iss")), "aud": s.token(good.without("aud")), "sub": s.token(good.without("sub")), "jti": s.token(good.without("jti")),
		"sid": s.token(good.add("sid", "1")), "gav": s.token(good.with("gav", "2")), "iat": s.token(good.without("iat")), "exp": s.token(good.without("exp")),
		"nbf": s.token(good.add("nbf", "null")), "auth_time": s.token(good.add("auth_time", "null")), "amr": s.token(good.add("amr", "null")),
		"order": s.token(good.with("exp", unix(t0))), "lifetime": s.token(good.with("exp", unix(t0.Add(time.Hour)))),
		"future":  s.token(good.with("iat", unix(t0.Add(time.Second)))),
		"expired": s.token(good.with("iat", unix(t0.Add(-time.Minute))).with("exp", unix(t0))),
		"early":   s.token(good.add("nbf", unix(t0.Add(time.Second)))), "custom": s.token(good.add("level", `"x"`)),
	} {
		refused(t, v, token, reason, reason)
		_, err := v.Verify(keyring.NewSecret(token), t0)
		if errors.Unwrap(err) != nil {
			t.Errorf("%s: another error is in the chain", reason)
		}
		if errors.Is(err, errors.New("jwtx: invalid token")) { //nolint:gocritic // the sentinel matches itself and no look-alike
			t.Errorf("%s: matches a look-alike of the sentinel", reason)
		}
	}
}

func TestVerify_ConcurrentUse(t *testing.T) {
	t.Parallel()

	eachSuite(t, func(t *testing.T, s suite, v *jwtx.Verifier[custom]) {
		i := mustIssuer[custom](t, config(s.keys))
		var wg sync.WaitGroup
		for n := range 16 {
			wg.Go(func() {
				for range 10 {
					token, written, err := i.Issue(jwtx.Claims[custom]{Subject: "u1", Custom: custom{Level: n}}, t0)
					if err != nil {
						t.Error(err)
						return
					}
					if read, err := v.Verify(token, t0); err != nil || !reflect.DeepEqual(read, written) {
						t.Errorf("Verify = %+v, %v; want %+v", read, err, written)
					}
				}
			})
		}
		wg.Wait()
	})
}

// Attack: a caller reuses the memory of a key it configured, and the set starts
// to trust another one.
func TestNewKeySet_CopiesKeys(t *testing.T) {
	t.Parallel()

	ec, ed, rs := ecKeys(), edKeys(), rsaKeys()
	point := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(ec[0].X), Y: new(big.Int).Set(ec[0].Y)} //nolint:staticcheck // SA1019: the test overwrites them
	flat := bytes.Clone(ed[0].Public().(ed25519.PublicKey))                                                      //nolint:errcheck // the type is fixed
	modulus := rsa.PublicKey{N: new(big.Int).Set(rs[0].N), E: rs[0].E}
	for i, tc := range []struct {
		alg       jwtx.Algorithm
		public    crypto.PublicKey
		overwrite func()
	}{
		{jwtx.ES256, &point, func() { point.X.Set(ec[1].X); point.Y.Set(ec[1].Y) }},                      //nolint:staticcheck // SA1019: as above
		{jwtx.EdDSA, ed25519.PublicKey(flat), func() { copy(flat, ed[1].Public().(ed25519.PublicKey)) }}, //nolint:errcheck // the type is fixed
		{jwtx.RS256, &modulus, func() { modulus.N.Set(rs[1].N) }},
	} {
		s := suites()[i+1]
		given := []jwtx.Key{{ID: "k1", Algorithm: tc.alg, State: keyring.VerifyOnly, Public: tc.public}}
		set, err := jwtx.NewKeySet(given...)
		if err != nil {
			t.Fatal(err)
		}
		v := mustVerifier[custom](t, config(set))
		tc.overwrite()
		given[0] = jwtx.Key{}
		accepted(t, v, s.token(goodPayload()), s.name+" after the memory changed")
		refused(t, v, forge(s.other, goodHeader(s.name).String(), goodPayload().String()), "signature", s.name+" under the key written over it")
	}

	// The same for the set itself.
	s, set := suites()[1], *suites()[1].keys
	cfg := config(&set)
	i, v := mustIssuer[custom](t, cfg), mustVerifier[custom](t, cfg)
	set = *mustSet(t, active("k1", jwtx.ES256, ec[1]))
	token, _ := issue(t, i, jwtx.Claims[custom]{Subject: "u1"}, t0)
	accepted(t, v, token, "after the set changed")
	refused(t, v, forge(s.other, goodHeader(s.name).String(), goodPayload().String()), "signature", "under the set written over it")
}

// Attack: a debug dump of an issuer or a verifier writes a private key to a log
// (CWE-532).
func TestIssuerAndVerifier_DumpReachesNoPrivateKey(t *testing.T) {
	t.Parallel()

	for _, s := range suites() {
		i, v := mustIssuer[custom](t, config(s.keys)), mustVerifier[custom](t, config(s.keys))
		dumped(t, s.name+" issuer", i)
		dumped(t, s.name+" issuer value", *i)
		dumped(t, s.name+" verifier", v)
		dumped(t, s.name+" verifier value", *v)
	}
}
