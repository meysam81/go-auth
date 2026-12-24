package jwtx_test

import (
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// wantClosed wants either no error, or the sentinel with zero claims.
func wantClosed(t *testing.T, c jwtx.Claims[custom], err error) bool {
	t.Helper()
	if err == nil {
		return true
	}
	if !errors.Is(err, jwtx.ErrInvalidToken) || !reflect.DeepEqual(c, jwtx.Claims[custom]{}) {
		t.Fatalf("Verify = %+v, %v; want zero claims and ErrInvalidToken", c, err)
	}
	return false
}

// No input verifies but a signing input that a key of the test signed.
func FuzzVerify(f *testing.F) {
	verifiers, signed := map[string]*jwtx.Verifier[custom]{}, map[string]bool{}
	for _, s := range suites() {
		verifiers[s.name] = mustVerifier[custom](f, config(s.keys))
		token := s.token(goodPayload().add("role", `"admin"`))
		signed[token[:strings.LastIndexByte(token, '.')]] = true
		p := strings.Split(token, ".")
		for _, seed := range []string{
			token, token + "=", token + "\n", token + ".", p[0] + "." + p[1] + ".", p[0] + ".." + p[2], "." + p[1] + "." + p[2],
			token[:len(token)-1], forge(s.other, goodHeader(s.name).String(), goodPayload().String()),
			forge(s.sign, goodHeader("none").String(), goodPayload().String()),
		} {
			f.Add(seed)
		}
	}
	f.Add("")
	f.Add("..")
	f.Add(strings.Repeat("a", 8193))
	f.Fuzz(func(t *testing.T, token string) {
		for name, v := range verifiers {
			c, err := v.Verify(keyring.NewSecret(token), t0)
			if wantClosed(t, c, err) && !signed[token[:max(strings.LastIndexByte(token, '.'), 0)]] {
				t.Fatalf("%s accepts a token nobody signed: %q", name, token)
			}
		}
	})
}

var integerLiteral = regexp.MustCompile(`^-?(0|[1-9]\d*)$`)

// oracle is the contract of an accepted token, written again with nothing of the
// package: a map for the object and big integers for the times.
func oracle(header, payload []byte, now time.Time) error {
	if !utf8.Valid(header) || !utf8.Valid(payload) {
		return errors.New("not UTF-8")
	}
	var h map[string]any
	if err := json.Unmarshal(header, &h); err != nil {
		return err
	}
	if !reflect.DeepEqual(h, map[string]any{"alg": "HS256", "kid": "k1", "typ": family + "+jwt"}) {
		return errors.New("another header")
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(payload, &p); err != nil {
		return err
	}
	texts := map[string]string{}
	for _, name := range []string{"iss", "aud", "sub", "jti"} {
		var s *string
		if err := json.Unmarshal(p[name], &s); err != nil || s == nil || *s == "" {
			return errors.New("no " + name)
		}
		texts[name] = *s
	}
	if texts["iss"] != issuer || texts["aud"] != audience {
		return errors.New("another issuer or audience")
	}
	times := map[string]*big.Int{"nbf": new(big.Int)}
	for _, name := range []string{"iat", "exp", "gav", "nbf", "auth_time"} {
		raw, there := p[name]
		if !there && (name == "nbf" || name == "auth_time") {
			continue
		}
		if !integerLiteral.Match(raw) {
			return errors.New(name + " is no integer")
		}
		times[name], _ = new(big.Int).SetString(string(raw), 10)
	}
	at := big.NewInt(now.Unix())
	life := new(big.Int).Sub(times["exp"], times["iat"])
	if times["gav"].Cmp(big.NewInt(1)) != 0 || life.Sign() <= 0 || life.Cmp(big.NewInt(int64(lifetime/time.Second))) > 0 {
		return errors.New("another version or lifetime")
	}
	if times["iat"].Cmp(at) > 0 || times["exp"].Cmp(at) <= 0 || times["nbf"].Cmp(at) > 0 {
		return errors.New("not valid now")
	}
	return nil
}

// The signature is real, so the fuzzer reaches every check behind it.
func FuzzVerify_AuthenticBytes(f *testing.F) {
	s := suites()[0]
	v := mustVerifier[custom](f, config(s.keys))
	good := goodPayload().add("sid", `"s1"`).add("nbf", unix(t0)).add("auth_time", unix(t0)).add("amr", `["pwd"]`).add("role", `"x"`).add("level", "2")
	header := goodHeader("HS256")
	for _, payload := range []object{
		good, goodPayload(), good.add("sub", `"u2"`), good.with("exp", "9223372036854775807"), good.with("iat", "-9223372036854775808"),
		good.with("nbf", "null"), good.with("gav", "1.0"), good.with("aud", `["api"]`), good.rename("sub", "SUB"), good.rename("sub", `\u0073ub`), good.with("sub", "\"\xff\""),
	} {
		f.Add([]byte(header.String()), []byte(payload.String()))
	}
	for _, h := range []object{header.add("crit", `["exp"]`), header.add("alg", `"none"`), header.with("kid", "null"), header.rename("alg", "ALG"), header.with("typ", `"JWT"`)} {
		f.Add([]byte(h.String()), []byte(good.String()))
	}
	f.Fuzz(func(t *testing.T, header, payload []byte) {
		c, err := v.Verify(keyring.NewSecret(forge(s.sign, string(header), string(payload))), t0)
		if !wantClosed(t, c, err) {
			return
		}
		if err := oracle(header, payload, t0); err != nil {
			t.Fatalf("accepted against the contract (%v): %q %q", err, header, payload)
		}
	})
}

// Issue never signs what Verify refuses, and never another claim than it was
// given.
func FuzzIssue_VerifiesOrRefuses(f *testing.F) {
	s := suites()[0]
	i, v := mustIssuer[custom](f, config(s.keys)), mustVerifier[custom](f, config(s.keys))
	now := t0.UnixNano()
	f.Add("u1", "t1", "s1", "admin", now, now+int64(time.Minute))
	f.Add("u1", "", "", "", now+999_999_999, int64(0))
	f.Add("", "t1", "", "", now, now)
	f.Add("u\xff", "t1", "", "\xff", now, now+1)
	f.Add("<u>&\u2028", `"`, `\`, "\x00", int64(-1), int64(1_000_000_000))
	f.Add("u1", "", "", "", int64(1<<63-1), int64(0))
	f.Add("u1", "", "", "", int64(-1<<63), int64(-1<<63+2_000_000_000))
	f.Fuzz(func(t *testing.T, subject, id, sid, role string, nowNanos, expNanos int64) {
		now := time.Unix(0, nowNanos)
		given := jwtx.Claims[custom]{Subject: subject, ID: id, SessionID: sid, Custom: custom{Role: role}}
		if expNanos != 0 {
			given.ExpiresAt = time.Unix(0, expNanos)
		}
		token, written, err := i.Issue(given, now)
		if err != nil {
			if !token.IsZero() || errors.Is(err, jwtx.ErrInvalidToken) || !reflect.DeepEqual(written, jwtx.Claims[custom]{}) {
				t.Fatalf("Issue = %+v, %v; want no token, no claims and a plain error", written, err)
			}
			return
		}
		read, err := v.Verify(token, now)
		if err != nil {
			t.Fatalf("Verify refuses what Issue signed: %v", err)
		}
		// encoding/json writes U+FFFD for each invalid byte of a field of T.
		written.Custom.Role = string([]rune(role))
		if !reflect.DeepEqual(read, written) || read.Subject != subject || id != "" && read.ID != id || read.SessionID != sid {
			t.Fatalf("Verify = %+v, Issue wrote %+v", read, written)
		}
	})
}
