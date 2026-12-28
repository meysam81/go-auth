package oidcrp

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/meysam81/go-auth/v2/audit"
)

const (
	claimEmail             = "email"
	claimPreferredUsername = "preferred_username"
)

// rawToken is what an ID token says before its signature is checked. It picks
// the keys that are tried and decides nothing else.
type rawToken struct {
	alg, kid, issuer string

	named  bool   // a kid is present
	tenant string // the tenant segment of issuer under a template
}

// maxHeader bounds the header of an ID token, which go-jose reads several times and
// into values of any type: a list of lists, each of them short, costs over a hundred
// times its size there. A chain of certificates has room.
const maxHeader = 64 << 10

// base64url refuses padding and nonzero trailing bits, but skips CR and LF.
var base64url = base64.RawURLEncoding.Strict()

// peek reads the header of a compact token. One byte string has one spelling:
// three segments of the base64url alphabet and nothing else.
func peek(raw, template string, algorithms []string) (rawToken, error) {
	malformed := refuse(audit.ReasonSignature, "ID token form")
	segments := strings.SplitN(raw, ".", 4) // a fourth is one too many; the rest is not looked at
	if len(segments) != 3 {
		return rawToken{}, malformed
	}
	var parts [3][]byte
	for i, segment := range segments {
		b, err := base64url.DecodeString(segment)
		if err != nil || len(b) == 0 || strings.ContainsAny(segment, "\r\n") {
			return rawToken{}, malformed
		}
		parts[i] = b
	}
	if len(parts[0]) > maxHeader {
		return rawToken{}, malformed
	}
	header, err := members(parts[0])
	if err != nil {
		return rawToken{}, malformed
	}
	var t rawToken
	var ok bool
	if t.alg, ok = text(header["alg"]); !ok || !slices.Contains(algorithms, t.alg) {
		return rawToken{}, refuse(audit.ReasonSignature, "ID token algorithm")
	}
	// RFC 7515 section 4.1.11: this package understands no extension.
	if _, critical := header["crit"]; critical {
		return rawToken{}, malformed
	}
	if kid, present := header["kid"]; present {
		if t.kid, t.named = text(kid); !t.named {
			return rawToken{}, malformed
		}
	}
	if !bounded(parts[1]) {
		return rawToken{}, malformed
	}
	if claims, err := members(parts[1]); err == nil { // publishedKeys refuses one that does not read
		t.issuer, _ = text(claims["iss"])
	}
	t.tenant, _ = tenantIn(template, t.issuer)
	return t, nil
}

// publishedKeys is a fixed key set that keeps the payload it verified, so that a
// refusal of the library after the signature can be told from one before it. A signed
// payload that does not read is refused here: go-oidc would decode each of a name
// written a thousand times.
type publishedKeys struct {
	set     oidc.StaticKeySet
	payload []byte
}

func (k *publishedKeys) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	payload, err := k.set.VerifySignature(ctx, raw)
	k.payload = payload
	if err == nil {
		_, err = members(payload)
	}
	return payload, err
}

// verifyIDToken checks the signature and the algorithm with go-oidc and returns
// the signed payload. The three settings switch the claim checks of go-oidc off,
// because they are not the rules of this package: judge makes every one. The
// payload is also returned with the error when only its claims were refused.
//
// A token is checked against at most 4 keys of a set: more than maxTried refuse it
// before any signature is checked. A set is read again at most once for one sign-in,
// so one refused sign-in costs at most 8 checks.
//
// No text of go-oidc leaves here: it quotes the token.
func verifyIDToken(ctx context.Context, raw string, keys []signingKey, algorithms []string) ([]byte, error) {
	if len(keys) > maxTried {
		return nil, refuse(audit.ReasonSignature, strconv.Itoa(len(keys))+" keys fit the ID token")
	}
	set := &publishedKeys{}
	for _, k := range keys {
		set.set.PublicKeys = append(set.set.PublicKeys, k.public)
	}
	_, err := oidc.NewVerifier("", set, &oidc.Config{
		SkipIssuerCheck: true, SkipClientIDCheck: true, SkipExpiryCheck: true, SupportedSigningAlgs: algorithms,
	}).Verify(ctx, raw)
	switch {
	case set.payload == nil:
		return nil, refuse(audit.ReasonSignature, "ID token signature")
	case err != nil:
		return set.payload, refuse(audit.ReasonClaims, "ID token claims")
	}
	return set.payload, nil
}

// identity is what an accepted ID token says about the person.
type identity struct {
	issuer  string // concrete
	subject string
	tenant  string
	claims  map[string]json.RawMessage
}

// judge decides every claim of a verified payload against now, with ClockSkew as
// the only tolerance and IssuerAliases as the only other spellings. What go-oidc
// would allow plays no part.
func (c *Client) judge(p Provider, f flow, responseIssuer string, payload []byte, now time.Time) (identity, error) {
	m, err := members(payload)
	if err != nil {
		return identity{}, refuse(audit.ReasonClaims, "ID token payload")
	}
	id := identity{claims: m}
	skew := c.cfg.ClockSkew
	for _, check := range []struct {
		name string
		ok   func() bool
	}{
		{"tid", func() bool { return tenantClaim(p, m, &id) }},
		{"iss", func() bool { return issuerClaim(p, m, responseIssuer, &id) }},
		{"aud", func() bool { return audienceClaim(m, p.ClientID) }},
		{"exp", func() bool {
			exp, ok := numericDate(m["exp"])
			return ok && now.Before(exp.Add(skew))
		}},
		{"iat", func() bool {
			iat, ok := numericDate(m["iat"])
			return ok && !iat.After(now.Add(skew)) && !iat.Before(time.UnixMicro(f.BegunAt).Add(-skew))
		}},
		{"nbf", func() bool {
			raw, present := m["nbf"]
			nbf, ok := numericDate(raw)
			return !present || (ok && !nbf.After(now.Add(skew)))
		}},
		{"nonce", func() bool {
			nonce, ok := text(m["nonce"])
			return ok && subtle.ConstantTimeCompare([]byte(nonce), []byte(f.Nonce)) == 1
		}},
		{"sub", func() bool {
			var ok bool
			id.subject, ok = text(m["sub"])
			return ok && printableSubject(id.subject)
		}},
		{"tenant", func() bool { return !refusedTenant(p, m) }},
	} {
		if !check.ok() {
			return identity{}, refuse(audit.ReasonClaims, "ID token "+check.name)
		}
	}
	return id, nil
}

// tenantClaim reads tid. Under a template it must be a tenant, because the
// issuer is made of it.
func tenantClaim(p Provider, m map[string]json.RawMessage, id *identity) bool {
	id.tenant, _ = text(m["tid"])
	return p.IssuerRule != TenantTemplate || isTenant(id.tenant)
}

func isTenant(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return !alphanumeric(r) && r != '-' })
}

// tenantIn returns the tenant that turns template into issuer.
func tenantIn(template, issuer string) (string, bool) {
	before, after, templated := strings.Cut(template, placeholder)
	rest, ok := strings.CutPrefix(issuer, before)
	if !templated || !ok {
		return "", false
	}
	tenant, ok := strings.CutSuffix(rest, after)
	return tenant, ok && isTenant(tenant)
}

// issuerClaim compares iss, and with it the iss of the response.
func issuerClaim(p Provider, m map[string]json.RawMessage, responseIssuer string, id *identity) bool {
	iss, ok := text(m["iss"])
	id.issuer = p.Issuer
	if p.IssuerRule == TenantTemplate {
		id.issuer = strings.ReplaceAll(p.Issuer, placeholder, id.tenant)
	}
	return ok && (iss == id.issuer || slices.Contains(p.IssuerAliases, iss)) &&
		(responseIssuer == "" || responseIssuer == id.issuer)
}

// audienceClaim accepts further audiences only when azp names the client:
// enterprise providers add their own (OIDC Core section 3.1.3.7). An azp that is
// null, not a string or empty counts as missing.
func audienceClaim(m map[string]json.RawMessage, client string) bool {
	one, single := text(m["aud"])
	audiences, ok := texts(m["aud"])
	if single {
		audiences = []string{one}
	} else if !ok {
		return false
	}
	party, _ := text(m["azp"])
	return slices.Contains(audiences, client) && (party == client || (party == "" && len(audiences) == 1))
}

// refusedTenant reports a tid that is in the list, without letter case, or that
// cannot be compared with it.
func refusedTenant(p Provider, m map[string]json.RawMessage) bool {
	raw, present := m["tid"]
	if !present || len(p.RefusedTenants) == 0 {
		return false
	}
	tenant, ok := text(raw)
	return !ok || slices.ContainsFunc(p.RefusedTenants, func(refused string) bool { return strings.EqualFold(refused, tenant) })
}
