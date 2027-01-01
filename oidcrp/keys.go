package oidcrp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	maxKeys = 128
	// maxTried bounds the keys of a set one token is checked against, because go-jose
	// encodes the whole payload again for each. A set is read again at most once for one
	// sign-in, so a refused sign-in costs at most twice as many checks. A rotation overlaps two or three keys, each with an
	// id of its own, and a token names its key when the set has several (OIDC Core
	// section 10.1).
	maxTried = 4
	minRSA   = 2048 // RFC 7518 section 3.3
	// maxRSA bounds what one verification costs, which grows with the square of the
	// modulus and does not watch the context. go-jose has the same bound in a variable
	// that a program may raise.
	maxRSA = 4096
)

// signingKey is a public key a provider published for signing.
type signingKey struct {
	id     string
	alg    string // the one algorithm it is for, or empty
	issuer string // the issuer member of a key set that serves several issuers
	public crypto.PublicKey
}

// parseKeys reads a key set key by key, so that one key nobody can read does not
// take the others with it. A key that does not parse, holds a list over the bound, is
// private or symmetric, is RSA under 2048 or over 4096 bits, has a use other than sig
// or has key_ops without verify is passed over (RFC 7517 sections 4.2, 4.3 and 5).
func parseKeys(b []byte) ([]signingKey, error) {
	m, err := fields(b)
	if err != nil {
		return nil, errDocument
	}
	for name, raw := range m {
		if name != "keys" && !bounded(raw) {
			return nil, errDocument
		}
	}
	entries, ok := array(m["keys"])
	if !ok || len(entries) > maxKeys {
		return nil, errDocument
	}
	var out []signingKey
	for _, entry := range entries {
		if key, ok := parseKey(entry); ok {
			out = append(out, key)
		}
	}
	return out, nil
}

func parseKey(raw json.RawMessage) (signingKey, bool) {
	m, err := members(raw)
	if err != nil {
		return signingKey{}, false
	}
	var key signingKey
	use := "sig"
	for name, into := range map[string]*string{"kid": &key.id, "alg": &key.alg, "issuer": &key.issuer, "use": &use} {
		value, present := m[name]
		if !present {
			continue
		}
		var ok bool
		if *into, ok = text(value); !ok {
			return signingKey{}, false
		}
	}
	if use != "sig" {
		return signingKey{}, false
	}
	if value, present := m["key_ops"]; present {
		if ops, _ := texts(value); !slices.Contains(ops, "verify") {
			return signingKey{}, false
		}
	}
	var parsed jose.JSONWebKey
	if parsed.UnmarshalJSON(raw) != nil || !parsed.Valid() {
		return signingKey{}, false
	}
	switch public := parsed.Key.(type) {
	case *rsa.PublicKey:
		if bits := public.N.BitLen(); bits < minRSA || bits > maxRSA {
			return signingKey{}, false
		}
		// A modulus with leading zero octets keeps their length, which weigh does not see.
		parsed.Key = &rsa.PublicKey{N: new(big.Int).SetBytes(public.N.Bytes()), E: public.E}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default: // a private or a symmetric key
		return signingKey{}, false
	}
	key.public = parsed.Key
	return key, true
}

// fits reports whether the key is of the type alg signs with, on its curve.
func (k signingKey) fits(alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch public := k.public.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")
	case *ecdsa.PublicKey:
		return map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg] == public.Params().Name
	default:
		return alg == algEdDSA
	}
}

// fitting picks the keys that may have signed t. With a kid only keys of that id
// are tried, and verifyIDToken refuses the token when they are more than maxTried.
// Under a template the issuer of the key, with the tenant filled in,
// is the issuer of the token: one key set serves every tenant, and a key of one
// is not a key of another.
func fitting(keys []signingKey, t rawToken, rule IssuerRule) []signingKey {
	var out []signingKey
	for _, k := range keys {
		switch {
		case !k.fits(t.alg), t.named && k.id != t.kid:
		case rule == TenantTemplate && (k.issuer == "" || strings.ReplaceAll(k.issuer, placeholder, t.tenant) != t.issuer):
		default:
			out = append(out, k)
		}
	}
	return out
}

func (c *Client) fetchKeys(from string) fetchDocument {
	return func(ctx context.Context) (*document, error) {
		body, err := c.read(ctx, from)
		if err != nil {
			return nil, passed("read the signing keys", err)
		}
		keys, err := parseKeys(body)
		if err != nil {
			return nil, infra("read the signing keys", err)
		}
		return &document{keys: keys}, nil
	}
}

// signed verifies the signature of raw and returns its payload. The key set is
// read again, once, when no held key fits the token, or none verifies a token
// that names no key: the provider may have rotated. Each of the two sets is held to
// maxTried, so a refused sign-in costs at most 8 checks. While the last request for the
// set failed, a token that the newest set cannot answer for is not refused: the error is
// that of the request. So it is when a request was due and there was no room to note it.
func (c *Client) signed(ctx context.Context, p Provider, meta metadata, raw string, now time.Time) ([]byte, error) {
	token, err := peek(raw, p.Issuer, p.Algorithms)
	if err != nil {
		return nil, err
	}
	at := place{kind: keysDocument, url: meta.jwks}
	fetch := c.fetchKeys(meta.jwks)
	doc, err := c.documents.get(ctx, p.ID, at, now, fetch)
	if err != nil {
		return nil, err
	}
	keys := fitting(doc.keys, token, p.IssuerRule)
	payload, err := verifyIDToken(ctx, raw, keys, p.Algorithms)
	if payload != nil || (token.named && len(keys) > 0) {
		return payload, err
	}
	fresh, again := c.documents.refetch(ctx, p.ID, at, doc, now, fetch)
	if fresh != nil {
		keys = fitting(fresh.keys, token, p.IssuerRule)
		payload, err = verifyIDToken(ctx, raw, keys, p.Algorithms)
	}
	if again != nil && payload == nil && (!token.named || len(keys) == 0) {
		return nil, again
	}
	return payload, err
}
