package jwtx_test

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/jwtx"
)

// wireClaims are the members of a token of this file as another program reads them.
type wireClaims struct {
	Issuer    string       `json:"iss"`
	Audience  string       `json:"aud"`
	Subject   string       `json:"sub"`
	ID        string       `json:"jti"`
	SessionID string       `json:"sid"`
	IssuedAt  int64        `json:"iat"`
	ExpiresAt int64        `json:"exp"`
	NotBefore int64        `json:"nbf"`
	AuthTime  int64        `json:"auth_time"`
	Methods   []amr.Method `json:"amr"`
	Role      string       `json:"role"`
	Level     int          `json:"level"`
}

// A second JOSE implementation (RFC 7515, RFC 7518, RFC 8037) accepts what Issue signs
// under the one algorithm of the key and reads what Issue returned. Under every other
// algorithm, and with one bit of the signature changed, it refuses the same token.
func TestInterop_GoJoseVerifiesIssuedTokens(t *testing.T) {
	t.Parallel()
	public := map[string]func() any{
		"HS256": func() any { // the subkey, derived here and not by keyring
			return must(hkdf.Key(sha256.New, ringSecrets()[0], nil, "go-auth/keyring/v1/mac/jwtx."+family, 32))
		},
		"ES256": func() any { return &ecKeys()[0].PublicKey },
		"EdDSA": func() any { return edKeys()[0].Public() },
		"RS256": func() any { return &rsaKeys()[0].PublicKey },
	}
	algorithms := []jose.SignatureAlgorithm{jose.HS256, jose.ES256, jose.EdDSA, jose.RS256}
	eachSuite(t, func(t *testing.T, s suite, _ *jwtx.Verifier[custom]) {
		key := public[s.name]()
		if _, private := key.(crypto.Signer); private {
			t.Fatal("the key verifies with its private half")
		}
		token, written := issue(t, mustIssuer[custom](t, config(s.keys)), fullClaims(), t0)
		for _, alg := range algorithms {
			parsed, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{alg})
			if string(alg) != s.name {
				if err == nil {
					t.Errorf("parsed with only %s allowed", alg)
				}
				continue
			}
			if err != nil {
				t.Fatalf("go-jose does not parse the token: %v", err)
			}
			payload, err := parsed.Verify(key)
			if err != nil {
				t.Fatalf("go-jose refuses the signature: %v", err)
			}
			header := parsed.Signatures[0].Protected
			if header.Algorithm != s.name || header.KeyID != "k1" || header.ExtraHeaders[jose.HeaderType] != family+"+jwt" || len(header.ExtraHeaders) != 1 {
				t.Errorf("header %+v", header)
			}
			var got wireClaims
			if err := json.Unmarshal(payload, &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Methods) != 2 || got.Methods[0] != written.Methods[0] || got.Methods[1] != written.Methods[1] {
				t.Errorf("amr %v, want %v", got.Methods, written.Methods)
			}
			got.Methods = nil
			want := wireClaims{
				Issuer: issuer, Audience: audience, Subject: written.Subject, ID: written.ID, SessionID: written.SessionID,
				IssuedAt: written.IssuedAt.Unix(), ExpiresAt: written.ExpiresAt.Unix(), NotBefore: written.NotBefore.Unix(), AuthTime: written.AuthTime.Unix(),
				Role: written.Custom.Role, Level: written.Custom.Level,
			}
			if !bytes.Equal(must(json.Marshal(got)), must(json.Marshal(want))) {
				t.Errorf("claims %+v, want %+v", got, want)
			}
		}

		_, _, signature := segments(t, token)
		input := token[:strings.LastIndexByte(token, '.')+1]
		for at := range signature {
			signature[at] ^= 1
			parsed, err := jose.ParseSignedCompact(input+base64.RawURLEncoding.EncodeToString(signature), []jose.SignatureAlgorithm{jose.SignatureAlgorithm(s.name)})
			if err == nil {
				_, err = parsed.Verify(key)
			}
			if err == nil {
				t.Errorf("go-jose accepts the token with a bit of byte %d changed", at)
			}
			signature[at] ^= 1
		}
	})
}
