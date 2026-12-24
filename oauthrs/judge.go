package oauthrs

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// introspection is the part of an RFC 7662 answer the rules read. A member of
// another JSON type than the one named here makes the answer unreadable, which
// is a server failure and never a refusal.
type introspection struct {
	Active    bool            `json:"active"`
	TokenUse  *string         `json:"token_use"` // nil when absent or null
	TokenType string          `json:"token_type"`
	ClientID  string          `json:"client_id"`
	Subject   string          `json:"sub"`
	Issuer    string          `json:"iss"`
	Scope     string          `json:"scope"`
	Audience  audience        `json:"aud"`
	Exp       int64           `json:"exp"`
	Iat       int64           `json:"iat"`
	Nbf       int64           `json:"nbf"`
	Cnf       json.RawMessage `json:"cnf"`
	Ext       json.RawMessage `json:"ext"`
}

// audience is the aud member: one string or an array of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("aud: %w", err)
	}
	*a = many
	return nil
}

// verdict is what one answer says of a token: the token, or why it is not
// accepted.
type verdict struct {
	tok Token
	err error
}

// judge applies the rules to an answer, in the order the package documents; the
// first one broken is the reason. It reads no clock and does no I/O.
//
// nbf is compared in whole seconds: time.Unix wraps for a number near the
// largest int64, so as a time an absurd nbf would lie in the past and pass. exp
// is compared as a time, where the same wrap refuses.
func (in *Introspector) judge(ir *introspection, now time.Time) verdict {
	expires := time.Unix(ir.Exp, 0)
	switch {
	case !ir.Active:
		return refuse("token is not active")
	case len(ir.Cnf) != 0 && string(ir.Cnf) != "null":
		return refuse("token is bound to a key (cnf), and no proof of possession is checked here")
	case strings.EqualFold(ir.TokenType, "DPoP"):
		return refuse("token_type is DPoP, and no proof of possession is checked here")
	case !in.tokenUse.admits(ir.TokenUse):
		return refuse("token_use is not access_token")
	case ir.Issuer != in.issuer:
		return refuse("issuer differs")
	case ir.Subject == "":
		return refuse("no subject")
	case ir.ClientID == "":
		return refuse("no client_id")
	case in.clientTokens != AcceptSubjectIsClientID && ir.Subject == ir.ClientID:
		return refuse("subject is the client itself")
	case !in.audience.admits(ir.Audience):
		return refuse("audience does not hold this resource")
	case ir.Exp == 0 || !now.Before(expires):
		return refuse("no exp, or expired")
	case ir.Nbf > now.Add(in.leeway).Unix():
		return refuse("not valid yet")
	}
	return verdict{tok: ir.token()}
}

func refuse(reason string) verdict { return verdict{err: fail(reason)} }

// token copies the answer's facts; an absent instant is the zero time.
func (ir *introspection) token() Token {
	t := Token{
		Subject: ir.Subject, ClientID: ir.ClientID, Issuer: ir.Issuer,
		Scopes: strings.Fields(ir.Scope), Audience: ir.Audience,
		ExpiresAt: time.Unix(ir.Exp, 0), Ext: ir.Ext,
	}
	if ir.TokenUse != nil {
		t.TokenUse = *ir.TokenUse
	}
	if ir.Iat != 0 {
		t.IssuedAt = time.Unix(ir.Iat, 0)
	}
	if ir.Nbf != 0 {
		t.NotBefore = time.Unix(ir.Nbf, 0)
	}
	if string(t.Ext) == "null" {
		t.Ext = nil
	}
	return t
}

// admits reports whether the rule accepts an answer's token_use, nil when the
// answer has none.
func (r TokenUseRule) admits(use *string) bool {
	if use == nil {
		return r == TokenUseNotReported
	}
	return *use == "access_token"
}

func (a AudienceRule) admits(aud audience) bool {
	return a.kind == audienceByCaller || (a.kind == audienceRequired && slices.Contains(aud, a.resource))
}
