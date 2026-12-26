package oauthrs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// maxEntryBytes is the most a verified token may weigh and still be cached.
	maxEntryBytes = 8 << 10
	// elementBytes is what a scope or an audience element weighs beside its
	// bytes: the string header, which an empty element has too.
	elementBytes = 16
)

// introspection is the part of an RFC 7662 answer the rules read. A member of
// another JSON type than its field makes the answer unreadable, which is a
// server failure and never a refusal.
type introspection struct {
	Active    bool
	TokenUse  *string // nil when absent or null
	TokenType string
	ClientID  string
	Subject   string
	Issuer    string
	Scope     string
	Audience  audience
	Exp       int64
	Iat       int64
	Nbf       int64
	Cnf       json.RawMessage
	Ext       json.RawMessage
}

// UnmarshalJSON reads each member once and by its exact name. encoding/json
// alone matches a struct field without regard to case or Unicode folding and
// lets the last one win, so "Sub" or "\u017fub" would replace sub. JSON member
// names are case-sensitive (RFC 7519 section 4): an answer that spells a member
// read here in another way, or repeats it, is unreadable.
func (ir *introspection) UnmarshalJSON(b []byte) error {
	members := map[string]any{ // nil once read
		"active": &ir.Active, "token_use": &ir.TokenUse, "token_type": &ir.TokenType, "client_id": &ir.ClientID,
		"sub": &ir.Subject, "iss": &ir.Issuer, "scope": &ir.Scope, "aud": &ir.Audience,
		"exp": &ir.Exp, "iat": &ir.Iat, "nbf": &ir.Nbf, "cnf": &ir.Cnf, "ext": &ir.Ext,
	}
	d := json.NewDecoder(bytes.NewReader(b))
	open, err := d.Token()
	if err != nil || open == nil { // null has no member, so it is not active
		return err
	}
	if open != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		name := fmt.Sprint(t) // a string: the decoder yields nothing else here
		dst, read := members[name]
		switch {
		case !read:
			for m := range members {
				if strings.EqualFold(name, m) {
					return fmt.Errorf("a member differs from %s only in case", m)
				}
			}
			dst = new(json.RawMessage)
		case dst == nil:
			return fmt.Errorf("%s appears twice", name)
		default:
			members[name] = nil
		}
		if err := d.Decode(dst); err != nil {
			if read {
				return fmt.Errorf("%s: %w", name, err)
			}
			return err
		}
	}
	return nil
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
		return verdict{err: fail("not valid yet")} // time alone makes it valid: never cached
	}
	tok := ir.token()
	return verdict{tok: tok, keep: tok.weight(len(ir.Scope)) <= maxEntryBytes}
}

func refuse(reason string) verdict { return verdict{err: fail(reason), keep: true} }

// weight is what a cached token keeps of the answer, for every member whose
// length the server decides: the issuer and the token use equal what the rules
// ask for. scope is the length of the scope member as received, which the split
// scopes keep alive.
func (t *Token) weight(scope int) int {
	n := len(t.Subject) + len(t.ClientID) + len(t.Ext) + scope + elementBytes*(len(t.Scopes)+len(t.Audience))
	for _, a := range t.Audience {
		n += len(a)
	}
	return n
}

// token copies the answer's facts; an absent instant is the zero time.
func (ir *introspection) token() Token {
	t := Token{
		Subject: ir.Subject, ClientID: ir.ClientID, Issuer: ir.Issuer,
		Scopes: splitScope(ir.Scope), Audience: ir.Audience,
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

// splitScope splits on the space alone, the one separator of RFC 6749 section
// 3.3: any other white space stays inside a scope, which then equals none.
func splitScope(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' })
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
