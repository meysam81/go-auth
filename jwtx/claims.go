package jwtx

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
)

// formatVersion is the gav claim. A verifier refuses any other.
const formatVersion = 1

// Claims of one token; T is a struct of the family's own claims.
//
// Every time in returned claims is UTC and in whole seconds.
type Claims[T any] struct {
	// Subject is the sub claim, required.
	Subject string
	// ID is the jti claim. Issue mints 16 random bytes in base64url when it is
	// empty. It identifies a token; the bytes of the token do not.
	ID string
	// SessionID is the sid claim: the id of the session family. Empty is absent.
	SessionID string
	// IssuedAt is the iat claim. Issue sets it and ignores what is there.
	IssuedAt time.Time
	// ExpiresAt is the exp claim. Zero means now + Lifetime, and nothing later
	// is accepted.
	ExpiresAt time.Time
	// NotBefore is the nbf claim. Zero is absent.
	NotBefore time.Time
	// AuthTime is the auth_time claim. Zero is absent.
	AuthTime time.Time
	// Methods is the amr claim. Empty is absent.
	Methods []amr.Method
	// Custom is flattened into the payload.
	Custom T
}

// payload is the reserved claims in the order they are written.
type payload struct {
	Issuer    string       `json:"iss"`
	Audience  string       `json:"aud"`
	Subject   string       `json:"sub"`
	ID        string       `json:"jti"`
	SessionID string       `json:"sid,omitempty"`
	IssuedAt  int64        `json:"iat"`
	ExpiresAt int64        `json:"exp"`
	NotBefore *int64       `json:"nbf,omitempty"`
	AuthTime  *int64       `json:"auth_time,omitempty"`
	Methods   []amr.Method `json:"amr,omitempty"`
	Version   int64        `json:"gav"`
}

// numericDate is nil for an absent time.
func numericDate(t time.Time) *int64 {
	if t.IsZero() {
		return nil
	}
	seconds := t.Unix()
	return &seconds
}

// instant is the time a verifier reads from a numeric date, zero for nil.
func instant(seconds *int64) time.Time {
	if seconds == nil {
		return time.Time{}
	}
	return time.Unix(*seconds, 0).UTC()
}

// readPayload checks the reserved claims, each read by its exact name.
func (s *settings) readPayload(m map[string]json.RawMessage, now time.Time) (payload, error) {
	var p payload
	var ok bool
	if p.Issuer, ok = text(m["iss"]); !ok || p.Issuer != s.issuer {
		return p, fail("iss")
	}
	if p.Audience, ok = text(m["aud"]); !ok || p.Audience != s.audience {
		return p, fail("aud")
	}
	if p.Subject, ok = text(m["sub"]); !ok || p.Subject == "" {
		return p, fail("sub")
	}
	if p.ID, ok = text(m["jti"]); !ok || p.ID == "" {
		return p, fail("jti")
	}
	if p.Version, ok = integer(m["gav"]); !ok || p.Version != formatVersion {
		return p, fail("gav")
	}
	if p.IssuedAt, ok = integer(m["iat"]); !ok {
		return p, fail("iat")
	}
	if p.ExpiresAt, ok = integer(m["exp"]); !ok {
		return p, fail("exp")
	}
	err := p.readOptional(m)
	if err == nil {
		err = s.checkTimes(&p, now)
	}
	return p, err
}

// readOptional reads the claims that may be absent. One that is there has its
// type: null is refused, or a null nbf would skip its check.
func (p *payload) readOptional(m map[string]json.RawMessage) error {
	if raw, there := m["sid"]; there {
		sid, ok := text(raw)
		if !ok {
			return fail("sid")
		}
		p.SessionID = sid
	}
	for _, date := range []struct {
		name string
		to   **int64
	}{{"nbf", &p.NotBefore}, {"auth_time", &p.AuthTime}} {
		if raw, there := m[date.name]; there {
			seconds, ok := integer(raw)
			if !ok {
				return fail(date.name)
			}
			*date.to = &seconds
		}
	}
	raw, there := m["amr"]
	if !there {
		return nil
	}
	var entries []json.RawMessage
	if raw[0] != '[' || json.Unmarshal(raw, &entries) != nil {
		return fail("amr")
	}
	for _, entry := range entries {
		method, ok := text(entry)
		if !ok {
			return fail("amr")
		}
		p.Methods = append(p.Methods, amr.Method(method))
	}
	return nil
}

// checkTimes compares whole seconds as integers. A time.Time made of a huge
// claim wraps into the past, and so does the difference of two huge claims.
func (s *settings) checkTimes(p *payload, now time.Time) error {
	latest := now.Add(s.leeway).Unix()
	if p.ExpiresAt <= p.IssuedAt {
		return fail("order")
	}
	if uint64(p.ExpiresAt)-uint64(p.IssuedAt) > uint64(s.lifetime/time.Second) {
		return fail("lifetime")
	}
	if p.IssuedAt > latest {
		return fail("future")
	}
	if p.ExpiresAt <= now.Add(-s.leeway).Unix() {
		return fail("expired")
	}
	if p.NotBefore != nil && *p.NotBefore > latest {
		return fail("early")
	}
	return nil
}

// decode reads the fields of T from a payload.
//
// encoding/json panics for some types, such as an embedded pointer to an
// unexported struct under a name of its own, and a method of T can. That is an
// error here, so that no token crashes a verifier.
func decode[T any](body []byte) (custom T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("a panic: %v", r)
		}
	}()
	err = json.Unmarshal(body, &custom)
	return custom, err
}
