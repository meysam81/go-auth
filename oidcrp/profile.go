package oidcrp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/meysam81/go-auth/v2/audit"
)

var errEmails = errors.New("the provider did not answer with a list of addresses")

// account reads the account behind an access token (the OAuth 2.0 profile).
func (c *Client) account(ctx context.Context, p Provider, access string) (Verified, error) {
	got, err := c.ask(ctx, p.Endpoints.User, access)
	if err != nil {
		return Verified{}, passed("read the account", err)
	}
	if unavailable(got) {
		return Verified{}, infra("read the account", statusError(got.status))
	}
	m, err := members(got.body)
	subject, ok := accountID(m["id"])
	if got.status != http.StatusOK || err != nil || !ok {
		return Verified{}, refuse(audit.ReasonClaims, "user")
	}
	v := Verified{ProviderID: p.ID, Issuer: p.Issuer, Subject: subject, Claims: listed(m, p.Claims)}
	if p.EmailProof == PrimaryVerifiedEmail {
		if err := c.addresses(ctx, p, access, &v); err != nil {
			return Verified{}, err
		}
	}
	return v, nil
}

func (c *Client) ask(ctx context.Context, endpoint, access string) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return reply{}, errDocument
	}
	req.Header.Set("Authorization", "Bearer "+access)
	return c.send(req)
}

// unavailable reports an answer that says nothing about the account.
func unavailable(got reply) bool {
	return got.status >= http.StatusInternalServerError || got.status == http.StatusTooManyRequests ||
		(got.status == http.StatusForbidden &&
			(got.header.Get("Retry-After") != "" || got.header.Get("X-RateLimit-Remaining") == "0"))
}

// accountID reads an id as the digits the provider wrote. A floating-point value
// would rewrite a large one, and with it the identity key.
func accountID(raw json.RawMessage) (string, bool) {
	if s, ok := text(raw); ok {
		return s, printableSubject(s)
	}
	if len(raw) == 0 || len(raw) > maxSubject || raw[0] == '0' {
		return "", false
	}
	for _, digit := range raw {
		if digit < '0' || digit > '9' {
			return "", false
		}
	}
	return string(raw), true
}

// addresses reads the primary address into v. A grant that does not allow it
// yields none.
func (c *Client) addresses(ctx context.Context, p Provider, access string, v *Verified) error {
	got, err := c.ask(ctx, p.Endpoints.Emails, access)
	if err != nil {
		return passed("read the addresses", err)
	}
	switch {
	case unavailable(got):
		return infra("read the addresses", statusError(got.status))
	case got.status == http.StatusNotFound || got.status == http.StatusForbidden:
		return nil
	case got.status != http.StatusOK:
		return infra("read the addresses", statusError(got.status))
	}
	primary, err := primaryAddress(got.body)
	if err != nil {
		return infra("read the addresses", err)
	}
	given, ok := text(primary["email"])
	switch {
	case !ok || !address(given):
	case string(primary["verified"]) == "true":
		v.Email = given
	default:
		v.UnprovenEmail, v.UnprovenEmailSource = given, "emails_endpoint"
		v.EmailDenied = string(primary["verified"]) == "false"
	}
	return nil
}

// primaryAddress returns the one entry marked primary, or nothing when none or
// more than one is.
func primaryAddress(body []byte) (map[string]json.RawMessage, error) {
	entries, ok := array(body) // with the white space of JSON around it, and no other; members bounds each
	if !ok {
		return nil, errEmails
	}
	var primary map[string]json.RawMessage
	for _, entry := range entries {
		m, err := members(entry)
		if err != nil {
			return nil, errEmails
		}
		if string(m["primary"]) != "true" {
			continue
		}
		if primary != nil {
			return map[string]json.RawMessage{}, nil
		}
		primary = m
	}
	return primary, nil
}
