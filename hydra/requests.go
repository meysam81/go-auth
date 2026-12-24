package hydra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const (
	loginPath   = "/admin/oauth2/auth/requests/login"
	consentPath = "/admin/oauth2/auth/requests/consent"
)

// OAuthClient is the registered OAuth 2.0 client a request comes from. Every
// field but ClientID was chosen by whoever registered the client.
//
// RequestObjectSigningAlg, JWKS, JWKSURI and RequestURIs are the metadata
// that enable OIDC request objects (a signed authorization request, passed by
// value or by reference); an application that refuses such clients reads them.
// An absent or null string or list decodes to its zero value. JWKS is the raw
// jwks value, nil only when it is absent, null or exactly {} (what Hydra
// returns for a client without keys). Any object with a member, a "keys" of []
// or null included, and any value that is not an object, is kept: Hydra
// honors a request object for a client registered with {"keys":[]}, so "has a
// jwks" is JWKS != nil and an application refusing such clients must use it.
type OAuthClient struct {
	ClientID                string          `json:"client_id"`
	ClientName              string          `json:"client_name"`
	RedirectURIs            []string        `json:"redirect_uris"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	Scope                   string          `json:"scope"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	RequestObjectSigningAlg string          `json:"request_object_signing_alg"`
	JWKS                    json.RawMessage `json:"jwks"`
	JWKSURI                 string          `json:"jwks_uri"`
	RequestURIs             []string        `json:"request_uris"`
	CreatedAt               time.Time       `json:"created_at"`
}

// members is a JSON object's members, undecoded.
type members map[string]json.RawMessage

// UnmarshalJSON decodes the client and normalizes JWKS: null and {} become
// nil; anything else, an empty or null keys member included, stays.
func (c *OAuthClient) UnmarshalJSON(b []byte) error {
	type plain OAuthClient // no methods: avoids recursing into this one
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if len(p.JWKS) > 0 {
		var m members
		if json.Unmarshal(p.JWKS, &m) == nil && len(m) == 0 {
			p.JWKS = nil
		}
	}
	*c = OAuthClient(p)
	return nil
}

// LoginRequest is a login request Hydra holds for the application.
type LoginRequest struct {
	Challenge      string      `json:"challenge"`
	Skip           bool        `json:"skip"`
	Subject        string      `json:"subject"`
	RequestURL     string      `json:"request_url"`
	RequestedScope []string    `json:"requested_scope"`
	SessionID      string      `json:"session_id"`
	Client         OAuthClient `json:"client"`
}

// AcceptLogin is the application's answer that Subject signed in.
type AcceptLogin struct {
	Subject  string   `json:"subject"`
	Remember bool     `json:"remember"`
	ACR      string   `json:"acr,omitempty"`
	AMR      []string `json:"amr,omitempty"`
}

// ConsentRequest is a consent request Hydra holds for the application.
// ConsentRequestID, unlike Challenge, names the grant for
// RevokeConsent.ConsentRequestID.
type ConsentRequest struct {
	Challenge         string      `json:"challenge"`
	ConsentRequestID  string      `json:"consent_request_id"`
	Skip              bool        `json:"skip"`
	Subject           string      `json:"subject"`
	RequestURL        string      `json:"request_url"`
	RequestedScope    []string    `json:"requested_scope"`
	RequestedAudience []string    `json:"requested_access_token_audience"`
	LoginChallenge    string      `json:"login_challenge"`
	Client            OAuthClient `json:"client"`
}

// AcceptConsent is the application's grant. GrantAudience becomes the token's
// aud, which a resource server compares (oauthrs.RequireAudience). The
// application decides it: choose it from its own resources, and never copy
// ConsentRequest.RequestedAudience.
type AcceptConsent struct {
	GrantScope    []string       `json:"grant_scope"`
	GrantAudience []string       `json:"grant_access_token_audience,omitempty"` // the application's grant; nil grants none
	Remember      bool           `json:"remember"`
	Session       ConsentSession `json:"session"`
}

// ConsentSession carries claims into the tokens. AccessToken becomes the
// access token's ext: a JSON object marshaled from the application's struct.
type ConsentSession struct {
	AccessToken json.RawMessage `json:"access_token,omitempty"`
}

// Reject refuses a login or consent request with an OAuth 2.0 error code;
// the client is shown both fields, so never put an internal error in them.
type Reject struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// LoginRequest reads the login request challenge names.
func (c *Client) LoginRequest(ctx context.Context, challenge string) (LoginRequest, error) {
	var out LoginRequest
	if err := c.onChallenge(ctx, http.MethodGet, loginPath, "login_challenge", challenge, nil, &out); err != nil {
		return LoginRequest{}, err // not what was decoded before the error
	}
	return out, nil
}

// AcceptLogin accepts a login request and returns where to send the browser.
func (c *Client) AcceptLogin(ctx context.Context, challenge string, a AcceptLogin) (string, error) {
	if a.Subject == "" {
		return "", errors.New("hydra: AcceptLogin needs a Subject")
	}
	return c.answer(ctx, loginPath+"/accept", "login_challenge", challenge, a)
}

// RejectLogin refuses a login request and returns where to send the browser.
func (c *Client) RejectLogin(ctx context.Context, challenge string, r Reject) (string, error) {
	if r.Error == "" {
		return "", errors.New("hydra: Reject needs an Error")
	}
	return c.answer(ctx, loginPath+"/reject", "login_challenge", challenge, r)
}

// ConsentRequest reads the consent request challenge names.
func (c *Client) ConsentRequest(ctx context.Context, challenge string) (ConsentRequest, error) {
	var out ConsentRequest
	if err := c.onChallenge(ctx, http.MethodGet, consentPath, "consent_challenge", challenge, nil, &out); err != nil {
		return ConsentRequest{}, err // not what was decoded before the error
	}
	return out, nil
}

// AcceptConsent grants a consent request and returns where to send the
// browser.
func (c *Client) AcceptConsent(ctx context.Context, challenge string, a AcceptConsent) (string, error) {
	if at := bytes.TrimSpace(a.Session.AccessToken); len(at) > 0 && (at[0] != '{' || !json.Valid(at)) {
		return "", errors.New("hydra: Session.AccessToken must be a JSON object")
	}
	return c.answer(ctx, consentPath+"/accept", "consent_challenge", challenge, a)
}

// RejectConsent refuses a consent request and returns where to send the
// browser.
func (c *Client) RejectConsent(ctx context.Context, challenge string, r Reject) (string, error) {
	if r.Error == "" {
		return "", errors.New("hydra: Reject needs an Error")
	}
	return c.answer(ctx, consentPath+"/reject", "consent_challenge", challenge, r)
}
