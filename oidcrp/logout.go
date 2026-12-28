package oidcrp

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
)

// LogoutURL builds the RP-initiated logout redirect. A zero idToken omits
// id_token_hint. A provider without the endpoint, and the OAuth 2.0 profile,
// answer [ErrNoEndSession].
func (c *Client) LogoutURL(ctx context.Context, p Provider, idToken keyring.Secret, postLogoutURI string, now time.Time) (string, error) {
	if err := c.ready(now); err != nil {
		return "", err
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	if _, ok := returnAddress(postLogoutURI); !ok {
		return "", errors.New("oidcrp: the post-logout URI is neither an absolute https URL nor http on a loopback host")
	}
	if p.Protocol == OAuth2 {
		return "", ErrNoEndSession
	}
	meta, err := c.metadata(ctx, p, now)
	if err != nil {
		return "", err
	}
	if meta.endSession == "" {
		return "", ErrNoEndSession
	}
	return extend(meta.endSession, map[string]string{
		"client_id": p.ClientID, "post_logout_redirect_uri": postLogoutURI, "id_token_hint": idToken.Reveal(),
	})
}

// extend adds parameters to an endpoint that may have a query of its own. A name
// this package sends is never left to the endpoint, also when its value here is
// empty and it is omitted.
func extend(endpoint string, parameters map[string]string) (string, error) {
	target, err := url.Parse(endpoint)
	if err != nil {
		return "", infra("read an endpoint", errDocument)
	}
	query, err := url.ParseQuery(target.RawQuery)
	if err != nil {
		return "", infra("read an endpoint", errDocument)
	}
	for name, value := range parameters {
		query.Del(name)
		if value != "" {
			query.Set(name, value)
		}
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}
