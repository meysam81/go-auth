package oidcrp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
)

// challengeOf is the S256 challenge of a verifier (RFC 7636 section 4.2).
func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// answer is what the token endpoint returned.
type answer struct {
	access, refresh, id         string
	accessExpiry, refreshExpiry time.Time
}

var errAnswer = errors.New("the provider did not answer with a token")

// exchange presents the code once, with the verifier of the flow and the one
// ClientAuth method. A second attempt with another method would present the same
// single-use code twice.
func (c *Client) exchange(ctx context.Context, p Provider, meta metadata, f flow, code string, now time.Time) (answer, error) {
	endpoint := p.Endpoints.Token
	if p.Protocol == OIDC {
		endpoint = meta.token
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.RedirectURI}, "code_verifier": {f.Verifier},
	}
	basic := p.clientAuth(meta) == ClientSecretBasic
	if !basic {
		form.Set("client_id", p.ClientID)
		form.Set("client_secret", p.ClientSecret.Reveal())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return answer{}, infra("exchange the code", errDocument)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		// RFC 6749 section 2.3.1: both are form-encoded first.
		req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(p.ClientSecret.Reveal()))
	}
	got, err := c.send(req)
	if err != nil {
		return answer{}, passed("exchange the code", err)
	}
	if got.status >= http.StatusInternalServerError {
		return answer{}, infra("exchange the code", statusError(got.status))
	}
	m, err := members(got.body)
	if err != nil {
		return answer{}, infra("exchange the code", errAnswer)
	}
	// A provider may report an error inside a 200, beside a token too.
	if raw, failed := m["error"]; failed {
		if word, _ := text(raw); word == "invalid_grant" || (word != "" && slices.Contains(p.GrantErrors, word)) {
			return answer{}, refuse(audit.ReasonProvider, "grant")
		}
		return answer{}, infra("exchange the code", errAnswer)
	}
	if got.status != http.StatusOK {
		return answer{}, infra("exchange the code", statusError(got.status))
	}
	return readAnswer(p, m, now)
}

func readAnswer(p Provider, m map[string]json.RawMessage, now time.Time) (answer, error) {
	var out answer
	out.access, _ = text(m["access_token"])
	out.refresh, _ = text(m["refresh_token"])
	out.id, _ = text(m["id_token"])
	out.accessExpiry = expiry(m["expires_in"], now)
	out.refreshExpiry = expiry(m["refresh_token_expires_in"], now)
	if p.Protocol == OIDC {
		return out, nil // the access token is not used
	}
	kind, _ := text(m["token_type"])
	if out.access == "" || !strings.EqualFold(kind, "bearer") {
		return answer{}, infra("exchange the code", errAnswer)
	}
	return out, nil
}

// expiry is now plus a number of seconds, or zero when raw is no such number.
func expiry(raw json.RawMessage, now time.Time) time.Time {
	seconds, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
		return time.Time{}
	}
	return now.Add(time.Duration(seconds) * time.Second)
}
