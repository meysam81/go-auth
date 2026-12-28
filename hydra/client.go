package hydra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/meysam81/go-auth/v2/internal/outbound"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// maxAnswerBytes bounds every answer but a page of a list, which has its own
// bound: maxPageBytes.
const maxAnswerBytes = 1 << 20

// ErrInvalidChallenge is every refusal of a login or consent challenge: an
// empty one, one Hydra says it does not hold (404 with its own error body),
// one it answers 401 request_unauthorized (expired), and, defensively, 409 and
// 410, which Ory Hydra v26.2.0 was not seen to send.
var ErrInvalidChallenge = verdicts.Register(errors.New("hydra: invalid challenge"))

// failure matches ErrInvalidChallenge and carries a reason for logs only.
type failure struct{ reason string }

func (f *failure) Error() string { return ErrInvalidChallenge.Error() + ": " + f.reason }

// Is reports whether target is ErrInvalidChallenge.
func (f *failure) Is(target error) bool { return target == ErrInvalidChallenge }

// statusError is an answer whose status is not the one that means done; it
// matches no sentinel.
type statusError struct {
	method, path string
	status       int
	body         []byte // the capped answer, read to tell Hydra's own errors apart, never quoted
}

func (e *statusError) Error() string {
	return fmt.Sprintf("hydra: %s %s: status %d", e.method, e.path, e.status)
}

// statusOf returns err as the answer of the request itself. One inside another error is
// what a request of the application's HTTP client was answered, and no answer here.
func statusOf(err error) (*statusError, bool) {
	se, ok := err.(*statusError) //nolint:errorlint // see above
	return se, ok
}

// Config configures the admin client.
type Config struct {
	AdminURL   string       // the admin API's base URL, such as http://hydra-admin:4445; no query, not even an empty one
	HTTPClient *http.Client // required, with a Timeout; never follows a redirect
}

// Client calls the Hydra admin API. Build one with New: every method of a nil
// or zero Client returns an error that matches no sentinel.
type Client struct {
	base   string
	client *http.Client
}

// New validates cfg. Its error never quotes AdminURL.
func New(cfg Config) (*Client, error) {
	base, err := outbound.ParseURL(cfg.AdminURL)
	if err != nil { // err quotes the URL, which may hold a secret in just the parts that are refused
		return nil, errors.New("hydra: AdminURL must be an absolute http or https URL with a host and no user info, query or fragment")
	}
	client, err := outbound.Client(cfg.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("hydra: %w", err)
	}
	return &Client{base: strings.TrimSuffix(base.String(), "/"), client: client}, nil
}

// ready refuses a nil or zero Client.
func (c *Client) ready() error {
	if c == nil || c.client == nil {
		return errors.New("hydra: the Client was not made by New")
	}
	return nil
}

// send makes one admin request with in as its JSON body when set and returns a
// 2xx answer of at most limit bytes; any other status is a *statusError. A
// longer answer comes cut at limit, with an error that matches
// outbound.ErrOverLimit. path is already escaped.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, in any, limit int64) (outbound.Response, error) {
	if err := c.ready(); err != nil {
		return outbound.Response{}, err
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var body io.Reader = http.NoBody
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return outbound.Response{}, fmt.Errorf("hydra: %s %s: %w", method, path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return outbound.Response{}, fmt.Errorf("hydra: %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := outbound.Do(c.client, req, limit)
	if err != nil {
		return resp, fmt.Errorf("hydra: %w", verdicts.Outage(err))
	}
	if resp.Status < 200 || resp.Status > 299 {
		return outbound.Response{}, &statusError{method: method, path: path, status: resp.Status, body: resp.Body}
	}
	return resp, nil
}

// do is send with a 2xx answer decoded into out.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	resp, err := c.send(ctx, method, path, query, in, maxAnswerBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return fmt.Errorf("hydra: %s %s: answer: %w", method, path, err)
	}
	return nil
}

// remove sends a DELETE, which is done only when Hydra answers 204: another
// success status comes from something that removed nothing.
func (c *Client) remove(ctx context.Context, path string, query url.Values) error {
	resp, err := c.send(ctx, http.MethodDelete, path, query, nil, maxAnswerBytes)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusNoContent {
		return &statusError{method: http.MethodDelete, path: path, status: resp.Status}
	}
	return nil
}

// onChallenge sends one request about a login or consent challenge and maps
// Hydra's answers for an unknown challenge (404 with Hydra's own error body)
// and for an expired one (401 with the error request_unauthorized, Hydra v26)
// to ErrInvalidChallenge. 409 and 410 map to it too, defensively. Any other
// 401 or 404 is an infrastructure failure: it is how Hydra answers a caller it
// does not trust, and how a router answers a path it does not know. Hydra
// v26.2.0 answers a repeated answer with 200 and a redirect of its own.
func (c *Client) onChallenge(ctx context.Context, method, path, param, challenge string, in, out any) error {
	if err := c.ready(); err != nil { // before the challenge is judged: this is no verdict on it
		return err
	}
	if challenge == "" {
		return &failure{reason: "empty " + param}
	}
	err := c.do(ctx, method, path, url.Values{param: {challenge}}, in, out)
	if se, ok := statusOf(err); ok && (se.unknownChallenge() || se.expiredChallenge() ||
		se.status == http.StatusConflict || se.status == http.StatusGone) {
		return &failure{reason: se.Error()}
	}
	return err
}

// hydraError is the error body of an admin answer.
type hydraError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

// says returns the answer's error body when its status is status, and a zero
// one otherwise or when the body is not one JSON object.
func (e *statusError) says(status int) hydraError {
	var body hydraError
	if e.status != status || json.Unmarshal(e.body, &body) != nil {
		return hydraError{}
	}
	return body
}

// unknownChallenge reports Hydra v26.2.0's own 404 for a login or consent
// challenge it does not hold.
func (e *statusError) unknownChallenge() bool {
	return e.says(http.StatusNotFound) == hydraError{Error: "Not Found", Description: "Unable to locate the requested resource"}
}

// unknownClient reports Hydra v26.2.0's own 404 for a client it does not hold.
func (e *statusError) unknownClient() bool {
	return e.says(http.StatusNotFound).Error == "Unable to locate the resource"
}

// expiredChallenge reports Hydra v26's answer for a login or consent
// challenge older than its ttl: 401 with the error request_unauthorized.
func (e *statusError) expiredChallenge() bool {
	return e.says(http.StatusUnauthorized).Error == "request_unauthorized"
}

// redirectAnswer is where Hydra sends the browser after an accept or reject.
type redirectAnswer struct {
	RedirectTo string `json:"redirect_to"`
}

// redirectTarget reports whether raw is an absolute http or https URL with a
// host. The browser is sent there, so a script or a relative target is not one.
func redirectTarget(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

// answer sends an accept or reject and returns where Hydra sends the browser.
func (c *Client) answer(ctx context.Context, path, param, challenge string, in any) (string, error) {
	var out redirectAnswer
	if err := c.onChallenge(ctx, http.MethodPut, path, param, challenge, in, &out); err != nil {
		return "", err
	}
	if !redirectTarget(out.RedirectTo) { // never quoted: it carries a verifier
		return "", fmt.Errorf("hydra: PUT %s: answer has no usable redirect_to", path)
	}
	return out.RedirectTo, nil
}
