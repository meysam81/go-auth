// Package outbound bounds the requests that oauthrs and hydra send to a server
// the application names: a client that carries a timeout and never follows a
// redirect, and a response read that stops at a cap.
package outbound

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// Client returns a copy of c that answers a redirect as itself, so a token or
// an admin call never reaches a host nobody configured. It refuses a nil
// client and one without a Timeout: the library never waits without bound.
func Client(c *http.Client) (*http.Client, error) {
	if c == nil {
		return nil, errors.New("an HTTP client is required")
	}
	if c.Timeout <= 0 {
		return nil, errors.New("the HTTP client needs a Timeout")
	}
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp, nil
}

// namesAHost reports whether host has a letter, a digit or the colon of an IPv6
// address. A name lookup drops some characters, a soft hyphen or a zero width space
// among them, and a dial of the empty name that is left reaches this machine.
func namesAHost(host string) bool {
	return strings.ContainsFunc(host, func(r rune) bool { return r == ':' || unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// ParseURL parses raw as an absolute http or https URL with a host and no
// user info, query or fragment. A port alone is no host: a dial of it reaches
// this machine. An empty query or fragment is one too: net/url keeps the first in
// ForceQuery and drops the second, so both are looked for in raw.
func ParseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("URL %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || !namesAHost(u.Hostname()) || u.User != nil ||
		strings.ContainsAny(raw, "?#") || u.Opaque != "" {
		return nil, fmt.Errorf("URL %q must be absolute http(s) with a host and no user info, query or fragment", raw)
	}
	return u, nil
}

// Response is a status, its headers and a body read in full.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// ErrOverLimit is the error of [Do] for a body longer than its limit.
var ErrOverLimit = errors.New("body over the limit")

// Do sends req and reads at most limit bytes of the answer. A longer body is
// an error that matches [ErrOverLimit], beside a Response whose Body is cut at
// limit; every other error comes with a zero Response. A transport error keeps
// its cause but drops the URL's query.
func Do(c *http.Client, req *http.Request, limit int64) (out Response, err error) {
	resp, err := c.Do(req) //nolint:gosec // G704: the URL is one the application configured, never request input
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Response{}, fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err == nil {
			out, err = Response{}, fmt.Errorf("%s %s: closing the body: %w", req.Method, req.URL.Path, closeErr)
		}
	}()
	out = Response{Status: resp.StatusCode, Header: resp.Header}
	if out.Body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1)); err != nil {
		return Response{}, fmt.Errorf("%s %s: reading the body: %w", req.Method, req.URL.Path, err)
	}
	if int64(len(out.Body)) > limit {
		out.Body = out.Body[:limit]
		return out, fmt.Errorf("%s %s: %w of %d bytes", req.Method, req.URL.Path, ErrOverLimit, limit)
	}
	return out, nil
}
