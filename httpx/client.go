package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// The upper bounds of [Config].
const (
	maxTimeout       = 60 * time.Second
	maxResponseBytes = 32 << 20
)

// Config bounds every request.
type Config struct {
	// Timeout covers the whole exchange, the body included. It is required,
	// more than 0 and at most 60s. A context deadline applies as well.
	Timeout time.Duration
	// MaxResponseBytes caps the body, counted after decompression. It is
	// required, from 1 to 32 MiB.
	MaxResponseBytes int64
	// RootCAs verifies the server; nil means the system roots. The pool is
	// copied, so a certificate added later is not trusted.
	RootCAs *x509.CertPool
}

func (c Config) validate() error {
	if c.Timeout <= 0 || c.Timeout > maxTimeout {
		return errors.New("httpx: Timeout must be more than 0 and at most 60s")
	}
	if c.MaxResponseBytes <= 0 || c.MaxResponseBytes > maxResponseBytes {
		return errors.New("httpx: MaxResponseBytes must be from 1 to 32 MiB")
	}
	return nil
}

// PinnedConfig names the one address a pinned client may dial.
type PinnedConfig struct {
	Config
	// Address is host:port in ASCII, exactly what the transport dials for the
	// URLs that will be used: a punycode host, an IPv6 address in brackets, and
	// the port written out even when the URL omits it (https://idp.internal
	// dials idp.internal:443). It is required, and comes from the configuration
	// of the deployment, never from a request or a stored record.
	Address string
}

// address returns Address as the transport writes it.
func (c PinnedConfig) address() (string, error) {
	host, port, err := net.SplitHostPort(c.Address)
	if err != nil || host == "" || !validPort(port) || !isASCII(host) {
		return "", errors.New("httpx: Address must be host:port in ASCII with a port from 1 to 65535")
	}
	return net.JoinHostPort(host, port), nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Client is an outbound client whose dial rule cannot be removed. It is safe
// for concurrent use. A nil or zero Client refuses every request.
type Client struct {
	rt      *roundTripper // nil in a zero Client
	timeout time.Duration
}

// New returns a client that sends https requests to public unicast addresses
// only, as [PublicAddr] judges them.
//
// The rule runs for each candidate address after the name is resolved and
// before the connect, so a name that resolves to a public address once and to
// a private one afterwards gains nothing. A host with several addresses is
// reached at a public one.
func New(cfg Config) (*Client, error) { return newPublic(cfg, seams{}) }

// NewPinned returns a client that dials Address and nothing else, private
// addresses included, for a server inside the application's network. Letter
// case is ignored; a dial of any other address fails with [ErrBlockedAddress].
//
// It sends https, and http only when the connected address is loopback,
// private or in 100.64.0.0/10: a bearer token sent in clear over a public
// network is readable on the way.
func NewPinned(cfg PinnedConfig) (*Client, error) { return newPinned(cfg, seams{}) }

// HTTP returns a new *http.Client that applies every rule of c, for code that
// takes one. Its Transport may be wrapped, for metrics or retries. A caller
// that replaces CheckRedirect gets an error on a redirect, and nothing is sent
// to the new location.
//
// Timeout is set on the client, not in its Transport: a caller that puts the
// Transport into an http.Client of its own sets the Timeout there too.
//
// Three things differ from Do. A redirect whose Location does not parse is an
// error of net/http, not the response (measured with Go 1.26.12 and 1.27.5).
// On a 307 or 308 net/http calls the GetBody of the request before it keeps the
// redirect: an error of GetBody comes in place of the response, with any error
// of this module that it carries still in its chain.
// CloseIdleConnections does nothing: the
// connections belong to c, and an idle one ends after 90s.
//
// Its errors are those of net/http and hold the full URL: a caller that sends
// secrets in a URL redacts before it logs.
func (c *Client) HTTP() *http.Client {
	if c == nil {
		c = &Client{}
	}
	return &http.Client{
		Transport:     c.transport(),
		Timeout:       c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// transport is never nil: in an http.Client a nil Transport is the default one.
func (c *Client) transport() *roundTripper {
	if c == nil || c.rt == nil {
		return &roundTripper{}
	}
	return c.rt
}

// Do sends req and reads the body in full. A body over the cap is an error and
// no response. A status outside 2xx is not an error, and a redirect is
// returned as the response.
//
// The body of the response is in memory and ContentLength is its length. User
// info in the URL is sent as Basic credentials unless req has an Authorization
// header, as net/http does.
//
// The text of an error names the method, the scheme and the host, never the
// path, the query or user info, and never repeats what the server sent. The
// cause is in its chain, and the text of the cause may hold any of these. Of a
// cause that comes from the caller and carries an error this module answers with,
// only the text is there.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errNoRequest
	}
	if req.URL == nil {
		return nil, errors.Join(errNoURL, closeBody(req))
	}
	var timeout time.Duration
	if c != nil {
		timeout = c.timeout
	}
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()
	out := req.WithContext(ctx)
	if u := req.URL.User; u != nil && req.Header.Get("Authorization") == "" {
		out.Header = cloneHeader(req.Header)
		word, _ := u.Password()
		out.SetBasicAuth(u.Username(), word)
	}

	// Not through an http.Client: it parses Location before it asks
	// CheckRedirect, and a redirect it cannot parse is an error that quotes
	// the header, where the contract is a response.
	resp, err := c.transport().RoundTrip(out)
	if err != nil {
		return nil, exchangeFailed(req, err)
	}
	body, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, exchangeFailed(req, err)
	}
	resp.Request = req
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

// ruleError is a refusal of this package. Its text is fixed.
type ruleError string

func (e ruleError) Error() string { return string(e) }

const (
	errNoRequest  = ruleError("httpx: a request is required")
	errNoURL      = ruleError("httpx: the request has no URL")
	errZeroClient = ruleError("httpx: the client was not made by New or NewPinned")
	errScheme     = ruleError("httpx: the scheme is not allowed")
	errRedirect   = ruleError("httpx: a redirect is not followed")
	errBodyCap    = ruleError("httpx: the response body is over the cap")
)

// exchangeError is a failure of Do: a text that is safe to log, and the cause.
type exchangeError struct {
	text string
	err  error
}

func (e *exchangeError) Error() string { return e.text }
func (e *exchangeError) Unwrap() error { return e.err }

func exchangeFailed(req *http.Request, err error) error {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	return &exchangeError{
		text: fmt.Sprintf("%s %s://%s: %s", method, req.URL.Scheme, req.URL.Host, causeText(err)),
		err:  err,
	}
}

// causeText is the text of the part of err that is known not to quote the
// answer. net/http quotes a malformed one, so a server that echoes the request
// would put the path and the query into the text. Only the matched part is
// printed, never what wraps it.
func causeText(err error) string {
	const other = "the exchange failed"
	var (
		rule    ruleError
		urlErr  *url.Error
		netErr  net.Error
		certErr *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &rule):
		return rule.Error()
	case errors.As(err, &urlErr): // a net.Error that quotes a URL
		return other
	case errors.As(err, &netErr):
		return netErr.Error()
	case errors.As(err, &certErr): // its text holds names the server chose
		return "the certificate was not verified"
	}
	for _, known := range []error{ErrBlockedAddress, context.Canceled, io.ErrUnexpectedEOF, io.EOF} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return other
}
