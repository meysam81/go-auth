package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// The bounds of a connection. An empty http.Transport has none, and net/http
// dials on a context that does not end with the request, so Timeout alone would
// let a server that stalls its handshake keep one socket per request for ever.
const (
	maxDialTimeout        = 10 * time.Second // also the TLS handshake
	idleConnTimeout       = 90 * time.Second
	maxIdleConns          = 100
	maxIdleConnsPerHost   = 8
	maxResponseHeader     = 64 << 10
	expectContinueTimeout = time.Second
	sendPingTimeout       = 15 * time.Second // HTTP/2: silence before a ping
	pingTimeout           = 10 * time.Second // HTTP/2: wait for its answer
)

// seams is the zero value outside the tests. It is a parameter, never a
// package variable.
type seams struct {
	resolver *net.Resolver
	// passed is called after the address rule has passed and before the
	// connect; its error stops the connect.
	passed func(network, address string) error
}

// control is the type of the Control hook of a net.Dialer.
type control = func(network, address string, c syscall.RawConn) error

// dialFunc is the type of the DialContext hook of an http.Transport.
type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

func newPublic(cfg Config, s seams) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	rt := &roundTripper{
		https:   newTransport(cfg, newDialer(cfg.Timeout, DialControl, s).DialContext),
		maxBody: cfg.MaxResponseBytes,
	}
	return &Client{rt: rt, timeout: cfg.Timeout}, nil
}

func newPinned(cfg PinnedConfig, s seams) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	address, err := cfg.address()
	if err != nil {
		return nil, err
	}
	// One transport for each scheme, so that a connection checked for one is
	// never used for the other.
	pinned := func(rule control) *http.Transport {
		return newTransport(cfg.Config, pin(address, newDialer(cfg.Timeout, rule, s)))
	}
	rt := &roundTripper{
		https:   pinned(anyAddress),
		http:    pinned(cleartextControl),
		maxBody: cfg.MaxResponseBytes,
	}
	return &Client{rt: rt, timeout: cfg.Timeout}, nil
}

// pin returns a dial function that dials address and refuses every other.
func pin(address string, d *net.Dialer) dialFunc {
	return func(ctx context.Context, network, asked string) (net.Conn, error) {
		if !strings.EqualFold(asked, address) {
			return nil, ErrBlockedAddress
		}
		return d.DialContext(ctx, network, address)
	}
}

// newDialer returns a dialer that applies rule to each candidate address after
// the name is resolved and before the connect.
func newDialer(timeout time.Duration, rule control, s seams) *net.Dialer {
	return &net.Dialer{
		Timeout:  min(timeout, maxDialTimeout),
		Resolver: s.resolver,
		Control: func(network, address string, c syscall.RawConn) error {
			if err := rule(network, address, c); err != nil {
				return err
			}
			if s.passed != nil {
				return s.passed(network, address)
			}
			return nil
		},
	}
}

// anyAddress is the rule of a pinned client for https: the pin is on the name,
// and the certificate is verified.
func anyAddress(string, string, syscall.RawConn) error { return nil }

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// cleartextControl is the rule of a pinned client for http: only a loopback
// address, a private one or one in 100.64.0.0/10.
func cleartextControl(network, address string, _ syscall.RawConn) error {
	a, ok := dialedAddr(network, address)
	a = a.Unmap()
	if !ok || (!a.IsLoopback() && !a.IsPrivate() && !carrierNAT.Contains(a)) {
		return ErrBlockedAddress
	}
	return nil
}

// newTransport builds a transport from an empty one, not from a copy of
// http.DefaultTransport, which a program may have changed. Proxy stays nil:
// through a proxy the address rule would vet the proxy, which then reaches the
// target on the client's behalf. MaxConnsPerHost stays unlimited: every
// connection attempt ends within the bounds here, and a cap would queue the
// calls to a busy server.
func newTransport(cfg Config, dial dialFunc) *http.Transport {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.RootCAs != nil {
		tlsConfig.RootCAs = cfg.RootCAs.Clone()
	}
	return &http.Transport{
		DialContext:            dial,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    min(cfg.Timeout, maxDialTimeout),
		IdleConnTimeout:        idleConnTimeout,
		MaxIdleConns:           maxIdleConns,
		MaxIdleConnsPerHost:    maxIdleConnsPerHost,
		MaxResponseHeaderBytes: maxResponseHeader,
		ExpectContinueTimeout:  expectContinueTimeout,
		// A custom dialer turns HTTP/2 off otherwise.
		ForceAttemptHTTP2: true,
		// A request that times out ends its stream, not the connection, so one
		// that stopped answering would be used again and again.
		HTTP2: &http.HTTP2Config{SendPingTimeout: sendPingTimeout, PingTimeout: pingTimeout},
	}
}

// roundTripper holds every rule that is not a dial rule. Do and HTTP share it,
// and it is not an *http.Transport, so no type assertion reaches the dialer or
// the TLS configuration. The zero value refuses every request.
type roundTripper struct {
	https   *http.Transport
	http    *http.Transport // nil in a public client
	maxBody int64
}

// RoundTrip implements http.RoundTripper.
func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	t, err := rt.pick(req)
	if err != nil {
		// A RoundTripper closes the body also when it refuses the request.
		return nil, errors.Join(err, closeBody(req))
	}
	out := req.WithContext(req.Context())
	out.Header = cloneHeader(req.Header)
	withOwnBody(out)
	// Without the header the transport asks for gzip itself and decompresses,
	// so the cap counts the bytes the caller reads. Header.Del would leave a
	// key that is not in canonical form, and it would be sent.
	for name := range out.Header {
		if strings.EqualFold(name, "Accept-Encoding") {
			delete(out.Header, name)
		}
	}
	resp, err := t.RoundTrip(out)
	if err != nil {
		// Once the context is over, net/http returns its cause, which is the
		// caller's and may be the refusal of another request.
		if req.Context().Err() == nil && verdicts.Is(err, ErrBlockedAddress) {
			return nil, err
		}
		return nil, verdicts.Outage(err)
	}
	resp.Request = req
	resp.Body = newCappedBody(req.Context(), resp.Body, rt.maxBody)
	return resp, nil
}

// pick returns the transport for the scheme of req, or the refusal of req.
func (rt *roundTripper) pick(req *http.Request) (*http.Transport, error) {
	switch {
	case rt.https == nil:
		return nil, errZeroClient
	case req.URL == nil:
		return nil, errNoURL
	case req.Response != nil: // set on a request that follows a redirect
		return nil, errRedirect
	case req.URL.Scheme == "https":
		return rt.https, nil
	case req.URL.Scheme == "http" && rt.http != nil:
		return rt.http, nil
	default:
		return nil, errScheme
	}
}

func closeBody(req *http.Request) error {
	if req.Body == nil {
		return nil
	}
	return requestBody{req.Body}.Close()
}

// requestBody is a body of the caller. A sentinel in one of its errors would read
// as an answer about the exchange, so such an error is kept as text only.
type requestBody struct{ body io.ReadCloser }

// Read implements io.Reader.
func (b requestBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	return n, verdicts.Outage(err)
}

// Close implements io.Closer.
func (b requestBody) Close() error { return verdicts.Outage(b.body.Close()) }

// withOwnBody puts the body of out, and each copy the transport asks for when it
// sends the request again, behind requestBody. net/http knows http.NoBody by its
// identity.
//
// net/http also knows a body in memory by its type, and writes its headers together
// with it. Behind requestBody it does not, so the headers of an HTTP/1.1 request leave
// first and the body follows, usually in a packet of its own (measured with Go 1.26.12 and
// 1.27.4). The bytes, the framing and the answer are the same.
func withOwnBody(out *http.Request) {
	if out.Body == nil || out.Body == http.NoBody {
		return
	}
	out.Body = requestBody{out.Body}
	if again := out.GetBody; again != nil {
		out.GetBody = func() (io.ReadCloser, error) {
			body, err := again()
			if err != nil {
				return nil, verdicts.Outage(err)
			}
			return requestBody{body}, nil
		}
	}
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return http.Header{}
	}
	return h.Clone()
}

// cappedBody hands over at most left bytes; the read past them fails, and so
// does every later one.
type cappedBody struct {
	body io.ReadCloser
	left int64
	err  error       // the first error, repeated
	stop func() bool // ends the watch on the context, nil without one
}

func newCappedBody(ctx context.Context, body io.ReadCloser, limit int64) *cappedBody {
	b := &cappedBody{body: body, left: limit}
	// On 101 the transport hands the connection over and stops watching the
	// context, so an answer nobody asked for would outlive Timeout.
	if _, ok := body.(io.Writer); ok {
		b.stop = context.AfterFunc(ctx, func() {
			body.Close() //nolint:errcheck,gosec // the reader reports the closed connection
		})
	}
	return b
}

// Read implements io.Reader.
func (b *cappedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	// One byte over what is left tells a body of exactly the cap from a longer one.
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.body.Read(p)
	err = verdicts.Outage(err) // the cause of the context, as in RoundTrip
	if int64(n) > b.left {
		n, err = int(b.left), errBodyCap
	}
	b.left -= int64(n)
	b.err = err
	return n, err
}

// Close implements io.Closer.
func (b *cappedBody) Close() error {
	if b.stop != nil {
		b.stop()
	}
	return b.body.Close()
}
