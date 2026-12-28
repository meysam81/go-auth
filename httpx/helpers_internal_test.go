package httpx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// settle is how long a test waits for something that must happen; it is long
// because a machine under load is slow, and no test waits for all of it.
const settle = 20 * time.Second

func testConfig() Config { return Config{Timeout: 30 * time.Second, MaxResponseBytes: 1 << 20} }

func mustPublic(t testing.TB, cfg Config, s seams) *Client {
	t.Helper()
	c, err := newPublic(cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeIdle(c) })
	return c
}

func mustPinned(t testing.TB, cfg Config, address string, s seams) *Client {
	t.Helper()
	c, err := newPinned(PinnedConfig{Config: cfg, Address: address}, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeIdle(c) })
	return c
}

func closeIdle(c *Client) {
	c.rt.https.CloseIdleConnections()
	if c.rt.http != nil {
		c.rt.http.CloseIdleConnections()
	}
}

// selfSigned makes a certificate for loopback, localhost, *.example.test and
// names, and the pool that trusts it.
func selfSigned(t testing.TB, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		names = []string{"localhost", "*.example.test"}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              names,
	}
	if names[0] == "localhost" {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// server listens on loopback and counts its connections.
type server struct {
	url      string // scheme://127.0.0.1:port
	addr     string
	pool     *x509.CertPool // trusts leaf; both are nil without TLS
	leaf     *x509.Certificate
	accepted atomic.Int32
	closed   atomic.Int32 // connections whose client end is gone
	requests atomic.Int32
}

// countingListener counts connections, and the end of the reads of each.
type countingListener struct {
	net.Listener
	s *server
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.s.accepted.Add(1)
	return &countingConn{Conn: c, s: l.s}, nil
}

type countingConn struct {
	net.Conn
	s    *server
	once sync.Once
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		c.once.Do(func() { c.s.closed.Add(1) })
	}
	return n, err
}

// Close counts too: over TLS the client's closing alert ends the reads before
// the end of the connection is seen, and a handler that waits for the client
// closes only then.
func (c *countingConn) Close() error {
	c.once.Do(func() { c.s.closed.Add(1) })
	return c.Conn.Close()
}

func listen(t testing.TB) (net.Listener, *server) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{addr: l.Addr().String()}
	return countingListener{l, s}, s
}

// starter starts a server that speaks TLS when secure is set.
type starter func(t testing.TB, secure bool) *server

// serve answers with h, over HTTP/2 as well when secure.
func serve(h http.Handler, options ...func(*httptest.Server)) starter {
	return func(t testing.TB, secure bool) *server {
		t.Helper()
		l, s := listen(t)
		ts := &httptest.Server{Listener: l, Config: &http.Server{
			ReadHeaderTimeout: settle,
			ErrorLog:          log.New(io.Discard, "", 0), // refused handshakes are the point
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.requests.Add(1)
				h.ServeHTTP(w, r)
			}),
		}}
		for _, o := range options {
			o(ts)
		}
		s.url = "http://" + s.addr
		if secure {
			var cert tls.Certificate
			cert, s.pool = selfSigned(t)
			s.leaf = cert.Leaf
			if ts.TLS == nil {
				ts.EnableHTTP2 = true
				ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			ts.TLS.Certificates = []tls.Certificate{cert}
			ts.StartTLS()
			s.url = "https://" + s.addr
		} else {
			ts.Start()
		}
		t.Cleanup(ts.Close)
		return s
	}
}

// http1 keeps a server from offering HTTP/2.
func http1(ts *httptest.Server) { ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12} }

// wholeRequest reports whether s holds a request to its end. An answer before
// that would race with the client's writes. No raw test sends a body of a
// declared length.
func wholeRequest(s string) bool {
	head, body, ok := strings.Cut(s, "\r\n\r\n")
	return ok && (!strings.Contains(head, "chunked") || strings.HasSuffix(body, "0\r\n\r\n"))
}

// serveRaw hands each connection to answer after a request was read, and
// closes it when answer returns.
func serveRaw(answer func(requestLine string, c net.Conn)) starter {
	return func(t testing.TB, secure bool) *server {
		t.Helper()
		l, s := listen(t)
		s.url = "http://" + s.addr
		if secure {
			var cert tls.Certificate
			cert, s.pool = selfSigned(t)
			s.leaf = cert.Leaf
			s.url = "https://" + s.addr
			l = tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
		}
		acceptAll(t, l, answerRequest(answer))
		return s
	}
}

// answerRequest reads one request and hands its connection to answer.
func answerRequest(answer func(requestLine string, c net.Conn)) func(net.Conn) {
	return func(c net.Conn) {
		var head []byte
		buf := make([]byte, 4096)
		for !wholeRequest(string(head)) {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			head = append(head, buf[:n]...)
		}
		line, _, _ := strings.Cut(string(head), "\r\n")
		answer(line, c)
	}
}

// acceptAll gives every connection of l to handle, in its own goroutine.
func acceptAll(t testing.TB, l net.Listener, handle func(net.Conn)) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() {
					c.Close() //nolint:errcheck,gosec // the client may have gone first
				}()
				handle(c)
			})
		}
	})
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
		wg.Wait()
	})
}

// write sends s and ignores a client that has gone away.
func write(c net.Conn, s string) bool {
	_, err := io.WriteString(c, s)
	return err == nil
}

// untilClosed blocks until the client ends the connection.
func untilClosed(c net.Conn) {
	for buf := make([]byte, 512); ; {
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// The clients a rule of the round tripper is tested on.
const (
	pinnedHTTPS = "pinned https"
	pinnedHTTP  = "pinned http"
	public      = "public"
)

// newKind returns a client of kind for the server at addr. A public client
// cannot reach a loopback server, so the dial of its transport is replaced; the
// round tripper and every other setting stay those of New. No dial rule is
// tested through it.
func newKind(t testing.TB, kind string, cfg Config, addr string) *Client {
	t.Helper()
	if kind != public {
		return mustPinned(t, cfg, addr, seams{resolver: resolvesTo("127.0.0.1")})
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	c := mustPublic(t, cfg, seams{})
	c.rt.https.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
	}
	return c
}

// eachClient runs f on every kind of client, each with a server of its own.
func eachClient(t *testing.T, cfg Config, start starter, f func(t *testing.T, c *Client, s *server)) {
	t.Helper()
	eachKind(t, []string{pinnedHTTPS, pinnedHTTP, public}, cfg, start, f)
}

// eachSecureClient runs f on the kinds of client that send https.
func eachSecureClient(t *testing.T, cfg Config, start starter, f func(t *testing.T, c *Client, s *server)) {
	t.Helper()
	eachKind(t, []string{pinnedHTTPS, public}, cfg, start, f)
}

func eachKind(t *testing.T, kinds []string, cfg Config, start starter, f func(t *testing.T, c *Client, s *server)) {
	t.Helper()
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := start(t, kind != pinnedHTTP)
			own := cfg
			own.RootCAs = s.pool
			f(t, newKind(t, kind, own, s.addr), s)
		})
	}
}

type sender = func(*http.Request) (*http.Response, error)

// ways are the two ways to send through c.
func ways(c *Client) map[string]sender {
	return map[string]sender{"Do": c.Do, "HTTP": c.HTTP().Do}
}

func request(t testing.TB, method, rawURL string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func get(t testing.TB, rawURL string) *http.Request {
	t.Helper()
	return request(t, http.MethodGet, rawURL, nil)
}

// answer is a response whose body was read to its end.
type answer struct {
	*http.Response
	body []byte
}

// fetch sends req and reads the answer; an error of either is the error.
func fetch(send sender, req *http.Request) (*answer, error) {
	resp, err := send(req)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("a response beside the error: %w", err)
		}
		return nil, err
	}
	body, readErr := io.ReadAll(resp.Body)
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		return nil, err
	}
	return &answer{resp, body}, nil
}

// closeCounter is a request body that counts its closes.
type closeCounter struct {
	io.Reader
	closes atomic.Int32
}

func newBody(s string) *closeCounter { return &closeCounter{Reader: strings.NewReader(s)} }

func (b *closeCounter) Close() error {
	b.closes.Add(1)
	return nil
}

// eventually waits for ok.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(settle); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting for %s", what)
		}
	}
}

// errHook stops a connect after the hook has recorded its address.
var errHook = errors.New("stopped by the hook")

// recorder is a seams.passed hook that records each address and stops the connect.
type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *recorder) passed(_, address string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, address)
	return errHook
}

func (r *recorder) addresses() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.seen...)
}

// resolvesTo answers every lookup of every name with addrs.
func resolvesTo(addrs ...string) *net.Resolver {
	parsed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		parsed = append(parsed, netip.MustParseAddr(a))
	}
	return stubResolver(func(string, int) []netip.Addr { return parsed })
}

// stubResolver answers DNS queries in memory. lookup counts from 1 for each
// name and record type.
func stubResolver(answers func(name string, lookup int) []netip.Addr) *net.Resolver {
	var mu sync.Mutex
	lookups := map[string]int{}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			ours, theirs := net.Pipe()
			go func() {
				for {
					reply, err := answerDNS(ours, func(name string, kind uint16) []netip.Addr {
						mu.Lock()
						defer mu.Unlock()
						key := fmt.Sprint(name, kind)
						lookups[key]++
						return answers(name, lookups[key])
					})
					if err != nil {
						return // the resolver has closed its end
					}
					if _, err := ours.Write(reply); err != nil {
						return
					}
				}
			}()
			return theirs, nil
		},
	}
}

const (
	typeA    = 1
	typeAAAA = 28
)

// answerDNS reads one query in the stream form of RFC 1035, section 4.2.2, and
// returns the reply to it.
func answerDNS(r io.Reader, answers func(name string, kind uint16) []netip.Addr) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, query); err != nil {
		return nil, err
	}
	var labels []string
	end := 12
	for query[end] != 0 {
		n := int(query[end])
		labels = append(labels, string(query[end+1:end+1+n]))
		end += 1 + n
	}
	kind := binary.BigEndian.Uint16(query[end+1:])
	question := query[12 : end+5]

	var records []byte
	count := uint16(0)
	for _, a := range answers(strings.ToLower(strings.Join(labels, ".")), kind) {
		if (kind == typeA) != a.Is4() || (kind != typeA && kind != typeAAAA) {
			continue
		}
		data := a.AsSlice()
		records = append(records, 0xc0, 12) // the name of the question
		records = binary.BigEndian.AppendUint16(records, kind)
		records = append(records, 0, 1, 0, 0, 0, 0, 0, byte(len(data))) // class IN, no caching
		records = append(records, data...)
		count++
	}
	reply := append([]byte{}, query[0], query[1], 0x81, 0x80, 0, 1)
	reply = binary.BigEndian.AppendUint16(reply, count)
	reply = append(reply, 0, 0, 0, 0)
	reply = append(append(reply, question...), records...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...), nil
}

// child runs the calling test again in a process of its own with env added,
// for a test that needs an environment or changes a global. It is true in that
// process, which must call the returned function at its end: a child that ran
// nothing is a failure.
func child(t *testing.T, env ...string) (inside bool, done func()) {
	t.Helper()
	const variable = "HTTPX_TEST_CHILD"
	marker := "end of " + t.Name()
	if os.Getenv(variable) == t.Name() {
		return true, func() {
			if !t.Failed() {
				fmt.Println(marker)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(append(os.Environ(), env...), variable+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), marker) {
		t.Fatalf("the child process: %v\n%s", err, out)
	}
	return false, func() {}
}
