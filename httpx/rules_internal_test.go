package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every redirect target here is another path of the same host and port: a
// pinned client refuses a target elsewhere by its pin, and such a test would
// pass without the redirect rule.

// CWE-319: the server speaks cleartext and listens, so only the scheme rule
// stops these.
func TestNew_RefusesCleartext(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, false)
	refusesSchemes(t, newKind(t, public, testConfig(), s.addr), s, "http", "", "HTTPS", "ftp", "file")
}

func TestHTTP_CarriesEveryRule(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	for name, c := range map[string]*Client{
		"public": mustPublic(t, cfg, seams{}), "pinned": mustPinned(t, cfg, "h:1", seams{}),
	} {
		h := c.HTTP()
		if _, ok := h.Transport.(*http.Transport); ok || h.Transport == nil {
			t.Errorf("%s: a type assertion reaches the http.Transport", name)
		}
		if n := reflect.TypeOf(h.Transport).NumMethod(); n != 1 {
			t.Errorf("%s: the transport offers %d methods, want RoundTrip only", name, n)
		}
		if h.Timeout != cfg.Timeout {
			t.Errorf("%s: Timeout %s, want %s", name, h.Timeout, cfg.Timeout)
		}
		if h.CheckRedirect == nil || !errors.Is(h.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
			t.Errorf("%s: CheckRedirect does not end at the redirect", name)
		}
		if h.Jar != nil {
			t.Errorf("%s: the client keeps cookies", name)
		}
	}
}

func TestHTTP_FreshClientEachCall(t *testing.T) {
	t.Parallel()
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		changed := c.HTTP()
		changed.Timeout = 1
		changed.CheckRedirect = nil
		changed.Transport = http.NewFileTransport(http.Dir("/nonexistent"))
		next := c.HTTP()
		if next == changed || next.Timeout != testConfig().Timeout || next.CheckRedirect == nil {
			t.Error("a change of one client reaches the next")
		}
		for way, send := range ways(c) {
			if got, err := fetch(send, get(t, s.url)); err != nil || got.StatusCode != http.StatusTeapot {
				t.Errorf("%s after the change: %v", way, err)
			}
		}
	})
}

// CWE-601, CWE-918: a redirect would send a token to a host nobody configured.
func TestClient_NeverFollowsARedirect(t *testing.T) {
	t.Parallel()
	var followed atomic.Int32
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			followed.Add(1)
			return
		}
		if location := r.URL.Query().Get("to"); location != "" {
			w.Header().Set("Location", location)
		}
		code, err := strconv.Atoi(r.URL.Query().Get("code"))
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(func() {
		if n := followed.Load(); n != 0 {
			t.Errorf("the target got %d requests", n)
		}
	})
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		build := func(method string, code int, to string) *http.Request {
			u := fmt.Sprintf("%s/start?code=%d&to=%s", s.url, code, url.QueryEscape(to))
			return request(t, method, u, strings.NewReader("body"))
		}
		follows := c.HTTP()
		follows.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
		for _, code := range []int{301, 302, 303, 307, 308} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				for way, send := range ways(c) {
					got, err := fetch(send, build(method, code, "/target"))
					if err != nil || got.StatusCode != code || got.Header.Get("Location") != "/target" {
						t.Errorf("%s %d through %s: %v; want the redirect as the response", method, code, way, err)
					}
				}
				if _, err := fetch(follows.Do, build(method, code, "/target")); !errors.Is(err, errRedirect) {
					t.Errorf("%s %d with CheckRedirect replaced: error %v, want the redirect refused", method, code, err)
				}
			}
			for _, to := range []string{"", "https://x/%zz"} {
				got, err := fetch(c.Do, build(http.MethodGet, code, to))
				if err != nil || got.StatusCode != code || got.Header.Get("Location") != to {
					t.Errorf("%d with Location %q: %v; want the redirect as the response", code, to, err)
				}
			}
		}
	})
}

// net/http parses Location before it asks CheckRedirect (measured with Go
// 1.26.12 and 1.27.5), so the client from HTTP cannot return such an answer.
func TestHTTP_RedirectWithALocationThatDoesNotParse(t *testing.T) {
	t.Parallel()
	const location = "https://x/%zz"
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location)
		code, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(code)
	}))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		for _, code := range []int{301, 302, 303, 307, 308} {
			u := fmt.Sprintf("%s/%d", s.url, code)
			if got, err := fetch(c.HTTP().Do, get(t, u)); err == nil {
				t.Errorf("%d through HTTP gives the response %d, want an error", code, got.StatusCode)
			}
			got, err := fetch(c.Do, get(t, u))
			if err != nil || got.StatusCode != code || got.Header.Get("Location") != location {
				t.Errorf("%d through Do: %v; want the redirect as the response", code, err)
			}
		}
	})
}

// CWE-295.
func TestClient_VerifiesCertificates(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{pinnedHTTPS, public} {
		for _, name := range []string{"unknown authority", "system roots", "wrong name", "added later"} {
			t.Run(kind+" "+name, func(t *testing.T) {
				t.Parallel()
				s := serve(http.NotFoundHandler())(t, true)
				_, port, err := net.SplitHostPort(s.addr)
				if err != nil {
					t.Fatal(err)
				}
				cfg, addr := testConfig(), s.addr
				switch name {
				case "unknown authority":
					_, cfg.RootCAs = selfSigned(t)
				case "wrong name":
					cfg.RootCAs, addr = s.pool, "wrong.test:"+port
				case "added later":
					cfg.RootCAs = x509.NewCertPool()
				}
				c := newKind(t, kind, cfg, addr)
				if name == "added later" {
					cfg.RootCAs.AddCert(s.leaf)
				}
				for way, send := range ways(c) {
					_, err = fetch(send, get(t, "https://"+addr+"/"))
					var refused *tls.CertificateVerificationError
					if !errors.As(err, &refused) {
						t.Errorf("%s: error %v, want a *tls.CertificateVerificationError", way, err)
					}
				}
				if n := s.requests.Load(); n != 0 {
					t.Errorf("the server answered %d requests", n)
				}
			})
		}
	}
}

// RFC 8996 deprecates TLS 1.0 and 1.1.
func TestClient_RefusesTLSBelow12(t *testing.T) {
	t.Parallel()
	for version, allowed := range map[uint16]bool{tls.VersionTLS10: false, tls.VersionTLS11: false, tls.VersionTLS12: true} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			t.Parallel()
			start := serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func(ts *httptest.Server) {
				// Without its own MinVersion the server would refuse every old client.
				ts.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: version} //nolint:gosec // G402: an old server
			})
			eachSecureClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
				_, err := fetch(c.Do, get(t, s.url))
				if (err == nil) != allowed {
					t.Errorf("error %v", err)
				}
				if n := s.requests.Load(); (n != 0) != allowed {
					t.Errorf("the server answered %d requests", n)
				}
				old := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS10, RootCAs: s.pool}} //nolint:gosec // G402: the control
				conn, err := old.DialContext(context.Background(), "tcp", s.addr)
				if err != nil {
					t.Fatalf("control: the server does not speak its version: %v", err)
				}
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

func TestClient_SpeaksHTTP2(t *testing.T) {
	t.Parallel()
	start := serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	eachSecureClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		if got, err := fetch(c.Do, get(t, s.url)); err != nil || got.ProtoMajor != 2 {
			t.Errorf("error %v, want an answer over HTTP/2", err)
		}
	})
}

// protocols are the servers a rule about answers is tested on: a server that
// offers HTTP/2 over TLS, and one that does not.
func protocols(h http.Handler) map[string]starter {
	return map[string]starter{"HTTP/2": serve(h), "HTTP/1.1": serve(h, http1)}
}

// CWE-400, CWE-409: the cap counts what the caller reads, so a compressed
// answer does not expand past it.
func TestClient_BodyCap(t *testing.T) {
	t.Parallel()
	const limit = 1000
	plain, packed := map[string][]byte{}, map[string][]byte{}
	for _, n := range []int{limit - 1, limit, limit + 1, 10 << 20} {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		body := make([]byte, n)
		if _, err := z.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		plain[strconv.Itoa(n)], packed[strconv.Itoa(n)] = body, buf.Bytes()
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Values("Accept-Encoding"); !slices.Equal(got, []string{"gzip"}) {
			t.Errorf("the server got Accept-Encoding %q, want one gzip", got)
		}
		body := plain[r.URL.Query().Get("n")]
		if r.URL.Path == "/gzip" {
			body = packed[r.URL.Query().Get("n")]
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Path == "/chunked" {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		if _, err := w.Write(body); err != nil {
			return // the client stopped reading at the cap
		}
	})
	forms := []struct{ path, key, value string }{
		{path: "/length"},
		{path: "/chunked"},
		{path: "/gzip"},
		{"/gzip", "Accept-Encoding", "gzip"},
		{"/gzip", "Accept-Encoding", "br"},
		{"/gzip", "Accept-Encoding", "identity"},
		{"/gzip", "accept-encoding", "gzip"},
	}
	cfg := testConfig()
	cfg.MaxResponseBytes = limit
	for proto, start := range protocols(handler) {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			eachClient(t, cfg, start, func(t *testing.T, c *Client, s *server) {
				for _, f := range forms {
					for n, body := range plain {
						req := get(t, s.url+f.path+"?n="+n)
						if f.key != "" {
							req.Header[f.key] = []string{f.value}
						}
						name := fmt.Sprintf("%s %s:%s, %s bytes", f.path, f.key, f.value, n)
						over := len(body) > limit
						got, err := fetch(c.Do, req)
						if over && !errors.Is(err, errBodyCap) {
							t.Errorf("%s: Do gives %v, want the cap", name, err)
						}
						if !over && (err != nil || !bytes.Equal(got.body, body)) {
							t.Errorf("%s: Do gives %v, want the whole body", name, err)
						}
						for _, size := range []int{1, 7, 4096} {
							readPastCap(t, fmt.Sprintf("%s, read by %d", name, size), c.HTTP(), req, size, min(len(body), limit), over)
						}
					}
				}
			})
		})
	}
}

// readPastCap reads the answer to req in steps of size and wants exactly want
// bytes, then the same error at every read: the cap when over, or io.EOF.
func readPastCap(t *testing.T, name string, h *http.Client, req *http.Request, size, want int, over bool) {
	t.Helper()
	resp, err := h.Do(req)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("%s: closing: %v", name, closeErr)
		}
	}()
	end := io.EOF
	if over {
		end = errBodyCap
	}
	total, buf := 0, make([]byte, size)
	for err = nil; err == nil; {
		var n int
		n, err = resp.Body.Read(buf)
		total += n
	}
	if total != want || !errors.Is(err, end) {
		t.Errorf("%s: %d bytes and %v, want %d and %v", name, total, err, want, end)
	}
	for range 3 {
		if n, again := resp.Body.Read(buf); n != 0 || !errors.Is(again, end) {
			t.Errorf("%s: a later read gives %d bytes and %v, want %v again", name, n, again, end)
		}
	}
}

// CWE-400.
func TestClient_HeaderCap(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("kib"))
		if err != nil {
			t.Error(err)
		}
		for i := range n {
			w.Header().Set("X-Fill-"+strconv.Itoa(i), strings.Repeat("a", 1024))
		}
	})
	for proto, start := range protocols(handler) {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
				if _, err := fetch(c.Do, get(t, s.url+"/?kib=32")); err != nil {
					t.Errorf("32 KiB of headers: %v", err)
				}
				if _, err := fetch(c.Do, get(t, s.url+"/?kib=80")); err == nil {
					t.Error("80 KiB of headers are accepted")
				}
			})
		})
	}
}

const switching = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n"

// stalls are answers that never end.
var stalls = map[string]func(string, net.Conn){
	"no answer": func(_ string, c net.Conn) { untilClosed(c) },
	"stalled body": func(_ string, c net.Conn) {
		if write(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc") {
			untilClosed(c)
		}
	},
	"slow body": func(_ string, c net.Conn) {
		for ok := write(c, "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"); ok; ok = write(c, "a") {
			time.Sleep(50 * time.Millisecond)
		}
		untilClosed(c)
	},
	"101": func(_ string, c net.Conn) {
		if write(c, switching) {
			untilClosed(c)
		}
	},
	"101 with early bytes": func(_ string, c net.Conn) {
		if write(c, switching+"early") {
			untilClosed(c)
		}
	},
}

// endsSoon sends req and wants an error long before the server gives up, and
// the connection closed.
func endsSoon(t *testing.T, c *Client, name string, send sender, req *http.Request, s *server) error {
	t.Helper()
	begin := time.Now()
	_, err := fetch(send, req)
	if err == nil {
		t.Errorf("%s: an answer that never ends is accepted", name)
	}
	if took := time.Since(begin); took > settle/2 {
		t.Errorf("%s: ended after %s", name, took)
	}
	eventually(t, name+": the end of the connection", func() bool {
		// On a slow machine the handshake can outlast the request, and net/http
		// then keeps the connection as an idle one. One in use is not closed here.
		closeIdle(c)
		return s.closed.Load() == s.accepted.Load()
	})
	return err
}

// CWE-400: Timeout covers the body too, and a 101 nobody asked for.
func TestClient_Timeout(t *testing.T) {
	t.Parallel()
	cfg := testConfig()
	cfg.Timeout = 300 * time.Millisecond
	for name, stall := range stalls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachClient(t, cfg, serveRaw(stall), func(t *testing.T, c *Client, s *server) {
				for way, send := range ways(c) {
					if err := endsSoon(t, c, way, send, get(t, s.url), s); err == nil {
						t.Errorf("%s: no error", way)
					}
				}
			})
		})
	}
}

func TestClient_ContextDeadlineAppliesToo(t *testing.T) {
	t.Parallel()
	for name, stall := range stalls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			eachClient(t, testConfig(), serveRaw(stall), func(t *testing.T, c *Client, s *server) {
				for way, send := range ways(c) {
					ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					err := endsSoon(t, c, way, send, get(t, s.url).WithContext(ctx), s)
					cancel()
					// The read of a 101 ends because its connection is closed.
					if way == "Do" && !strings.HasPrefix(name, "101") && !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("error %v, want context.DeadlineExceeded", err)
					}
				}
			})
		})
	}
	t.Run("canceled in the body", func(t *testing.T) {
		t.Parallel()
		eachClient(t, testConfig(), serveRaw(stalls["slow body"]), func(t *testing.T, c *Client, s *server) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(300*time.Millisecond, cancel)
			if err := endsSoon(t, c, "Do", c.Do, get(t, s.url).WithContext(ctx), s); !errors.Is(err, context.Canceled) {
				t.Errorf("error %v, want context.Canceled", err)
			}
		})
	})
}

// CWE-400: net/http dials on a context that outlives the request, so without
// the handshake bound every request here would leave a socket behind.
func TestClient_StalledHandshakeLeaksNothing(t *testing.T) {
	t.Parallel()
	const requests = 50
	cfg := testConfig()
	cfg.Timeout = 500 * time.Millisecond
	silent := func(t testing.TB, _ bool) *server {
		t.Helper()
		l, s := listen(t)
		s.url = "https://" + s.addr
		acceptAll(t, l, untilClosed)
		return s
	}
	eachSecureClient(t, cfg, silent, func(t *testing.T, c *Client, s *server) {
		var wg sync.WaitGroup
		for range requests {
			wg.Go(func() {
				if _, err := fetch(c.Do, get(t, s.url)); err == nil {
					t.Error("a server that never speaks was believed")
				}
			})
		}
		wg.Wait()
		eventually(t, "every connection to end", func() bool {
			// A request can time out before its dial reaches the server, so
			// every accepted connection counts, not one per request.
			n := s.accepted.Load()
			return n > 0 && s.closed.Load() == n
		})
	})
}

func TestClient_PooledConnectionServesItsOwnAddressOnly(t *testing.T) {
	t.Parallel()
	for proto, start := range protocols(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})) {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			s := start(t, true)
			cfg := testConfig()
			cfg.RootCAs = s.pool
			c := newKind(t, public, cfg, s.addr)
			for _, step := range []struct {
				host  string
				dials int32
			}{
				{"a.example.test", 1},
				{"a.example.test", 1},
				{"b.example.test", 2},
				{"a.example.test:8443", 3},
				{"a.example.test", 3},
			} {
				if _, err := fetch(c.Do, get(t, "https://"+step.host+"/")); err != nil {
					t.Fatal(err)
				}
				if n := s.accepted.Load(); n != step.dials {
					t.Errorf("after a request to %s: %d connections, want %d", step.host, n, step.dials)
				}
			}
		})
	}
}

// CWE-441: through a proxy the address rule would vet the proxy. net/http
// reads the variables once and never proxies loopback, so the test has a
// process of its own and targets that are not loopback.
func TestClient_IgnoresProxyEnvironment(t *testing.T) {
	t.Parallel()
	l, proxy := listen(t)
	acceptAll(t, l, untilClosed)
	variables := append(make([]string, 0, 8), "NO_PROXY=", "no_proxy=")
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		variables = append(variables, name+"=http://"+proxy.addr, strings.ToLower(name)+"=http://"+proxy.addr)
	}
	inside, done := child(t, variables...)
	if n := proxy.accepted.Load(); n != 0 {
		t.Errorf("the proxy accepted %d connections", n)
	}
	if !inside {
		return
	}
	defer done()
	for _, r := range []struct{ name, url, address string }{
		{public, "https://93.184.216.34/", "93.184.216.34:443"},
		{public, "https://proxied.example.test/", "93.184.216.34:443"},
		{pinnedHTTPS, "https://198.51.100.7/", "198.51.100.7:443"},
		{pinnedHTTP, "http://10.0.0.7/", "10.0.0.7:80"},
	} {
		req := get(t, r.url)
		if via, err := http.ProxyFromEnvironment(req); err != nil || via == nil {
			t.Fatalf("control: the environment names no proxy for %s: %v, %v", r.url, via, err)
		}
		hook := &recorder{}
		s := seams{resolver: resolvesTo("93.184.216.34"), passed: hook.passed}
		c := mustPinned(t, testConfig(), r.address, s)
		if r.name == public {
			c = mustPublic(t, testConfig(), s)
		}
		for way, send := range ways(c) {
			if _, err := fetch(send, req); !errors.Is(err, errHook) {
				t.Errorf("%s through %s: error %v, want the hook's", r.url, way, err)
			}
		}
		if seen := hook.addresses(); !slices.Equal(seen, []string{r.address, r.address}) {
			t.Errorf("%s dialed %v, want %s", r.url, seen, r.address)
		}
	}
}

func TestClient_IgnoresAChangedDefaultTransport(t *testing.T) {
	t.Parallel()
	inside, done := child(t)
	if !inside {
		return
	}
	defer done()
	s := serve(http.NotFoundHandler())(t, true)
	cfg := testConfig()
	_, cfg.RootCAs = selfSigned(t)
	build := func() map[string]*Client {
		return map[string]*Client{
			"nil": nil, "public": mustPublic(t, cfg, seams{}), "pinned": mustPinned(t, cfg, s.addr, seams{}),
		}
	}
	var used atomic.Int32
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		used.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, s.addr)
	}
	before := build()
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: the change this test is about
		DialContext:     dial,
		DialTLSContext:  dial,
		Proxy: func(*http.Request) (*url.URL, error) {
			used.Add(1)
			return nil, errors.New("asked for a proxy")
		},
	}
	for when, clients := range map[string]map[string]*Client{"built before": before, "built after": build()} {
		for name, c := range clients {
			for way, send := range ways(c) {
				_, err := fetch(send, get(t, s.url))
				var cert *tls.CertificateVerificationError
				ok := map[string]bool{
					"nil":    errors.Is(err, errZeroClient),
					"public": errors.Is(err, ErrBlockedAddress),
					"pinned": errors.As(err, &cert),
				}[name]
				if !ok {
					t.Errorf("%s, %s through %s: error %v", when, name, way, err)
				}
			}
		}
	}
	if n := used.Load(); n != 0 {
		t.Errorf("the changed default transport was used %d times", n)
	}
	if n := s.requests.Load(); n != 0 {
		t.Errorf("the server answered %d requests", n)
	}
}
