package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDo_ReadsTheBodyInFull(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("body "), 2000)
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	if _, err := z.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, err := strconv.Atoi(r.URL.Query().Get("code"))
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("X-Kept", "yes")
		w.Header().Set("Trailer", "X-Trailer")
		sent := body
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			sent = packed.Bytes()
		}
		w.WriteHeader(code)
		if code == http.StatusNoContent || r.Method == http.MethodHead {
			return
		}
		if _, err := w.Write(sent); err != nil {
			t.Error(err)
		}
		w.Header().Set("X-Trailer", "end")
	})
	for proto, start := range protocols(handler) {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
				for _, path := range []string{"/plain", "/gzip"} {
					for _, code := range []int{200, 204, 404, 500} {
						req := get(t, fmt.Sprintf("%s%s?code=%d", s.url, path, code))
						resp, err := c.Do(req)
						if err != nil {
							t.Errorf("%s %d: %v", path, code, err)
							continue
						}
						want := body
						if code == http.StatusNoContent {
							want = nil
						}
						// Nothing of the exchange is left: Do has ended its context.
						got, err := io.ReadAll(resp.Body)
						if err = errors.Join(err, resp.Body.Close()); err != nil || !bytes.Equal(got, want) {
							t.Errorf("%s %d: %d bytes and %v, want %d", path, code, len(got), err, len(want))
						}
						if resp.StatusCode != code || resp.ContentLength != int64(len(want)) || resp.Request != req {
							t.Errorf("%s %d: status %d, ContentLength %d", path, code, resp.StatusCode, resp.ContentLength)
						}
						if resp.Header.Get("X-Kept") != "yes" || (want != nil && resp.Trailer.Get("X-Trailer") != "end") {
							t.Errorf("%s %d: header %v, trailer %v", path, code, resp.Header, resp.Trailer)
						}
					}
				}
				head, err := fetch(c.Do, request(t, http.MethodHead, s.url+"/plain?code=200", http.NoBody))
				if err != nil || len(head.body) != 0 || head.ContentLength != 0 {
					t.Errorf("HEAD: %v; want an empty body", err)
				}
			})
		})
	}
}

func TestDo_TruncatedBodyIsAnError(t *testing.T) {
	t.Parallel()
	start := serveRaw(func(_ string, c net.Conn) { write(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc") })
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		if _, err := fetch(c.Do, get(t, s.url)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("error %v, want io.ErrUnexpectedEOF", err)
		}
	})
}

// canary is in every part of a request that an error must not repeat.
const canary = "c4nary"

func canaryRequest(t testing.TB, base string) *http.Request {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(canary+"-user", canary+"-password")
	u.Path, u.RawQuery = "/"+canary+"-path", "q="+canary+"-query"
	req := request(t, http.MethodPost, u.String(), newBody(canary+"-body"))
	req.Header.Set("Authorization", "Bearer "+canary+"-token")
	return req
}

// checkText wants the method, the scheme and the host in the text of err, and
// no canary.
func checkText(t *testing.T, err error, base string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	if !strings.HasPrefix(err.Error(), "POST "+base+": ") {
		t.Errorf("error %q does not name POST %s", err, base)
	}
	if strings.Contains(err.Error(), canary) {
		t.Errorf("error %q repeats the request", err)
	}
}

// CWE-532: a URL holds tokens, and errors are logged. net/http quotes a
// malformed answer, so a server that echoes the request puts the URL into the
// cause.
func TestDo_ErrorCarriesNoPathOrQuery(t *testing.T) {
	t.Parallel()
	echoes := map[string]func(line string) string{
		"status line": func(line string) string { return line + "\r\n\r\n" },
		"header line": func(line string) string { return "HTTP/1.1 200 OK\r\n" + line + "\r\n\r\n" },
		"status code": func(line string) string { return "HTTP/1.1 " + strings.Fields(line)[1] + " OK\r\n\r\n" },
		// The round trip succeeds and the read of the body fails.
		"trailer line": func(line string) string {
			return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n" + line + "\r\n\r\n"
		},
	}
	for name, echo := range echoes {
		t.Run("echo in the "+name, func(t *testing.T) {
			t.Parallel()
			start := serveRaw(func(line string, c net.Conn) {
				write(c, echo(line))
				untilClosed(c)
			})
			eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
				_, err := fetch(c.Do, canaryRequest(t, s.url))
				checkText(t, err, s.url)
				// The control: the cause does quote the request.
				if cause := errors.Unwrap(err); cause == nil || !strings.Contains(cause.Error(), canary) {
					t.Errorf("the cause is %v; the test proves nothing without the echo", cause)
				}
			})
		})
	}

	failures := []struct {
		name  string
		start starter
		cfg   func(*Config)
		is    error
	}{
		{"body over the cap", serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, "four"); err != nil {
				t.Error(err)
			}
		})), func(c *Config) { c.MaxResponseBytes = 3 }, errBodyCap},
		{"truncated body", serveRaw(stalledThenClosed), func(*Config) {}, io.ErrUnexpectedEOF},
	}
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			cfg := testConfig()
			f.cfg(&cfg)
			eachClient(t, cfg, f.start, func(t *testing.T, c *Client, s *server) {
				_, err := fetch(c.Do, canaryRequest(t, s.url))
				checkText(t, err, s.url)
				if !errors.Is(err, f.is) {
					t.Errorf("error %v, want %v in its chain", err, f.is)
				}
			})
		})
	}
	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{pinnedHTTPS, pinnedHTTP, public} {
			t.Run(kind, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) { timeoutAfterTheRequest(t, kind) })
			})
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		t.Parallel()
		// Not the port of a closed listener: another test's server can take it.
		const addr = "127.0.0.1:1"
		_, err := fetch(mustPinned(t, testConfig(), addr, seams{}).Do, canaryRequest(t, "https://"+addr))
		checkText(t, err, "https://"+addr)
		var op *net.OpError
		if !errors.As(err, &op) || !strings.Contains(err.Error(), op.Error()) {
			t.Errorf("error %v, want the *net.OpError in its chain and its text", err)
		}
	})
	t.Run("blocked address", func(t *testing.T) {
		t.Parallel()
		_, err := fetch(mustPublic(t, testConfig(), seams{}).Do, canaryRequest(t, "https://127.0.0.1:1"))
		checkText(t, err, "https://127.0.0.1:1")
		if !errors.Is(err, ErrBlockedAddress) || !strings.Contains(err.Error(), ErrBlockedAddress.Error()) {
			t.Errorf("error %v, want ErrBlockedAddress", err)
		}
	})
	t.Run("another address than the pinned", func(t *testing.T) {
		t.Parallel()
		_, err := fetch(mustPinned(t, testConfig(), "h:1", seams{}).Do, canaryRequest(t, "https://127.0.0.1:1"))
		checkText(t, err, "https://127.0.0.1:1")
		if !errors.Is(err, ErrBlockedAddress) || !strings.Contains(err.Error(), ErrBlockedAddress.Error()) {
			t.Errorf("error %v, want ErrBlockedAddress", err)
		}
	})
	t.Run("refused scheme", func(t *testing.T) {
		t.Parallel()
		_, err := fetch(mustPublic(t, testConfig(), seams{}).Do, canaryRequest(t, "http://127.0.0.1:1"))
		checkText(t, err, "http://127.0.0.1:1")
		if !errors.Is(err, errScheme) || !strings.Contains(err.Error(), errScheme.Error()) {
			t.Errorf("error %v, want the scheme refused", err)
		}
	})
	t.Run("bad certificate", func(t *testing.T) {
		t.Parallel()
		s := serve(http.NotFoundHandler())(t, true)
		_, err := fetch(mustPinned(t, testConfig(), s.addr, seams{}).Do, canaryRequest(t, s.url))
		checkText(t, err, s.url)
		var cert *tls.CertificateVerificationError
		if !errors.As(err, &cert) || !strings.Contains(err.Error(), "the certificate was not verified") {
			t.Errorf("error %v, want the *tls.CertificateVerificationError in its chain and a fixed text", err)
		}
	})
	t.Run("an empty method reads GET", func(t *testing.T) {
		t.Parallel()
		_, err := fetch(mustPublic(t, testConfig(), seams{}).Do, &http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}})
		if err == nil || !strings.HasPrefix(err.Error(), "GET https://127.0.0.1: ") {
			t.Errorf("error %v", err)
		}
	})
}

// timeoutAfterTheRequest sends a request to a server that reads it and never
// answers. It runs in a synctest bubble, whose clock moves only while every
// goroutine waits. On the clock of the machine a slow handshake can meet its own
// bound first, and that error is not context.DeadlineExceeded.
func timeoutAfterTheRequest(t *testing.T, kind string) {
	t.Helper()
	const addr = "a.example.test:8443"
	network := newPipeNet()
	var l net.Listener = network
	cfg, base := testConfig(), "http://"+addr
	if kind != pinnedHTTP {
		var cert tls.Certificate
		cert, cfg.RootCAs = selfSigned(t)
		base = "https://" + addr
		l = tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	}
	var arrived atomic.Int32
	acceptAll(t, l, answerRequest(func(_ string, c net.Conn) {
		arrived.Add(1)
		untilClosed(c)
	}))
	c := newKind(t, kind, cfg, addr)
	c.rt.https.DialContext = network.dial
	if c.rt.http != nil {
		c.rt.http.DialContext = network.dial
	}

	begin := time.Now()
	_, err := fetch(c.Do, canaryRequest(t, base))
	checkText(t, err, base)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v, want context.DeadlineExceeded in its chain", err)
	}
	if took := time.Since(begin); took != cfg.Timeout {
		t.Errorf("ended after %s, want the Timeout of %s", took, cfg.Timeout)
	}
	if n := arrived.Load(); n != 1 {
		t.Errorf("%d requests reached the server, want 1; the timeout was not that of an answer", n)
	}
}

func stalledThenClosed(_ string, c net.Conn) {
	write(c, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
}

// CWE-532: the text of a cause is printed only when it cannot hold bytes of
// the exchange, whatever wraps it.
func TestCauseText(t *testing.T) {
	t.Parallel()
	const fixed = "the exchange failed"
	wrap := func(err error) error { return fmt.Errorf("%s: %w", canary, err) }
	op := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}
	cert := &tls.CertificateVerificationError{Err: errors.New("expired")}
	for name, r := range map[string]struct {
		err  error
		want string
	}{
		"unknown":          {errors.New(canary), fixed},
		"url.Error":        {&url.Error{Op: "Get", URL: "https://h/" + canary, Err: op}, fixed},
		"net.Error":        {op, op.Error()},
		"certificate":      {cert, "the certificate was not verified"},
		"blocked":          {ErrBlockedAddress, ErrBlockedAddress.Error()},
		"rule":             {errBodyCap, errBodyCap.Error()},
		"canceled":         {context.Canceled, context.Canceled.Error()},
		"deadline":         {context.DeadlineExceeded, context.DeadlineExceeded.Error()},
		"EOF":              {io.EOF, io.EOF.Error()},
		"unexpected EOF":   {io.ErrUnexpectedEOF, io.ErrUnexpectedEOF.Error()},
		"rule and another": {errors.Join(errScheme, errors.New(canary)), errScheme.Error()},
	} {
		for _, err := range []error{r.err, wrap(r.err)} {
			if got := causeText(err); got != r.want {
				t.Errorf("%s: causeText = %q, want %q", name, got, r.want)
			}
		}
	}
}

func TestDo_LeavesTheRequestAlone(t *testing.T) {
	t.Parallel()
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Host", r.Host) }))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		type key struct{}
		// User info makes net/http copy the headers, so both cases are needed.
		for _, user := range []*url.Userinfo{nil, url.UserPassword("u", "p")} {
			for way, send := range ways(c) {
				req := get(t, s.url+"/p?q=1").WithContext(context.WithValue(context.Background(), key{}, "kept"))
				req.URL.User = user
				req.Host = "virtual.example.test"
				req.Header["accept-encoding"] = []string{"br"}
				req.Header["Accept-Encoding"] = []string{"identity"}
				header, address, ctx := req.Header.Clone(), req.URL.String(), req.Context()
				for range 2 {
					got, err := fetch(send, req)
					if err != nil {
						t.Fatalf("%s: %v", way, err)
					}
					if got.Header.Get("X-Host") != "virtual.example.test" {
						t.Errorf("%s: the server saw Host %q", way, got.Header.Get("X-Host"))
					}
				}
				if !reflect.DeepEqual(req.Header, header) || req.URL.String() != address || req.Context() != ctx ||
					req.Host != "virtual.example.test" {
					t.Errorf("%s changed the request: %v %s %s", way, req.Header, req.URL, req.Host)
				}
			}
			bare := &http.Request{URL: get(t, s.url).URL}
			bare.URL.User = user
			if _, err := fetch(c.Do, bare); err != nil || bare.Header != nil {
				t.Errorf("a request without headers: %v, headers after %v", err, bare.Header)
			}
		}
	})
}

func TestDo_ClosesTheRequestBody(t *testing.T) {
	t.Parallel()
	send := func(t *testing.T, c *Client, rawURL string, fails bool, change func(*http.Request)) {
		t.Helper()
		body := newBody("payload")
		req := request(t, http.MethodPost, rawURL, body)
		change(req)
		if _, err := fetch(c.Do, req); (err != nil) != fails {
			t.Errorf("error %v", err)
		}
		// On a timeout the transport may close it a moment after Do returns.
		eventually(t, "the request body to be closed", func() bool { return body.closes.Load() > 0 })
	}
	same := func(*http.Request) {}
	ok := serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		eachClient(t, testConfig(), ok, func(t *testing.T, c *Client, s *server) { send(t, c, s.url, false, same) })
	})
	t.Run("refused before sending", func(t *testing.T) {
		t.Parallel()
		eachClient(t, testConfig(), ok, func(t *testing.T, c *Client, s *server) {
			send(t, c, s.url, true, func(r *http.Request) { r.URL.Scheme = "ftp" })
			send(t, c, s.url, true, func(r *http.Request) { r.Response = &http.Response{} })
			send(t, c, s.url, true, func(r *http.Request) { r.URL = nil })
			send(t, c, s.url, true, func(r *http.Request) { r.URL.Host = "" })
			send(t, nil, s.url, true, same)
			if n := s.accepted.Load(); n != 0 {
				t.Errorf("the server accepted %d connections", n)
			}
		})
	})
	t.Run("dial failure", func(t *testing.T) {
		t.Parallel()
		send(t, mustPublic(t, testConfig(), seams{}), "https://127.0.0.1:1/", true, same)
	})
	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		cfg := testConfig()
		cfg.Timeout = 300 * time.Millisecond
		eachClient(t, cfg, serveRaw(stalls["no answer"]), func(t *testing.T, c *Client, s *server) { send(t, c, s.url, true, same) })
	})
}

func TestDo_SendsBasicFromUserInfo(t *testing.T) {
	t.Parallel()
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen", strings.Join(r.Header.Values("Authorization"), ","))
	}))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		proof, bearer := "p:"+rand.Text(), "Bearer "+rand.Text()
		basic := &http.Request{Header: http.Header{}}
		basic.SetBasicAuth("us er", proof)
		nameOnly := &http.Request{Header: http.Header{}}
		nameOnly.SetBasicAuth("name", "")
		for _, r := range []struct {
			user         *url.Userinfo
			header, want string
		}{
			{nil, "", ""},
			{url.UserPassword("us er", proof), "", basic.Header.Get("Authorization")},
			{url.User("name"), "", nameOnly.Header.Get("Authorization")},
			{url.UserPassword("us er", proof), bearer, bearer},
		} {
			for way, send := range ways(c) {
				req := get(t, s.url)
				req.URL.User = r.user
				if r.header != "" {
					req.Header.Set("Authorization", r.header)
				}
				got, err := fetch(send, req)
				if err != nil {
					t.Fatal(err)
				}
				if seen := got.Header.Get("X-Seen"); seen != r.want {
					t.Errorf("%s with user info %v and header %q sends %q, want %q", way, r.user, r.header, seen, r.want)
				}
			}
		}
	})
}

func TestClient_ConcurrentUse(t *testing.T) {
	t.Parallel()
	start := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, r.URL.Query().Get("id")); err != nil { //nolint:gosec // G705: no browser reads it
			t.Error(err)
		}
	}))
	eachClient(t, testConfig(), start, func(t *testing.T, c *Client, s *server) {
		var wg sync.WaitGroup
		for worker := range 16 {
			send := c.Do
			if worker%2 == 1 {
				send = c.HTTP().Do
			}
			wg.Go(func() {
				for i := range 10 {
					id := fmt.Sprint(worker, "-", i)
					if got, err := fetch(send, get(t, s.url+"/?id="+url.QueryEscape(id))); err != nil || string(got.body) != id {
						t.Errorf("request %s: %v, or the answer of another request", id, err)
					}
				}
			})
		}
		wg.Wait()
	})
}
