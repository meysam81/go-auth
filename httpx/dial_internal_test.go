package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// CWE-918: the server listens and is trusted, so only the address rule keeps
// the client away from it.
func TestNew_RefusesPrivateLoopbackAndMetadata(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, true)
	_, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.RootCAs = s.pool
	for _, host := range []string{
		"127.0.0.1", "[::ffff:127.0.0.1]", "0.0.0.0", "[::]", "[::1]", "[64:ff9b::7f00:1]", "[2002:7f00:1::1]",
		"10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "169.254.169.254", "168.63.129.16",
		"[fd00:ec2::254]", "[fe80::1%25lo]", "localhost",
	} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			c := mustPublic(t, cfg, seams{resolver: resolvesTo("127.0.0.1", "::1")})
			for way, send := range ways(c) {
				if _, err := fetch(send, get(t, "https://"+host+":"+port+"/")); !errors.Is(err, ErrBlockedAddress) {
					t.Errorf("%s: error %v, want ErrBlockedAddress", way, err)
				}
			}
			if n := s.accepted.Load(); n != 0 {
				t.Errorf("the server accepted %d connections", n)
			}
		})
	}
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		s := serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))(t, true)
		cfg := testConfig()
		cfg.RootCAs = s.pool
		got, err := fetch(mustPinned(t, cfg, s.addr, seams{}).Do, get(t, s.url))
		if err != nil || got.StatusCode != http.StatusOK {
			t.Fatalf("a pinned client does not reach such a server: %v", err)
		}
	})
}

// CWE-918: a name, and spellings of an address that other resolvers accept.
func TestNew_RefusesNamesThatResolvePrivate(t *testing.T) {
	t.Parallel()
	for host, named := range map[string]bool{
		"internal.example.test": true,
		"0x7f.1":                true,
		// The standard library takes these neither for an address nor for a
		// name, so they fail before the rule.
		"2130706433": false,
		"127.1":      false,
	} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			s := serve(http.NotFoundHandler())(t, true)
			_, port, err := net.SplitHostPort(s.addr)
			if err != nil {
				t.Fatal(err)
			}
			cfg := testConfig()
			cfg.RootCAs = s.pool
			hook := &recorder{}
			c := mustPublic(t, cfg, seams{resolver: resolvesTo("127.0.0.1"), passed: hook.passed})
			_, err = fetch(c.Do, get(t, "https://"+host+":"+port+"/"))
			if err == nil || (named && !errors.Is(err, ErrBlockedAddress)) {
				t.Errorf("error %v", err)
			}
			if seen := hook.addresses(); len(seen) != 0 {
				t.Errorf("the rule passed %v", seen)
			}
			if n := s.accepted.Load(); n != 0 {
				t.Errorf("the server accepted %d connections", n)
			}
		})
	}
}

// CWE-350, DNS rebinding: the name is public for the first lookup and loopback
// afterwards. A client that checks a lookup of its own and then dials the name
// uses the public answer up in the check and reaches loopback in request 1.
func TestNew_ChecksTheDialledAddressNotTheLookup(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, true)
	_, port, err := net.SplitHostPort(s.addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.RootCAs = s.pool
	hook := &recorder{}
	c := mustPublic(t, cfg, seams{
		resolver: stubResolver(func(_ string, lookup int) []netip.Addr {
			if lookup == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}),
		passed: hook.passed,
	})
	target := "https://rebind.example.test:" + port + "/"
	want := []string{"93.184.216.34:" + port}

	_, err = fetch(c.Do, get(t, target))
	if !errors.Is(err, errHook) || errors.Is(err, ErrBlockedAddress) {
		t.Errorf("request 1: error %v, want the hook's", err)
	}
	if seen := hook.addresses(); !slices.Equal(seen, want) {
		t.Errorf("request 1: the rule passed %v, want %v", seen, want)
	}
	if _, err = fetch(c.Do, get(t, target)); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("request 2: error %v, want ErrBlockedAddress", err)
	}
	if seen := hook.addresses(); !slices.Equal(seen, want) {
		t.Errorf("request 2: the rule passed %v, want still %v", seen, want)
	}
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("the server accepted %d connections", n)
	}
}

func TestNew_RefusedCandidateLeavesTheNext(t *testing.T) {
	t.Parallel()
	for _, r := range []struct {
		answers []string
		want    string
	}{
		{[]string{"127.0.0.1", "93.184.216.34"}, "93.184.216.34:443"},
		{[]string{"93.184.216.34", "127.0.0.1"}, "93.184.216.34:443"},
		{[]string{"::1", "2606:4700:4700::1111", "10.0.0.1"}, "[2606:4700:4700::1111]:443"},
	} {
		t.Run(strings.Join(r.answers, " "), func(t *testing.T) {
			t.Parallel()
			hook := &recorder{}
			c := mustPublic(t, testConfig(), seams{resolver: resolvesTo(r.answers...), passed: hook.passed})
			if _, err := fetch(c.Do, get(t, "https://many.example.test/")); err == nil {
				t.Fatal("the request passed the hook")
			}
			if seen := hook.addresses(); !slices.Equal(seen, []string{r.want}) {
				t.Errorf("the rule passed %v, want only %s", seen, r.want)
			}
		})
	}
}

// CWE-918: whatever the URL says, only the configured address is dialed.
func TestPinned_DialsNothingElse(t *testing.T) {
	t.Parallel()
	for _, secure := range []bool{true, false} {
		scheme := map[bool]string{true: "https", false: "http"}[secure]
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			other := serve(http.NotFoundHandler())(t, secure)
			s := serve(http.RedirectHandler(other.url+"/taken", http.StatusFound))(t, secure)
			_, port, err := net.SplitHostPort(s.addr)
			if err != nil {
				t.Fatal(err)
			}
			cfg := testConfig()
			if secure {
				cfg.RootCAs = s.pool
				cfg.RootCAs.AddCert(other.leaf)
			}
			c := mustPinned(t, cfg, s.addr, seams{})
			for name, host := range map[string]string{
				"another host":     "127.0.0.2:" + port,
				"another port":     other.addr,
				"another name":     "localhost:" + port,
				"another spelling": "[::ffff:127.0.0.1]:" + port,
			} {
				for way, send := range ways(c) {
					if _, err = fetch(send, get(t, scheme+"://"+host+"/")); !errors.Is(err, ErrBlockedAddress) {
						t.Errorf("%s, %s: error %v, want ErrBlockedAddress", name, way, err)
					}
				}
			}
			dotted := mustPinned(t, cfg, "localhost.:"+port, seams{})
			if _, err = fetch(dotted.Do, get(t, scheme+"://localhost:"+port+"/")); !errors.Is(err, ErrBlockedAddress) {
				t.Errorf("a trailing dot: error %v, want ErrBlockedAddress", err)
			}
			if n := s.accepted.Load() + other.accepted.Load(); n != 0 {
				t.Errorf("the servers accepted %d connections", n)
			}

			h := c.HTTP()
			h.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
			if _, err = fetch(h.Do, get(t, s.url)); err == nil {
				t.Error("the redirect was followed")
			}
			if s.accepted.Load() != 1 || other.accepted.Load() != 0 {
				t.Errorf("connections: %d to the pinned server, %d to the other", s.accepted.Load(), other.accepted.Load())
			}
		})
	}
	t.Run("the default port is written out", func(t *testing.T) {
		t.Parallel()
		for scheme, port := range map[string]string{"https": "443", "http": "80"} {
			hook := &recorder{}
			s := seams{resolver: resolvesTo("10.0.0.1"), passed: hook.passed}
			c := mustPinned(t, testConfig(), "idp.example.test:"+port, s)
			if _, err := fetch(c.Do, get(t, scheme+"://idp.example.test/")); !errors.Is(err, errHook) {
				t.Errorf("%s: error %v, want the hook's", scheme, err)
			}
			if seen := hook.addresses(); !slices.Equal(seen, []string{"10.0.0.1:" + port}) {
				t.Errorf("%s dialed %v", scheme, seen)
			}
		}
	})
}

func TestPinned_AddressIgnoresCase(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"https://idp.example.test/", "https://IDP.EXAMPLE.TEST/"} {
		hook := &recorder{}
		c := mustPinned(t, testConfig(), "IdP.Example.Test:443", seams{
			resolver: stubResolver(func(name string, _ int) []netip.Addr {
				if name != "idp.example.test" {
					return nil
				}
				return []netip.Addr{netip.MustParseAddr("10.0.0.7")}
			}),
			passed: hook.passed,
		})
		if _, err := fetch(c.Do, get(t, u)); !errors.Is(err, errHook) {
			t.Errorf("%s: error %v, want the hook's", u, err)
		}
		if seen := hook.addresses(); !slices.Equal(seen, []string{"10.0.0.7:443"}) {
			t.Errorf("%s dialed %v", u, seen)
		}
	}
}

// CWE-319: a bearer token in clear over a public network is readable.
func TestPinned_CleartextOnlyToPrivateAddresses(t *testing.T) {
	t.Parallel()
	rows := map[string]bool{
		"127.0.0.1": true, "::1": true, "10.0.0.1": true, "172.31.255.255": true, "192.168.1.1": true,
		"fd00::1": true, "100.64.0.0": true, "100.127.255.255": true,

		"8.8.8.8": false, "100.63.255.255": false, "100.128.0.0": false, "172.32.0.0": false,
		"169.254.169.254": false, "0.0.0.0": false, "2606:4700:4700::1111": false,
		"64:ff9b::a00:1": false, "fe80::1": false,
	}
	for addr, private := range rows {
		for _, scheme := range []string{"http", "https"} {
			t.Run(scheme+" "+addr, func(t *testing.T) {
				t.Parallel()
				hook := &recorder{}
				c := mustPinned(t, testConfig(), "idp.example.test:8080", seams{resolver: resolvesTo(addr), passed: hook.passed})
				_, err := fetch(c.Do, get(t, scheme+"://idp.example.test:8080/"))
				seen := hook.addresses()
				if private || scheme == "https" {
					if want := net.JoinHostPort(addr, "8080"); !errors.Is(err, errHook) || !slices.Equal(seen, []string{want}) {
						t.Errorf("error %v, dialed %v; want the hook to stop %s", err, seen, want)
					}
					return
				}
				if !errors.Is(err, ErrBlockedAddress) || len(seen) != 0 {
					t.Errorf("error %v, dialed %v; want ErrBlockedAddress before the hook", err, seen)
				}
			})
		}
	}
	// A dialer unmaps an address before the hook sees it, so these rows ask the
	// rule itself.
	for address, private := range map[string]bool{
		"[::ffff:127.0.0.1]:80": true, "[::ffff:10.0.0.1]:80": true, "[::ffff:100.64.0.1]:80": true,
		"[::ffff:8.8.8.8]:80": false, "[::ffff:169.254.169.254]:80": false, "[::ffff:100.128.0.0]:80": false,
		"": false, "10.0.0.1": false, "idp.example.test:80": false,
	} {
		err := cleartextControl("tcp6", address, nil)
		if private && err != nil || !private && !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("cleartextControl(%q) = %v", address, err)
		}
	}
	if err := cleartextControl("udp4", "10.0.0.1:80", nil); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("cleartextControl on udp4 = %v", err)
	}
}

// CWE-319: the server listens at the pinned address, so only the scheme rule
// stops these.
func TestPinned_RefusesOtherSchemes(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, false)
	refusesSchemes(t, mustPinned(t, testConfig(), s.addr, seams{}), s, "", "HTTPS", "HTTP", "ftp", "file", "ws")
}

// refusesSchemes sends each scheme to s and wants the scheme rule to answer.
func refusesSchemes(t *testing.T, c *Client, s *server, schemes ...string) {
	t.Helper()
	for _, scheme := range schemes {
		for way, send := range ways(c) {
			body := newBody("x")
			req := request(t, http.MethodPost, "http://"+s.addr+"/", body)
			req.URL.Scheme = scheme
			if _, err := fetch(send, req); !errors.Is(err, errScheme) {
				t.Errorf("%q through %s: error %v, want the scheme refused", scheme, way, err)
			}
			if n := body.closes.Load(); n != 1 {
				t.Errorf("%q through %s: the request body was closed %d times", scheme, way, n)
			}
		}
	}
	if n := s.accepted.Load(); n != 0 {
		t.Errorf("the server accepted %d connections", n)
	}
}

func TestPinned_SchemesUseSeparateTransports(t *testing.T) {
	t.Parallel()
	hook := &recorder{}
	c := mustPinned(t, testConfig(), "idp.example.test:8443", seams{resolver: resolvesTo("93.184.216.34"), passed: hook.passed})
	if c.rt.http == nil || c.rt.http == c.rt.https {
		t.Fatal("the schemes share a transport")
	}
	if _, err := fetch(c.Do, get(t, "https://idp.example.test:8443/")); !errors.Is(err, errHook) {
		t.Errorf("https: error %v, want the hook's", err)
	}
	if _, err := fetch(c.Do, get(t, "http://idp.example.test:8443/")); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("http after https: error %v, want ErrBlockedAddress", err)
	}
	if seen := hook.addresses(); len(seen) != 1 {
		t.Errorf("dialed %v, want one address", seen)
	}
}

func TestTransport_Bounds(t *testing.T) {
	t.Parallel()
	_, pool := selfSigned(t)
	for _, r := range []struct{ timeout, attempt time.Duration }{
		{3 * time.Second, 3 * time.Second},
		{30 * time.Second, 10 * time.Second},
	} {
		d := newDialer(r.timeout, DialControl, seams{})
		if d.Timeout != r.attempt || d.Control == nil || d.ControlContext != nil {
			t.Errorf("Timeout %s: the dialer has Timeout %s, or a wrong Control", r.timeout, d.Timeout)
		}
		for _, roots := range []*x509.CertPool{nil, pool} {
			cfg := Config{Timeout: r.timeout, MaxResponseBytes: 1, RootCAs: roots}
			public, pinned := mustPublic(t, cfg, seams{}), mustPinned(t, cfg, "h:1", seams{})
			if public.rt.http != nil {
				t.Error("a public client has a cleartext transport")
			}
			for name, tr := range map[string]*http.Transport{
				"public": public.rt.https, "pinned https": pinned.rt.https, "pinned http": pinned.rt.http,
			} {
				t.Run(fmt.Sprintf("%s %s roots=%t", name, r.timeout, roots != nil), func(t *testing.T) {
					t.Parallel()
					checkBounds(t, tr, r.attempt, roots)
				})
			}
		}
	}
}

func checkBounds(t *testing.T, tr *http.Transport, attempt time.Duration, roots *x509.CertPool) {
	t.Helper()
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"TLSHandshakeTimeout", tr.TLSHandshakeTimeout, attempt},
		{"IdleConnTimeout", tr.IdleConnTimeout, 90 * time.Second},
		{"MaxIdleConns", tr.MaxIdleConns, 100},
		{"MaxIdleConnsPerHost", tr.MaxIdleConnsPerHost, 8},
		{"MaxConnsPerHost", tr.MaxConnsPerHost, 0},
		{"MaxResponseHeaderBytes", tr.MaxResponseHeaderBytes, int64(65536)},
		{"ExpectContinueTimeout", tr.ExpectContinueTimeout, time.Second},
		{"ForceAttemptHTTP2", tr.ForceAttemptHTTP2, true},
		{"SendPingTimeout", tr.HTTP2.SendPingTimeout, 15 * time.Second},
		{"PingTimeout", tr.HTTP2.PingTimeout, 10 * time.Second},
		{"DisableCompression", tr.DisableCompression, false},
		{"MinVersion", tr.TLSClientConfig.MinVersion, uint16(tls.VersionTLS12)},
		{"InsecureSkipVerify", tr.TLSClientConfig.InsecureSkipVerify, false},
		{"DialContext set", tr.DialContext != nil, true},
		{"no RootCAs", tr.TLSClientConfig.RootCAs == nil, roots == nil},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if roots != nil && !roots.Equal(tr.TLSClientConfig.RootCAs) {
		t.Error("RootCAs is not the configured pool")
	}
	// By reflection, because the linter reports a use of a deprecated field.
	for _, field := range []string{"Proxy", "Dial", "DialTLS", "DialTLSContext"} {
		if !reflect.ValueOf(tr).Elem().FieldByName(field).IsNil() {
			t.Errorf("%s is set", field)
		}
	}
}
