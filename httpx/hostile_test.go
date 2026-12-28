package httpx_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/outbound"
	"github.com/meysam81/go-auth/v2/oauthrs"
)

func config() httpx.Config { return httpx.Config{Timeout: 30 * time.Second, MaxResponseBytes: 1 << 10} }

func pinnedTo(t testing.TB, cfg httpx.Config, address string) *httpx.Client {
	t.Helper()
	c, err := httpx.NewPinned(httpx.PinnedConfig{Config: cfg, Address: address})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// CWE-209, CWE-532: an address in the configuration may hold a password by mistake,
// and the error of a constructor is what a program prints when it stops.
func TestNew_ErrorsNeverQuoteTheConfiguration(t *testing.T) {
	t.Parallel()
	mark := rand.Text()
	for _, form := range []string{"%s", "u:%s@h:443", "https://u:%s@h:443", "h:%s", "[%s", "h:443/%s", "h:443?%s", "%s\x80:443", ":%s"} {
		address := fmt.Sprintf(form, mark)
		c, err := httpx.NewPinned(httpx.PinnedConfig{Config: config(), Address: address})
		if err == nil {
			t.Errorf("NewPinned(%q) = %v, want an error", form, c)
			continue
		}
		for e := err; e != nil; e = errors.Unwrap(e) {
			if strings.Contains(e.Error(), mark) {
				t.Errorf("the error of %q quotes the address: %q", form, e)
			}
		}
	}
	if err := httpx.DialControl("tcp4", mark, nil); err == nil || strings.Contains(err.Error(), mark) {
		t.Errorf("DialControl = %v, want an error without the address", err)
	}
}

// Nothing in a zero configuration is a bound, so nothing is assumed for it.
func TestZeroConfigurationRefuses(t *testing.T) {
	t.Parallel()
	if c, err := httpx.New(httpx.Config{}); err == nil || c != nil {
		t.Errorf("New = %v, %v; want nil and an error", c, err)
	}
	if c, err := httpx.NewPinned(httpx.PinnedConfig{}); err == nil || c != nil {
		t.Errorf("NewPinned = %v, %v; want nil and an error", c, err)
	}
	if c, err := httpx.NewPinned(httpx.PinnedConfig{Address: "h:443"}); err == nil || c != nil {
		t.Errorf("NewPinned with an address alone = %v, %v; want nil and an error", c, err)
	}
	if c, err := httpx.NewPinned(httpx.PinnedConfig{Config: config()}); err == nil || c != nil {
		t.Errorf("NewPinned without an address = %v, %v; want nil and an error", c, err)
	}
}

// hostileStrings are values no caller should pass and one will.
func hostileStrings() []string {
	return []string{
		"", " ", ":", "::", "[", "]", "[]", "[]:", "[]:1", "[::1", "%", "%%", "%25", "?", "#", "@", "/", "//", "://", "\x00", "\xff\xfe",
		"h", "h:", "h:0", ":1", "0:0", "1.2.3.4", "1.2.3.4:1", "[::1]:1", "[::1%lo]:1", "[::ffff:127.0.0.1]:1", "127.1:80",
		"https://", "https://[", "https://%", "https://h:99999999999", "https://\x00", "https://[::1%25]", "https:?", "https:#",
		strings.Repeat("[", 1<<12), strings.Repeat(":", 1<<12), strings.Repeat("%", 1<<12), strings.Repeat("9", 1<<12),
		"https://" + strings.Repeat("a.", 1<<12), "https://[" + strings.Repeat(":", 1<<12) + "]",
	}
}

// CWE-248: no exported function panics, whatever it is given.
func TestExported_NothingPanics(t *testing.T) {
	t.Parallel()
	calm := func(what string, f func()) {
		defer func() {
			if v := recover(); v != nil {
				t.Errorf("%s panics: %v", what, v)
			}
		}()
		f()
	}
	public, err := httpx.New(config())
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]*httpx.Client{"nil": nil, "zero": {}, "public": public, "pinned": pinnedTo(t, config(), "127.0.0.1:1")}
	ended, end := context.WithCancel(context.Background())
	end() // what passes the rules must not leave the machine
	for _, s := range hostileStrings() {
		calm(fmt.Sprintf("ParseHTTPSURL(%.40q)", s), func() {
			if u, err := httpx.ParseHTTPSURL(s); (u == nil) == (err == nil) {
				t.Errorf("ParseHTTPSURL(%.40q) = %v, %v", s, u, err)
			}
		})
		calm(fmt.Sprintf("DialControl(%.40q)", s), func() {
			for _, network := range []string{"tcp4", "tcp6", s} {
				if err := httpx.DialControl(network, s, nil); err != nil && !errors.Is(err, httpx.ErrBlockedAddress) {
					t.Errorf("DialControl(%.40q, %.40q) = %v", network, s, err)
				}
			}
		})
		calm(fmt.Sprintf("PublicAddr of %.40q", s), func() {
			a, err := netip.ParseAddr(s)
			if httpx.PublicAddr(a) && err != nil {
				t.Errorf("PublicAddr takes what is no address: %.40q", s)
			}
		})
		calm(fmt.Sprintf("New with the address %.40q", s), func() {
			c, err := httpx.NewPinned(httpx.PinnedConfig{Config: config(), Address: s})
			if (c == nil) == (err == nil) {
				t.Errorf("NewPinned(%.40q) = %v, %v", s, c, err)
			}
		})
		for name, c := range clients {
			for form, req := range map[string]*http.Request{
				"host": {URL: &url.URL{Scheme: "https", Host: s}}, "scheme": {URL: &url.URL{Scheme: s, Host: "127.0.0.1"}},
				"method": {Method: s, URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}}, "opaque": {URL: &url.URL{Scheme: "https", Opaque: s}},
				"header": {URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}, Header: http.Header{s: {s}}},
				"user":   {URL: &url.URL{Scheme: "https", Host: "127.0.0.1", User: url.UserPassword(s, s)}},
			} {
				calm(fmt.Sprintf("%s client, %s %.40q", name, form, s), func() {
					for way, do := range map[string]send{"Do": c.Do, "HTTP": c.HTTP().Do} {
						if err := exchange(do, req.WithContext(ended), nothing); err == nil {
							t.Errorf("%s client, %s, %s %.40q: an answer", name, way, form, s)
						}
					}
				})
			}
		}
	}
}

// CWE-400, CWE-407: what a parser allocates for a text it refuses does not grow faster
// than the text. Work that grew with its square would be 2^40 steps here, and the test
// would not end within its limit. It is not parallel, because it counts what the whole
// process allocates.
func TestParsers_CostGrowsWithTheInputAtMost(t *testing.T) { //nolint:paralleltest // see above
	const size, runs = 1 << 20, 5
	refuses := func(raw string) bool {
		_, err := httpx.ParseHTTPSURL(raw)
		return err != nil
	}
	refusesAddress := func(address string) bool {
		_, err := httpx.NewPinned(httpx.PinnedConfig{Config: config(), Address: address})
		return err != nil
	}
	blocks := func(address string) bool { return httpx.DialControl("tcp6", address, nil) != nil }
	for name, r := range map[string]struct {
		input func(n int) string
		ok    func(string) bool
	}{
		"a URL of slashes":          {func(n int) string { return "http://h/" + strings.Repeat("/", n) }, refuses},
		"a URL with a long host":    {func(n int) string { return "https://" + strings.Repeat("a", n) + "_/" }, refuses},
		"a URL of escapes":          {func(n int) string { return "http://h/" + strings.Repeat("%41", n/3) }, refuses},
		"a URL with a long query":   {func(n int) string { return "https://h/?" + strings.Repeat("a=b&", n/4) + "#" }, refuses},
		"a URL with a long port":    {func(n int) string { return "https://h:" + strings.Repeat("9", n) + "/" }, refuses},
		"a URL with a long zone":    {func(n int) string { return "https://[fe80::1%25" + strings.Repeat("_", n) + "~]/" }, refuses},
		"a URL of colons":           {func(n int) string { return "https://" + strings.Repeat(":", n) + "/" }, refuses},
		"a URL of brackets":         {func(n int) string { return "https://" + strings.Repeat("[", n) + "/" }, refuses},
		"an address of digits":      {func(n int) string { return "h:" + strings.Repeat("9", n) }, refusesAddress},
		"an address of colons":      {func(n int) string { return strings.Repeat(":", n) }, refusesAddress},
		"an address of brackets":    {func(n int) string { return strings.Repeat("[", n) + "]:1" }, refusesAddress},
		"a dialed address, digits":  {func(n int) string { return "[" + strings.Repeat("9", n) + "]:1" }, blocks},
		"a dialed address, colons":  {func(n int) string { return "[" + strings.Repeat(":", n) + "]:1" }, blocks},
		"a dialed address, a zone":  {func(n int) string { return "[fe80::1%" + strings.Repeat("a", n) + "]:1" }, blocks},
		"a dialed address, no port": {func(n int) string { return strings.Repeat("1", n) }, blocks},
	} {
		input := r.input(size)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			if !r.ok(input) {
				t.Fatalf("%s is accepted", name)
			}
		}
		runtime.ReadMemStats(&after)
		if each := (after.TotalAlloc - before.TotalAlloc) / runs; each > 8*size {
			t.Errorf("%s: %d bytes allocated for %d", name, each, size)
		}
	}
}

// The packages that take an *http.Client bound it and read through internal/outbound.
// The client from HTTP passes there with every rule of its own. Of two limits on the
// body the smaller one ends the read, and ErrOverLimit, on which hydra asks for a
// smaller page, comes only from a client whose cap is above the limit of the reader.
func TestHTTP_AgreesWithOutbound(t *testing.T) {
	t.Parallel()
	const size = 100
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		n := size
		if r.URL.Path == "/big" {
			n = 2 * size
		}
		io.WriteString(w, strings.Repeat("a", n)) //nolint:errcheck,gosec // the client may stop reading
	}))
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "http://")
	do := func(t *testing.T, maxBytes, limit int64, path string) (outbound.Response, error) {
		t.Helper()
		cfg := config()
		cfg.MaxResponseBytes = maxBytes
		c, err := outbound.Client(pinnedTo(t, cfg, address).HTTP())
		if err != nil {
			t.Fatalf("the client is refused: %v", err)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		return outbound.Do(c, req, limit)
	}
	if got, err := do(t, size, size, "/"); err != nil || len(got.Body) != size {
		t.Errorf("a body of both limits: %d bytes, %v", len(got.Body), err)
	}
	if got, err := do(t, size, size-1, "/"); !errors.Is(err, outbound.ErrOverLimit) || len(got.Body) != size-1 {
		t.Errorf("a body over the limit of outbound: %d bytes, %v; want ErrOverLimit", len(got.Body), err)
	}
	if got, err := do(t, size, size-1, "/big"); !errors.Is(err, outbound.ErrOverLimit) || len(got.Body) != size-1 {
		t.Errorf("a body over both, the cap one byte above the limit: %d bytes, %v; want ErrOverLimit", len(got.Body), err)
	}
	if got, err := do(t, size-1, size-1, "/"); err == nil || errors.Is(err, outbound.ErrOverLimit) || got.Body != nil {
		t.Errorf("a body over the cap of the client: %d bytes, %v; want the error of a read that failed", len(got.Body), err)
	}
	if got, err := do(t, size, size, "/redirect"); err != nil || got.Status != http.StatusFound {
		t.Errorf("a redirect: status %d, %v; want it as the response", got.Status, err)
	}
	if _, err := outbound.Client((*httpx.Client)(nil).HTTP()); err == nil {
		t.Error("the client of a nil Client passes")
	}
}

// followsOutbound reports an error unless oauthrs and hydra, which take a URL from the
// configuration of an application, answer raw as outbound.ParseURL did.
func followsOutbound(t *testing.T, raw string, err error) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	_, introspector := oauthrs.NewIntrospector(oauthrs.IntrospectorConfig{
		Endpoint: raw, Issuer: "https://issuer.example.test", HTTPClient: client,
		Audience: oauthrs.AudienceCheckedByCaller(), Auth: oauthrs.NoIntrospectionAuth(),
		TokenUse: oauthrs.RequireAccessTokenUse, ClientTokens: oauthrs.RefuseSubjectIsClientID, MaxConcurrent: 1,
		RefusalCacheTTL: oauthrs.NoRefusalCache, Leeway: oauthrs.NoLeeway,
	})
	_, admin := hydra.New(hydra.Config{AdminURL: raw, HTTPClient: client})
	if (introspector == nil) != (err == nil) || (admin == nil) != (err == nil) {
		t.Errorf("%q: outbound %v, oauthrs %v, hydra %v; want one answer", raw, err, introspector, admin)
	}
}

// CWE-20: every parser of a configured URL, those of oauthrs and hydra too, refuses the
// same forms, but for three: ParseHTTPSURL takes only https and a plain host, takes no
// port that is empty or not from 1 to 65535, and takes a query.
func TestParseHTTPSURL_AgreesWithOutbound(t *testing.T) {
	t.Parallel()
	const both, onlyHTTPX, onlyOthers, neither = "both", "only ParseHTTPSURL", "only the others", "neither"
	for raw, takes := range map[string]string{
		"https://h": both, "https://h/": both, "https://h:8443/p": both, "https://[2001:db8::1]:1/": both, "https://127.0.0.1/": both,

		"": neither, "/path": neither, "h": neither, "https:h": neither, "https://": neither, "https:///p": neither,
		"https://u@h/": neither, "https://@h/": neither, "https://h/#": neither, "https://h/#f": neither,
		"https://h/?": neither, "https://h?": neither, "https://h/%zz": neither, "https://h/\n": neither,
		// A port alone: a dial of it reaches this machine.
		"https://:443/": neither, "https://:/": neither, "http://:4445": neither,
		// So does a host of characters that a name lookup drops: a soft hyphen, a zero
		// width space, a byte order mark.
		"https://%C2%AD:443/": neither, "https://%E2%80%8B:443/": neither, "https://%EF%BB%BF:443/": neither,

		"https://h:/": onlyOthers, "https://h:0/": onlyOthers, "https://h:65536/": onlyOthers, "http://h/": onlyOthers, "https://h_/": onlyOthers,
		"https://h/?a=b": onlyHTTPX,
	} {
		ours, err := httpx.ParseHTTPSURL(raw)
		theirs, otherErr := outbound.ParseURL(raw)
		followsOutbound(t, raw, otherErr)
		if (err == nil) != (takes == both || takes == onlyHTTPX) || (otherErr == nil) != (takes == both || takes == onlyOthers) {
			t.Errorf("%q: ParseHTTPSURL %v, the others %v; want it taken by %s", raw, err, otherErr, takes)
		}
		if takes == both && err == nil && otherErr == nil && ours.String() != theirs.String() {
			t.Errorf("%q: ParseHTTPSURL reads %v, the others %v", raw, ours, theirs)
		}
	}
}

// The body of a request goes to net/http behind a type of this package, which net/http
// does not know as a body in memory. The server reads the same bytes all the same.
func TestHTTP_SendsTheBytesThatNetHTTPSends(t *testing.T) {
	t.Parallel()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // nothing depends on it
	sent := make(chan string, 1)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			var wire bytes.Buffer
			if req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(conn, &wire))); err == nil {
				io.Copy(io.Discard, req.Body)                                                             //nolint:errcheck,gosec // what arrived is compared
				io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n") //nolint:errcheck,gosec // the client reports it
			}
			sent <- wire.String()
			conn.Close() //nolint:errcheck,gosec // nothing depends on it
		}
	}()
	plain := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for name, body := range map[string]func() io.Reader{
		"no body":                  func() io.Reader { return http.NoBody },
		"a body in memory":         func() io.Reader { return strings.NewReader("a=b") },
		"a body of unknown length": func() io.Reader { return io.LimitReader(strings.NewReader("a=b"), 3) },
	} {
		wires := make([]string, 0, 2)
		for _, do := range []send{plain.Do, pinnedTo(t, config(), l.Addr().String()).HTTP().Do} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+l.Addr().String()+"/", body())
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			if err := exchange(do, req, nothing); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			wires = append(wires, <-sent)
		}
		if wires[0] != wires[1] || !strings.HasPrefix(wires[0], "POST / HTTP/1.1\r\n") {
			t.Errorf("%s: net/http sends %q, this package %q", name, wires[0], wires[1])
		}
	}
}

// The doc comment tells a caller to redact these before they are logged.
func TestHTTP_ErrorsHoldTheFullURL(t *testing.T) {
	t.Parallel()
	const rawURL = "https://127.0.0.1:1/path?query=value"
	public, err := httpx.New(config())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if err := exchange(public.HTTP().Do, req, nothing); err == nil || !strings.Contains(err.Error(), rawURL) {
		t.Errorf("error %v, want one that holds the URL", err)
	}
}
