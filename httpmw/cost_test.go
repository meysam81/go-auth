package httpmw_test

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
)

// nowhere is a response that keeps nothing.
type nowhere struct{ header http.Header }

func (n nowhere) Header() http.Header         { return n.header }
func (n nowhere) Write(b []byte) (int, error) { return len(b), nil }
func (n nowhere) WriteHeader(int)             {}

// CWE-400: what a request makes the parsers allocate does not grow with what it
// sends. It is not parallel, because it counts what the whole process allocates.
func TestParsers_RefusalCostIsBounded(t *testing.T) { //nolint:paralleltest // see above
	const size, runs, limit = 1 << 20, 10, 2 << 10
	host, loopback := newCookie(t, hostCookie), newLoopbackCookie(t, loopbackCookie)
	bearer, fromCookie := httpmw.Bearer(), httpmw.FromCookie(host)
	addrs := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	absent := func(r *http.Request) bool {
		_, present := fromCookie(r)
		return !present
	}
	unusable := func(e httpmw.Extractor) func(*http.Request) bool {
		return func(r *http.Request) bool {
			v, present := e(r)
			return present && v.IsZero()
		}
	}
	noAddress := func(r *http.Request) bool {
		_, err := addrs.Addr(r)
		return err != nil
	}
	value := keyring.NewSecret("v")
	unwritten := func(r *http.Request) bool { return loopback.Set(nil, r, value, base.Add(time.Hour), base) != nil }
	passed := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })
	response := nowhere{http.Header{}}
	guarded := func(build guardConstructor, want bool) func(*http.Request) bool {
		g, err := build(httpmw.GuardConfig{Trusted: []string{trustedOrigin}, Audit: audit.Discard(), Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}})
		if err != nil {
			t.Fatal(err)
		}
		handler := g(next)
		return func(r *http.Request) bool {
			passed = false
			handler.ServeHTTP(response, r)
			return passed == want
		}
	}
	lenient, strict := guarded(httpmw.NewOriginGuard, false), guarded(httpmw.NewStrictOriginGuard, false)
	same := func(r *http.Request) func(int) *http.Request { return func(int) *http.Request { return r } }
	ownHost := func(h string) func(int) *http.Request {
		return same(request(http.MethodPost, h, "Origin", "https://"+h))
	}
	fromProxy := func(value string) *http.Request {
		return &http.Request{RemoteAddr: proxyPeer, Header: http.Header{xff: {value}}}
	}
	long := strings.Repeat("9", size)

	for _, tc := range []struct {
		why string
		r   func(run int) *http.Request
		ok  func(*http.Request) bool // it was refused, or as the row says
	}{
		{"one cookie value", same(withCookie(long)), unusable(fromCookie)},
		{"3000 cookies of the name", same(request(http.MethodGet, apiHost, "Cookie", strings.Repeat(hostCookie+"=a; ", 2999))), unusable(fromCookie)},
		{"3000 other cookies", same(request(http.MethodGet, apiHost, "Cookie", strings.Repeat("a=b; ", 2999))), absent},
		{"200000 cookies of the name", same(request(http.MethodGet, apiHost, "Cookie", strings.Repeat(hostCookie+"=a; ", 200_000))), absent},
		{"200000 other cookies", same(request(http.MethodGet, apiHost, "Cookie", strings.Repeat("a=b; ", 200_000))), absent},
		{"a bearer token", same(authorized("Bearer " + long)), unusable(bearer)},
		{"a bearer value of padding", same(authorized("Bearer " + strings.Repeat("=", size))), unusable(bearer)},
		{"a forwarded element of digits", same(fromProxy(long)), noAddress},
		{"a forwarded element with a zone", func(run int) *http.Request {
			return fromProxy(fmt.Sprintf("2001:db8:99::7%%%d%s", run, long)) // net/netip keeps each zone once
		}, noAddress},
		{"commas", same(fromProxy(strings.Repeat(",", size))), noAddress},
		{"an Origin, lenient", same(request(http.MethodPost, apiHost, "Origin", "https://"+long)), lenient},
		{"an Origin, strict", same(request(http.MethodPost, apiHost, "Origin", "https://"+long)), strict},
		{"a Sec-Fetch-Site", same(request(http.MethodPost, apiHost, "Origin", "https://evil.example", "Sec-Fetch-Site", long)), lenient},
		{"a loopback Host with a long port", same(request(http.MethodGet, "localhost:"+long)), unwritten},
		{"a Host of escapes, repeated by the Origin", ownHost(strings.Repeat("%41", size/3)), lenient},
		{"a Host with a zone, repeated by the Origin", func(run int) *http.Request {
			return ownHost(fmt.Sprintf("[2001:db8::1%%%d%s]", run, long))(run)
		}, lenient},
		{"a Host with a long port, repeated by the Origin", ownHost("a:" + long), lenient},
		{"a Host of letters, repeated by the Origin, which passes", ownHost(strings.Repeat("a", size)), guarded(httpmw.NewOriginGuard, true)},
	} {
		requests := make([]*http.Request, runs)
		for i := range requests {
			requests[i] = tc.r(i)
		}
		ok := true
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for _, r := range requests {
			ok = tc.ok(r) && ok
		}
		runtime.ReadMemStats(&after)
		if !ok {
			t.Errorf("%s: not answered as it should be", tc.why)
		}
		if each := (after.TotalAlloc - before.TotalAlloc) / runs; each > limit {
			t.Errorf("%s: %d bytes allocated for each request, want at most %d", tc.why, each, limit)
		}
	}
}
