package httpmw_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
)

// twentyCookies is a Cookie header with the session in the middle.
func twentyCookies(value string) *http.Request {
	pairs := strings.Repeat("analytics=GA1.2.3; ", 10)
	return request(http.MethodGet, apiHost, "Cookie", pairs+hostCookie+"="+value+"; "+strings.TrimSuffix(strings.Repeat("theme=dark; ", 9), "; "))
}

// benchmarkMiddleware admits r in every iteration.
func benchmarkMiddleware(b *testing.B, kind string, prepare func(w *world) *http.Request) {
	b.Helper()
	w, p := newWorldFor(b, kind), &probe{TB: b}
	r := prepare(w)
	ran := 0
	handler := w.middleware(kind, p)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ }))
	response := nowhere{http.Header{}}
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		handler.ServeHTTP(response, r)
		n++
	}
	if ran != n {
		b.Fatalf("%d of %d requests were admitted", ran, n)
	}
}

func BenchmarkSessionMiddleware(b *testing.B) {
	benchmarkMiddleware(b, bySession, func(w *world) *http.Request { return withCookie(w.mint(w.subject).Token.Reveal()) })
}

func BenchmarkAccessMiddleware(b *testing.B) {
	benchmarkMiddleware(b, byAccess, func(w *world) *http.Request { return authorized("Bearer " + w.access(w.mint(w.subject).Session)) })
}

func BenchmarkStatelessMiddleware(b *testing.B) {
	benchmarkMiddleware(b, byStateless, func(w *world) *http.Request { return authorized("Bearer " + w.access(w.mint(w.subject).Session)) })
}

// benchmarkExtract runs e over r; usable is what every run must find.
func benchmarkExtract(b *testing.B, e httpmw.Extractor, r *http.Request, usable bool) {
	b.Helper()
	b.ReportAllocs()
	for b.Loop() {
		if v, present := e(r); !present || v.IsZero() == usable {
			b.Fatal("extracted something else")
		}
	}
}

func BenchmarkExtract_Bearer(b *testing.B) {
	benchmarkExtract(b, httpmw.Bearer(), authorized("Bearer "+secret(b, 400)), true)
}

func BenchmarkExtract_Cookie(b *testing.B) {
	benchmarkExtract(b, httpmw.FromCookie(newCookie(b, hostCookie)), twentyCookies(secret(b, 43)), true)
}

// Above the limit of 3000 pairs none is looked at.
func BenchmarkExtract_TooManyCookies(b *testing.B) {
	extract := httpmw.FromCookie(newCookie(b, hostCookie))
	r := request(http.MethodGet, apiHost, "Cookie", strings.Repeat("a=b; ", 200_000))
	b.ReportAllocs()
	for b.Loop() {
		if _, present := extract(r); present {
			b.Fatal("present")
		}
	}
}

func BenchmarkExtract_Oversized(b *testing.B) {
	benchmarkExtract(b, httpmw.Bearer(), authorized("Bearer "+secret(b, 1<<20)), false)
}

func benchmarkGuard(b *testing.B, build guardConstructor) {
	b.Helper()
	guard, err := build(httpmw.GuardConfig{
		Trusted: []string{trustedOrigin}, Audit: audit.Discard(),
		Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) { b.Error("refused") },
	})
	if err != nil {
		b.Fatal(err)
	}
	handler := guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r, response := request(http.MethodPost, apiHost, "Origin", trustedOrigin, "Sec-Fetch-Site", "same-site"), nowhere{http.Header{}}
	b.ReportAllocs()
	for b.Loop() {
		handler.ServeHTTP(response, r)
	}
}

func BenchmarkOriginGuard(b *testing.B)       { benchmarkGuard(b, httpmw.NewOriginGuard) }
func BenchmarkStrictOriginGuard(b *testing.B) { benchmarkGuard(b, httpmw.NewStrictOriginGuard) }

func benchmarkClientAddr(b *testing.B, c *httpmw.ClientAddr, r *http.Request) {
	b.Helper()
	b.ReportAllocs()
	for b.Loop() {
		if addr, err := c.Addr(r); err != nil || !addr.IsValid() {
			b.Fatal(err)
		}
	}
}

func BenchmarkClientAddr_Direct(b *testing.B) {
	benchmarkClientAddr(b, newClientAddr(b, httpmw.Direct()), &http.Request{RemoteAddr: "203.0.113.7:4711"})
}

func BenchmarkClientAddr_Chain(b *testing.B) {
	benchmarkClientAddr(b, newClientAddr(b, httpmw.TrustedProxies(xff, proxyNets()...)),
		&http.Request{RemoteAddr: proxyPeer, Header: http.Header{xff: {client + ", 198.51.100.9, 198.51.100.8"}}})
}

func BenchmarkCookie_Set(b *testing.B) {
	c, v, response := newCookie(b, hostCookie), keyring.NewSecret(secret(b, 43)), nowhere{http.Header{}}
	expires := base.Add(time.Hour)
	b.ReportAllocs()
	for b.Loop() {
		clear(response.header)
		if err := c.Set(response, nil, v, expires, base); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCleanPath(b *testing.B) {
	r := request(http.MethodGet, apiHost)
	r.URL.Path = "/api//V1/./users/"
	b.ReportAllocs()
	for b.Loop() {
		if httpmw.CleanPath(r) != "/api/v1/users" {
			b.Fatal("another path")
		}
	}
}
