package httpx_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
)

func BenchmarkPublicAddr(b *testing.B) {
	for name, text := range map[string]string{
		"IPv4": "8.8.8.8", "IPv6": "2606:4700:4700::1111", "ISATAP": "2606:4700::5efe:8.8.8.8",
	} {
		a := netip.MustParseAddr(text)
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !httpx.PublicAddr(a) {
					b.Fatal("refused")
				}
			}
		})
	}
}

func BenchmarkDialControl(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if err := httpx.DialControl("tcp4", "8.8.8.8:443", nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseHTTPSURL(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := httpx.ParseHTTPSURL("https://idp.example.com:8443/oauth2/token?tenant=1"); err != nil {
			b.Fatal(err)
		}
	}
}

// benchmarkExchange reads a 1 KiB answer over a reused connection.
func benchmarkExchange(b *testing.B, viaHTTP bool) {
	b.Helper()
	body := bytes.Repeat([]byte("a"), 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(body); err != nil {
			b.Error(err)
		}
	}))
	defer srv.Close()
	c, err := httpx.NewPinned(httpx.PinnedConfig{
		Config:  httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20},
		Address: strings.TrimPrefix(srv.URL, "http://"),
	})
	if err != nil {
		b.Fatal(err)
	}
	send := c.Do
	if viaHTTP {
		send = c.HTTP().Do
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		resp, err := send(req)
		if err != nil {
			b.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != int64(len(body)) {
			b.Fatal(n, err)
		}
		if err := resp.Body.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDo(b *testing.B) { benchmarkExchange(b, false) }

func BenchmarkHTTP(b *testing.B) { benchmarkExchange(b, true) }
