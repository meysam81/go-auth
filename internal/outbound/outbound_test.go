package outbound_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/outbound"
)

// ownTransport is a client whose transport no other test shares: closing any
// httptest.Server closes the idle connections of http.DefaultTransport, which
// can break a request another parallel test has in flight there.
func ownTransport(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}
}

func TestClient_RefusesAnUnboundedClient(t *testing.T) {
	t.Parallel()
	for _, c := range []*http.Client{nil, {}} {
		if _, err := outbound.Client(c); err == nil {
			t.Errorf("Client(%v) = nil error, want a refusal", c)
		}
	}
}

// A redirect would carry a bearer token or an admin call to a host nobody
// configured (CWE-601), so it is answered as itself and never followed.
func TestDo_NeverFollowsARedirect(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	origin := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	t.Cleanup(origin.Close)
	c, err := outbound.Client(ownTransport(t))
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin.URL, strings.NewReader("token=t"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := outbound.Do(c, req, 1024)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != http.StatusTemporaryRedirect || hits.Load() != 0 {
		t.Fatalf("status %d, target hits %d; want 307 and 0", resp.Status, hits.Load())
	}
}

func TestDo_OverLimitKeepsStatusHeadersAndPrefix(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", "next")
		if _, err := w.Write([]byte(strings.Repeat("a", 11))); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := outbound.Client(ownTransport(t))
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	for limit, wantErr := range map[int64]bool{10: true, 11: false} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		got, err := outbound.Do(c, req, limit)
		if errors.Is(err, outbound.ErrOverLimit) != wantErr || (err != nil) != wantErr {
			t.Errorf("Do with limit %d: err = %v, want ErrOverLimit %v", limit, err, wantErr)
		}
		// What was read is there either way: the headers name the next page.
		if got.Status != http.StatusOK || got.Header.Get("Link") != "next" || int64(len(got.Body)) != limit {
			t.Errorf("Do with limit %d: status %d, Link %q, %d bytes", limit, got.Status, got.Header.Get("Link"), len(got.Body))
		}
	}
}

func TestParseURL(t *testing.T) {
	t.Parallel()
	for raw, ok := range map[string]bool{
		"http://hydra-admin:4445":        true,
		"https://auth.example.test/base": true,
		"":                               false,
		"/admin":                         false,
		"ftp://auth.example.test":        false,
		"https://u:p@auth.example.test":  false,
		"https://auth.example.test?x=1":  false,
		"https://auth.example.test#x":    false,
		"https://auth.example.test?":     false,
		"https://auth.example.test#":     false,
		"https://auth.example.test/x?":   false,
		"https://auth.example.test/x#":   false,
		"https://auth.example.test/%3F":  true,
		"https://":                       false,
		"http://:4445":                   false, // a dial of it reaches this machine
		"https://:443/":                  false,
		"https://:/":                     false,
		"https://[2001:db8::1]:443/":     true,
		"http://%C2%AD:4445":             false, // a soft hyphen, which a lookup drops
		"http://%E2%80%8B:4445":          false, // a zero width space
		"http://%EF%BB%BF:4445":          false, // a byte order mark
	} {
		if _, err := outbound.ParseURL(raw); (err == nil) != ok {
			t.Errorf("ParseURL(%q) err = %v, want ok %v", raw, err, ok)
		}
	}
}

// A transport failure keeps its cause for logs but never the URL's query,
// which may carry a login or consent challenge. The dial itself fails: the port
// of a closed server can be taken by another test's server, which then answers.
func TestDo_TransportErrorDropsTheQuery(t *testing.T) {
	t.Parallel()
	errDial := errors.New("dial refused")
	c, err := outbound.Client(&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errDial },
	}})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://hydra-admin:4445/admin?login_challenge=secret-ch", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if _, err := outbound.Do(c, req, 1024); !errors.Is(err, errDial) || strings.Contains(err.Error(), "secret-ch") {
		t.Fatalf("Do err = %v; want the dial failure without the query", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingClose struct {
	io.Reader
	err error
}

func (b failingClose) Close() error { return b.err }

// CWE-252: only a body over the limit comes beside an error. After any other
// failure, that of Close included, a caller finds no status and no body to take
// for an answer.
func TestDo_FailingClose(t *testing.T) {
	t.Parallel()
	errClose := errors.New("close failed")
	c := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"X-Answer": {"1"}},
			Body: failingClose{strings.NewReader("abc"), errClose}, Request: r,
		}, nil
	})}
	for limit, want := range map[int64]struct {
		err    error
		status int
		body   string
	}{
		3: {errClose, 0, ""},
		2: {outbound.ErrOverLimit, http.StatusOK, "ab"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://auth.example.test/x", http.NoBody)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		got, err := outbound.Do(c, req, limit)
		if !errors.Is(err, want.err) || got.Status != want.status || string(got.Body) != want.body || (got.Header != nil) != (want.status != 0) {
			t.Errorf("limit %d: %d %v %q, %v; want %d %q, %v", limit, got.Status, got.Header, got.Body, err, want.status, want.body, want.err)
		}
	}
}
