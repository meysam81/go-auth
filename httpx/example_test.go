package httpx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
)

// A URL that a user or a tenant gave goes through New. The rule is applied to
// the address the client connects to, so a name that resolves to a private
// address is refused as well.
func ExampleNew() {
	client, err := httpx.New(httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20})
	if err != nil {
		fmt.Println(err)
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1/keys", http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("refused:", errors.Is(err, httpx.ErrBlockedAddress))
		return
	}
	fmt.Println(resp.Status, resp.Body.Close())
	// Output: refused: true
}

// A server inside the application's network gets a client of its own.
func ExampleNewPinned() {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "the keys") //nolint:errcheck // an example server
	}))
	defer idp.Close()

	client, err := httpx.NewPinned(httpx.PinnedConfig{
		Config:  httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20},
		Address: strings.TrimPrefix(idp.URL, "http://"), // from the configuration, such as "idp.internal:443"
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, idp.URL+"/keys", http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println(err)
		return
	}
	body, err := io.ReadAll(resp.Body) // in memory already
	fmt.Println(resp.StatusCode, string(body), errors.Join(err, resp.Body.Close()))
	// Output: 200 the keys <nil>
}

// countingTransport counts the requests that pass through it.
type countingTransport struct {
	next     http.RoundTripper
	requests int
}

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.requests++
	return t.next.RoundTrip(req)
}

// The transport of the client from HTTP may be wrapped; every rule still
// applies below the wrapper.
func ExampleClient_HTTP() {
	client, err := httpx.New(httpx.Config{Timeout: 10 * time.Second, MaxResponseBytes: 1 << 20})
	if err != nil {
		fmt.Println(err)
		return
	}
	h := client.HTTP()
	counter := &countingTransport{next: h.Transport}
	h.Transport = counter

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1/", http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := h.Do(req)
	if err != nil {
		fmt.Println(counter.requests, "request, refused:", errors.Is(err, httpx.ErrBlockedAddress))
		return
	}
	fmt.Println(resp.Status, resp.Body.Close())
	// Output: 1 request, refused: true
}

// An application with a transport of its own needs all of this. Leave
// ControlContext, Dial, DialTLS, DialTLSContext and Proxy nil, and bring your
// own scheme rule, redirect rule and body cap.
func ExampleDialControl() {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: httpx.DialControl}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://169.254.169.254/", http.NoBody)
	if err != nil {
		fmt.Println(err)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("refused:", errors.Is(err, httpx.ErrBlockedAddress))
		return
	}
	fmt.Println(resp.Status, resp.Body.Close())
	// Output: refused: true
}

func ExampleParseHTTPSURL() {
	u, err := httpx.ParseHTTPSURL("https://hooks.example.com/in?id=7")
	fmt.Println(u.Host, err)

	_, err = httpx.ParseHTTPSURL("http://hooks.example.com/in")
	fmt.Println(err)
	// Output:
	// hooks.example.com <nil>
	// httpx: not an absolute https URL with a host, a valid port if any, no user info, no empty query and no fragment
}
