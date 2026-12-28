package httpx

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNew_RefusesBadConfig(t *testing.T) {
	t.Parallel()
	good := testConfig()
	rows := []struct {
		name, field string
		cfg         Config
	}{
		{"timeout below zero", "Timeout", Config{Timeout: -1, MaxResponseBytes: good.MaxResponseBytes}},
		{"timeout zero", "Timeout", Config{MaxResponseBytes: good.MaxResponseBytes}},
		{"timeout over 60s", "Timeout", Config{Timeout: 60*time.Second + 1, MaxResponseBytes: good.MaxResponseBytes}},
		{"cap below zero", "MaxResponseBytes", Config{Timeout: good.Timeout, MaxResponseBytes: -1}},
		{"cap zero", "MaxResponseBytes", Config{Timeout: good.Timeout}},
		{"cap over 32 MiB", "MaxResponseBytes", Config{Timeout: good.Timeout, MaxResponseBytes: 32<<20 + 1}},
	}
	refused := func(t *testing.T, c *Client, err error, field string) {
		t.Helper()
		if c != nil || err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("got %v, %v; want nil and an error that names %s", c, err, field)
		}
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			c, err := New(r.cfg)
			refused(t, c, err, r.field)
			c, err = NewPinned(PinnedConfig{Config: r.cfg, Address: "host:443"})
			refused(t, c, err, r.field)
		})
	}
	for _, address := range []string{
		"", "host", ":443", "host:", "host:0", "host:65536", "host:-1", "host:+443", "host:https",
		"::1:443", "[::1]", "[]:443", "https://host:443", "host:443/path", "bücher.example:443", "host\x80:443",
	} {
		t.Run("address "+address, func(t *testing.T) {
			t.Parallel()
			c, err := NewPinned(PinnedConfig{Config: good, Address: address})
			refused(t, c, err, "Address")
		})
	}
}

func TestNew_AcceptsEveryBoundary(t *testing.T) {
	t.Parallel()
	for _, cfg := range []Config{
		{Timeout: 1, MaxResponseBytes: 1},
		{Timeout: 60 * time.Second, MaxResponseBytes: 32 << 20},
	} {
		if c, err := New(cfg); err != nil || c == nil {
			t.Errorf("New(%+v) = %v, %v", cfg, c, err)
		}
		for _, address := range []string{"host:1", "host:65535", "[::1]:443", "127.0.0.1:443", "\x7f:443"} {
			if c, err := NewPinned(PinnedConfig{Config: cfg, Address: address}); err != nil || c == nil {
				t.Errorf("NewPinned(%+v, %q) = %v, %v", cfg, address, c, err)
			}
		}
	}
}

func TestClient_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	s := serve(http.NotFoundHandler())(t, false)
	for name, c := range map[string]*Client{"nil": nil, "zero": {}, "zero round tripper": {rt: &roundTripper{}}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := c.HTTP()
			if h == nil || h.Transport == nil {
				t.Fatal("HTTP returned a client on the default transport")
			}
			for way, send := range ways(c) {
				for _, u := range []string{s.url, "https://" + s.addr} {
					body := newBody("x")
					if _, err := fetch(send, request(t, http.MethodPost, u, body)); !errors.Is(err, errZeroClient) {
						t.Errorf("%s %s: error %v", way, u, err)
					}
					if n := body.closes.Load(); n != 1 {
						t.Errorf("%s %s: the request body was closed %d times", way, u, n)
					}
				}
			}
		})
	}
	t.Run("nothing to send", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]*Client{
			"nil": nil, "zero": {},
			"public": mustPublic(t, testConfig(), seams{}),
			"pinned": mustPinned(t, testConfig(), s.addr, seams{}),
		} {
			if _, err := fetch(c.Do, nil); !errors.Is(err, errNoRequest) {
				t.Errorf("%s: Do(nil) = %v", name, err)
			}
			body := newBody("x")
			if _, err := fetch(c.Do, &http.Request{Body: body}); !errors.Is(err, errNoURL) {
				t.Errorf("%s: Do without a URL = %v", name, err)
			}
			if n := body.closes.Load(); n != 1 {
				t.Errorf("%s: the request body was closed %d times", name, n)
			}
			if _, err := fetch(c.HTTP().Transport.RoundTrip, &http.Request{}); err == nil {
				t.Errorf("%s: a round trip without a URL passed", name)
			}
		}
	})
	t.Cleanup(func() {
		if n := s.accepted.Load(); n != 0 {
			t.Errorf("the server accepted %d connections", n)
		}
	})
}
