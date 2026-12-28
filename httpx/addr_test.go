package httpx_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpx"
)

// CWE-918: every block that is not public, on both sides of each boundary, and
// every form that hides an IPv4 address in an IPv6 one.
func TestPublicAddr_Table(t *testing.T) {
	t.Parallel()

	type block struct {
		first, last string
		// before and after are the neighbors outside; an empty one lies in
		// another refused block or outside the address space.
		before, after string
	}
	check := func(t *testing.T, addr string, want bool) {
		t.Helper()
		if got := httpx.PublicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("PublicAddr(%s) = %t, want %t", addr, got, want)
		}
	}

	ipv4 := map[string]block{
		"0.0.0.0/8":        {"0.0.0.0", "0.255.255.255", "", "1.0.0.0"},
		"10.0.0.0/8":       {"10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0"},
		"100.64.0.0/10":    {"100.64.0.0", "100.127.255.255", "100.63.255.255", "100.128.0.0"},
		"127.0.0.0/8":      {"127.0.0.0", "127.255.255.255", "126.255.255.255", "128.0.0.0"},
		"169.254.0.0/16":   {"169.254.0.0", "169.254.255.255", "169.253.255.255", "169.255.0.0"},
		"172.16.0.0/12":    {"172.16.0.0", "172.31.255.255", "172.15.255.255", "172.32.0.0"},
		"192.0.0.0/24":     {"192.0.0.0", "192.0.0.255", "191.255.255.255", "192.0.1.0"},
		"192.0.2.0/24":     {"192.0.2.0", "192.0.2.255", "192.0.1.255", "192.0.3.0"},
		"192.88.99.0/24":   {"192.88.99.0", "192.88.99.255", "192.88.98.255", "192.88.100.0"},
		"192.168.0.0/16":   {"192.168.0.0", "192.168.255.255", "192.167.255.255", "192.169.0.0"},
		"198.18.0.0/15":    {"198.18.0.0", "198.19.255.255", "198.17.255.255", "198.20.0.0"},
		"198.51.100.0/24":  {"198.51.100.0", "198.51.100.255", "198.51.99.255", "198.51.101.0"},
		"203.0.113.0/24":   {"203.0.113.0", "203.0.113.255", "203.0.112.255", "203.0.114.0"},
		"224.0.0.0/4":      {"224.0.0.0", "239.255.255.255", "223.255.255.255", ""},
		"240.0.0.0/4":      {"240.0.0.0", "255.255.255.255", "", ""},
		"168.63.129.16/32": {"168.63.129.16", "168.63.129.16", "168.63.129.15", "168.63.129.17"},
	}
	for name, b := range ipv4 {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, prefix := range []string{"", "::ffff:"} {
				check(t, prefix+b.first, false)
				check(t, prefix+b.last, false)
				for _, outside := range []string{b.before, b.after} {
					if outside != "" {
						check(t, prefix+outside, true)
					}
				}
			}
		})
	}

	ipv6 := map[string]block{
		"2001::/23": {
			"2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
			"2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::",
		},
		"2001:db8::/32": {
			"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
			"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::",
		},
		"3fff::/20": {
			"3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
			"3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::",
		},
	}
	for name, b := range ipv6 {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check(t, b.first, false)
			check(t, b.last, false)
			check(t, b.before, true)
			check(t, b.after, true)
		})
	}

	forms := []struct {
		name    string
		refused []string
		public  []string
	}{
		{"ordinary IPv4", nil, []string{"1.1.1.1", "8.8.8.8"}},
		{"outside the global unicast space", []string{
			"::", "::1", "100::1", "1fff:ffff::1", "4000::1", "5f00::1",
			"fc00::1", "fd00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
			"64:ff9b:1::808:808",
		}, []string{
			"2000::1", "2001:200::1", "2001:4860:4860::8888", "2606:4700:4700::1111",
			"3ffe::1", "3fff:1000::1",
		}},
		{"IPv4-compatible", []string{"::7f00:1", "::808:808"}, nil},
		{"IPv4-translated", []string{"::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8"}, nil},
		{"Teredo", []string{"2001:0:808:808::1"}, nil},
		{"NAT64", []string{
			"64:ff9b::127.0.0.1", "64:ff9b::10.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b::168.63.129.16",
			"64:ff9b::1:808:808", // one bit past the /96
		}, []string{"64:ff9b::8.8.8.8"}},
		{"6to4", []string{
			"2002:7f00:1::1", "2002:a00:1::1", "2002:a9fe:a9fe::1",
		}, []string{"2002:808:808::1"}},
		{"ISATAP", []string{
			"2606:4700::5efe:10.0.0.1", "2606:4700::200:5efe:10.0.0.1",
			"2606:4700::5efe:169.254.169.254", "2606:4700::200:5efe:127.0.0.1",
			// The embedded address never replaces the check of the IPv6 address.
			"fd00::5efe:808:808", "fe80::5efe:808:808", "fd00::200:5efe:808:808",
		}, []string{
			"2606:4700::5efe:8.8.8.8", "2606:4700::200:5efe:8.8.8.8",
			// Not an ISATAP identifier, so its last bits are no address.
			"2606:4700::100:5efe:10.0.0.1", "2606:4700::1:5efe:10.0.0.1",
			"2606:4700::5eff:10.0.0.1", "2606:4700::5ffe:10.0.0.1",
		}},
		{"6to4 with ISATAP", []string{
			"2002:808:808::5efe:10.0.0.1", "2002:a00:1::5efe:8.8.8.8", "2002:a00:1::5efe:10.0.0.1",
		}, []string{"2002:808:808::5efe:8.8.8.8"}},
		{"zoned", []string{"fe80::1%eth0", "2606:4700:4700::1111%eth0", "::ffff:8.8.8.8%eth0"}, nil},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			for _, a := range f.refused {
				check(t, a, false)
			}
			for _, a := range f.public {
				check(t, a, true)
			}
		})
	}

	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		if httpx.PublicAddr(netip.Addr{}) {
			t.Error("the zero address is public")
		}
	})
}

func TestDialControl_Refusals(t *testing.T) {
	t.Parallel()
	const public4, public6 = "8.8.8.8:443", "[2606:4700:4700::1111]:443"
	refused := []struct{ network, address string }{
		{"tcp", public4},
		{"udp4", public4},
		{"udp6", public6},
		{"ip4", "8.8.8.8"},
		{"unix", public4},
		{"", public4},
		{"tcp4", ""},
		{"tcp4", "8.8.8.8"},
		{"tcp4", "8.8.8.8:http"},
		{"tcp4", "example.test:443"},
		{"tcp6", "[2606:4700:4700::1111%eth0]:443"},
		{"tcp4", "10.0.0.1:443"},
		{"tcp6", "[fd00::1]:443"},
	}
	for _, r := range refused {
		t.Run(r.network+" "+r.address, func(t *testing.T) {
			t.Parallel()
			if err := httpx.DialControl(r.network, r.address, nil); !errors.Is(err, httpx.ErrBlockedAddress) {
				t.Errorf("DialControl = %v, want ErrBlockedAddress", err)
			}
		})
	}
	for _, r := range []struct{ network, address string }{{"tcp4", public4}, {"tcp6", public6}} {
		if err := httpx.DialControl(r.network, r.address, nil); err != nil {
			t.Errorf("DialControl(%s, %s) = %v, want nil", r.network, r.address, err)
		}
	}
}

// CWE-918: the wiring the documentation of DialControl describes, against a
// server that listens and that the transport trusts.
func TestDialControl_InAnApplicationTransport(t *testing.T) {
	t.Parallel()
	for _, checked := range []bool{true, false} {
		t.Run(fmt.Sprintf("checked=%t", checked), func(t *testing.T) {
			t.Parallel()
			var accepted atomic.Int32
			srv := httptest.NewUnstartedServer(http.NotFoundHandler())
			srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					accepted.Add(1)
				}
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			trusting, ok := srv.Client().Transport.(*http.Transport)
			if !ok {
				t.Fatal("the test server's client has another transport")
			}
			d := &net.Dialer{Timeout: 5 * time.Second}
			if checked {
				d.Control = httpx.DialControl
			}
			client := &http.Client{
				Timeout:   10 * time.Second,
				Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: trusting.TLSClientConfig.Clone()},
			}
			t.Cleanup(client.CloseIdleConnections)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if !checked {
				if err != nil {
					t.Fatalf("without the check the server is not reached: %v", err)
				}
				if closeErr := resp.Body.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				return
			}
			if err == nil {
				t.Fatal(errors.Join(errors.New("the server was reached"), resp.Body.Close()))
			}
			var ue *url.Error
			var oe *net.OpError
			if !errors.Is(err, httpx.ErrBlockedAddress) || !errors.As(err, &ue) || !errors.As(err, &oe) {
				t.Errorf("error %v, want ErrBlockedAddress through *url.Error and *net.OpError", err)
			}
			if n := accepted.Load(); n != 0 {
				t.Errorf("the server accepted %d connections", n)
			}
		})
	}
}
