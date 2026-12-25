package httpmw_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/httpmw"
)

const xff = "X-Forwarded-For"

// The proxies of the tests; clients come from 203.0.113.0/24 and 2001:db8:99::/48.
func proxyNets() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:20::/48")}
}

const (
	proxyPeer = "198.51.100.1:4711"
	client    = "203.0.113.7"
	client6   = "2001:db8:99::7"
)

func newClientAddr(tb testing.TB, p httpmw.ProxyPolicy) *httpmw.ClientAddr {
	tb.Helper()
	c, err := httpmw.NewClientAddr(p)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// addrCase is one request: want is the client, "" for an error.
type addrCase struct {
	why   string
	peer  string
	lines []string
	want  string
}

// resolve asks c for the client of tc and requires what holds for every answer:
// a nil error comes with a plain address, and an error with none.
func resolve(tb testing.TB, c *httpmw.ClientAddr, peer string, header http.Header) (netip.Addr, error) {
	tb.Helper()
	got, err := c.Addr(&http.Request{RemoteAddr: peer, Header: header})
	if err != nil && got != (netip.Addr{}) {
		tb.Fatalf("peer %q: address %v beside the error %v", peer, got, err)
	}
	if err == nil && (!got.IsValid() || got.Is4In6() || got.Zone() != "") {
		tb.Fatalf("peer %q: %v is invalid, mapped or has a zone, beside a nil error", peer, got)
	}
	return got, err
}

func runAddrCases(t *testing.T, c *httpmw.ClientAddr, cases []addrCase) {
	t.Helper()
	for _, tc := range cases {
		if tc.peer == "" {
			tc.peer = proxyPeer
		}
		got, err := resolve(t, c, tc.peer, http.Header{xff: tc.lines})
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: %v, want an error", tc.why, got)
			}
			continue
		}
		if err != nil || got != netip.MustParseAddr(tc.want) {
			t.Errorf("%s: %v, error %v, want %s", tc.why, got, err, tc.want)
		}
	}
}

func TestNewClientAddr_Refusals(t *testing.T) {
	t.Parallel()
	nets := proxyNets()
	for why, p := range map[string]httpmw.ProxyPolicy{
		"the zero policy":        {},
		"no header":              httpmw.TrustedProxies("", nets...),
		"Forwarded":              httpmw.TrustedProxies("Forwarded", nets...),
		"forwarded":              httpmw.TrustedProxies("forwarded", nets...),
		"FORWARDED":              httpmw.TrustedProxies("FORWARDED", nets...),
		"a blank in the name":    httpmw.TrustedProxies("X Forwarded", nets...),
		"a colon in the name":    httpmw.TrustedProxies("X-Forwarded-For:", nets...),
		"no networks":            httpmw.TrustedProxies(xff),
		"no header, no networks": httpmw.TrustedProxies(""),
	} {
		refuseClientAddr(t, why, p)
	}
	if _, err := httpmw.NewClientAddr(httpmw.ProxyPolicy{}); err == nil || !strings.Contains(err.Error(), "choose Direct or TrustedProxies") {
		t.Errorf("the zero policy: error %v does not name the choice", err)
	}
	for why, bad := range map[string]netip.Prefix{
		"the zero prefix":  {},
		"too many bits":    netip.PrefixFrom(netip.MustParseAddr("198.51.100.0"), 33),
		"negative bits":    netip.PrefixFrom(netip.MustParseAddr("198.51.100.0"), -1),
		"a mapped network": netip.MustParsePrefix("::ffff:198.51.100.0/120"),
		"every IPv4":       netip.MustParsePrefix("0.0.0.0/0"),
		"every IPv6":       netip.MustParsePrefix("::/0"),
	} {
		refuseClientAddr(t, why, httpmw.TrustedProxies(xff, bad))
		refuseClientAddr(t, why+" behind a good one", httpmw.TrustedProxies(xff, nets[0], bad))
	}
	for _, n := range []string{"198.51.100.1/32", "0.0.0.0/1", "::/1", "2001:db8::1/128", "198.51.100.77/24"} {
		newClientAddr(t, httpmw.TrustedProxies(xff, netip.MustParsePrefix(n)))
	}
	for why, c := range map[string]*httpmw.ClientAddr{"nil": nil, "zero": new(httpmw.ClientAddr)} {
		if got, err := resolve(t, c, "203.0.113.7:80", nil); err == nil {
			t.Errorf("a %s ClientAddr answers %v", why, got)
		}
	}
	// The policy keeps no hold of the slice.
	p := httpmw.TrustedProxies(xff, nets...)
	nets[0] = netip.MustParsePrefix("203.0.113.0/24")
	c := newClientAddr(t, p)
	nets[1] = nets[0]
	runAddrCases(t, c, []addrCase{{"networks edited afterwards", "", []string{client}, client}})
}

func refuseClientAddr(t *testing.T, why string, p httpmw.ProxyPolicy) {
	t.Helper()
	c, err := httpmw.NewClientAddr(p)
	if err == nil || c != nil {
		t.Errorf("%s: accepted", why)
	} else if !strings.HasPrefix(err.Error(), "httpmw: ") {
		t.Errorf("%s: error %q does not name the package", why, err)
	}
}

func proxyShapes() []addrCase {
	const inner, inner2, inner6 = "198.51.100.8", "198.51.100.9", "2001:db8:20::8"
	return []addrCase{
		{"one proxy", "", []string{client}, client},
		{"one proxy that sets one address", "", []string{client6}, client6},
		{"a chain of two", "", []string{client + ", " + inner}, client},
		{"a chain of three", "", []string{client + ", " + inner2 + ", " + inner}, client},
		{"a chain of three, a line each", "", []string{client, inner2, inner}, client},
		{"an untrusted hop in the middle", "", []string{client + ", 203.0.113.200, " + inner}, "203.0.113.200"},
		{"every hop trusted", "", []string{inner2 + ", " + inner}, inner2},
		{"one hop, trusted", "", []string{inner}, inner},
		{"a proxy that appends to a forged list", "", []string{"192.0.2.66, " + inner + ", " + client}, client},
		{"IPv6 proxies", "[2001:db8:20::1]:4711", []string{client6 + ", " + inner6}, client6},
		{"a mixed chain, IPv4 peer", "", []string{client6 + ", " + inner6 + ", " + inner}, client6},
		{"a mixed chain, IPv6 peer", "[2001:db8:20::1]:4711", []string{client + "," + inner + "," + inner6}, client},
		{"the first address of the network", "198.51.100.0:1", []string{client}, client},
		{"the last address of the network", "198.51.100.255:1", []string{client}, client},
		{"no proxy", "203.0.113.7:1", nil, client},
		{"no proxy, IPv6", "[2001:db8:99::7]:1", nil, client6},
	}
}

func TestClientAddr_ProxyShapes(t *testing.T) {
	t.Parallel()
	for _, name := range []string{xff, "x-forwarded-for", "X-FORWARDED-FOR"} {
		runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(name, proxyNets()...)), proxyShapes())
	}
	// Another header, set by a proxy that knows its client.
	c := newClientAddr(t, httpmw.TrustedProxies("x-client-ip", proxyNets()...))
	got, err := resolve(t, c, proxyPeer, http.Header{"X-Client-Ip": {client}, xff: {"192.0.2.66"}})
	if err != nil || got != netip.MustParseAddr(client) {
		t.Errorf("a header of one address: %v, error %v, want %s", got, err, client)
	}
}

func forgedEntries() []addrCase {
	forged := map[string]string{
		"a trusted address":     "198.51.100.8",
		"another client":        "192.0.2.66",
		"garbage":               "garbage",
		"an unclosed bracket":   "[2001:db8::1",
		"an element of 1 MiB":   strings.Repeat("9", 1<<20),
		"10000 addresses":       strings.TrimSuffix(strings.Repeat("192.0.2.66,", 10_000), ","),
		"an empty element":      "",
		"many empty elements":   ",,,,",
		"a quote":               `"`,
		"a trusted zone":        "fe80::1%" + strings.Repeat("z", 1000),
		"a list with a newline": "192.0.2.66\n198.51.100.8",
	}
	cases := make([]addrCase, 0, 3*len(forged))
	for why, f := range forged {
		cases = append(cases,
			addrCase{why + " in the same line", "", []string{f + "," + client}, client},
			addrCase{why + " in a line of its own", "", []string{f, client}, client},
			addrCase{why + " left of a chain", "", []string{f + ", " + client + ", 198.51.100.8"}, client},
		)
	}
	return cases
}

// A spoofed forwarded header (CWE-348): what lies left of the first address
// outside the trusted networks is the client's own claim.
func TestClientAddr_ForgedLeftEntries(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), forgedEntries())
}

func TestClientAddr_DirectIgnoresHeaders(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.Direct())
	header := http.Header{xff: {"192.0.2.66"}, "X-Real-Ip": {"192.0.2.66"}, "Forwarded": {"for=192.0.2.66"}, "True-Client-Ip": {"192.0.2.66"}, "": {"192.0.2.66"}}
	for peer, want := range map[string]string{"203.0.113.7:1": client, proxyPeer: "198.51.100.1", "[2001:db8:99::7]:1": client6, "[::ffff:203.0.113.7]:1": client} {
		if got, err := resolve(t, c, peer, header); err != nil || got != netip.MustParseAddr(want) {
			t.Errorf("peer %s: %v, error %v, want the peer", peer, got, err)
		}
	}
}

func untrustedPeers() []addrCase {
	lines := []string{"192.0.2.66", "garbage"}
	return []addrCase{
		{"a client", "203.0.113.7:1", lines, client},
		{"one below the network", "198.51.99.255:1", lines, "198.51.99.255"},
		{"one above the network", "198.51.101.0:1", lines, "198.51.101.0"},
		{"one below the IPv6 network", "[2001:db8:1f:ffff:ffff:ffff:ffff:ffff]:1", lines, "2001:db8:1f:ffff:ffff:ffff:ffff:ffff"},
		{"one above the IPv6 network", "[2001:db8:21::]:1", lines, "2001:db8:21::"},
	}
}

func TestClientAddr_UntrustedPeer(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), untrustedPeers())
}

func mappedCases() []addrCase {
	return []addrCase{
		{"a mapped peer inside", "[::ffff:198.51.100.1]:1", []string{client}, client},
		{"a mapped peer inside, hexadecimal", "[::ffff:c633:6401]:1", []string{client}, client},
		{"a mapped peer outside", "[::ffff:203.0.113.7]:1", []string{"192.0.2.66"}, client},
		{"a mapped client", "", []string{"::ffff:203.0.113.7"}, client},
		{"a mapped client, hexadecimal", "", []string{"::ffff:cb00:7107"}, client},
		{"a mapped client, upper case", "", []string{"[::FFFF:203.0.113.7]:80"}, client},
		{"a mapped hop", "", []string{client + ", ::ffff:198.51.100.8"}, client},
		{"a zoned peer inside", "[2001:db8:20::1%eth0]:1", []string{client}, client},
		{"a zoned peer outside", "[2001:db8:99::7%eth0]:1", []string{"192.0.2.66"}, client6},
		{"a zoned hop", "", []string{client + ", 2001:db8:20::8%eth0"}, client},
		{"a zoned client", "", []string{client6 + "%eth0"}, client6},
	}
}

func TestClientAddr_MappedPeer(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), mappedCases())
}

func elementForms() []addrCase {
	good := map[string]string{
		client: client, client + ":0": client, client + ":1": client, client + ":65535": client,
		client6: client6, "[" + client6 + "]": client6, "[" + client6 + "]:0": client6, "[" + client6 + "]:1": client6, "[" + client6 + "]:65535": client6,
		client6 + "%eth0": client6, "[" + client6 + "%eth0]": client6, "[" + client6 + "%eth0]:80": client6,
		"2001:DB8:99::7": client6, "2001:db8:99:0:0:0:0:7": client6, "0.0.0.0": "0.0.0.0", "::": "::",
		" \t" + client + "\t ": client,
	}
	cases := make([]addrCase, 0, 100)
	for element, want := range good {
		cases = append(cases, addrCase{"element " + element, "", []string{element}, want})
	}
	for _, element := range badElements() {
		cases = append(cases,
			addrCase{"element " + element, "", []string{element}, ""},
			addrCase{"element " + element + " behind a client", "", []string{client + "," + element}, ""},
			addrCase{"element " + element + " before a trusted hop", "", []string{element + ", 198.51.100.8"}, ""},
		)
	}
	return cases
}

func badElements() []string {
	return []string{
		"1.2.3.4:", ":80", ":", "1.2.3.4:65536", "1.2.3.4:+80", "1.2.3.4:-1", "1.2.3.4:x", "1.2.3.4:80:80", "1.2.3.4 :80", "[1.2.3.4]", "[1.2.3.4]:80",
		"[::1", "::1]", "[::1]80", "[::1]:", "[::1]:65536", "[::1]:x", "[::1]]", "[[::1]]", "[]", "[]:80", "[", "]", "[::1] :80", "[ ::1]",
		"01.2.3.4", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.4/24", "0x7f.0.0.1", "2130706433", "1.2.3.4%e", "::1%", "[::1%]", "::1%]", "::1%[", "[::1%a]b]", "[::1%a[b]:80", "[2001:db8:99::7%eth0]:%eth0]:80", "[::1%]:80", "1::2::3", "::g", "12345::",
		"unknown", "_hidden", "localhost", "null", "-", "for=1.2.3.4", `"1.2.3.4"`, "1.2.3.4 5", "1.2.3.4 1.2.3.5", "1.2.3.4;x", "\uff11.2.3.4", "%31.2.3.4", "1.2.3.4\x00", "\x00", "1.2.3.4\r",
	}
}

func TestClientAddr_PortsAndBrackets(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), elementForms())
}

func elementLengths() []addrCase {
	zone := func(form string, n int) string {
		return strings.Replace(form, "Z", strings.Repeat("z", n-len(form)+1), 1)
	}
	return []addrCase{
		{"128 bytes", "", []string{zone(client6+"%Z", 128)}, client6},
		{"129 bytes", "", []string{zone(client6+"%Z", 129)}, ""},
		{"128 bytes in brackets with a port", "", []string{zone("["+client6+"%Z]:80", 128)}, client6},
		{"129 bytes in brackets with a port", "", []string{zone("["+client6+"%Z]:80", 129)}, ""},
		{"129 bytes with the blanks around them", "", []string{" " + zone(client6+"%Z", 128)}, client6},
	}
}

func TestClientAddr_ElementLength(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), elementLengths())
}

func emptyElements() []addrCase {
	return []addrCase{
		{"a leading comma", "", []string{"," + client}, client},
		{"a trailing comma", "", []string{client + ","}, client},
		{"doubled commas", "", []string{client + ",,198.51.100.8"}, client},
		{"blank elements", "", []string{client + ", ,\t, \t ,198.51.100.8, "}, client},
		{"only trusted among them", "", []string{",198.51.100.9,,198.51.100.8,"}, "198.51.100.9"},
	}
}

func TestClientAddr_EmptyElements(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	runAddrCases(t, c, emptyElements())
	runAddrCases(t, c, missingHeaders())
}

func splitLists() []addrCase {
	list := []string{"garbage", "192.0.2.66", client, "198.51.100.9", "198.51.100.8"}
	return []addrCase{
		{"one line", "", []string{strings.Join(list, ", ")}, client},
		{"a line each", "", list, client},
		{"mixed", "", []string{strings.Join(list[:3], ","), strings.Join(list[3:], " , ")}, client},
		{"mixed otherwise", "", []string{list[0], strings.Join(list[1:4], ","), list[4]}, client},
		{"empty lines between", "", []string{"", list[0], "", list[1], ",", list[2], " ", list[3], "", list[4], ""}, client},
		{"trusted lines only", "", []string{list[3], list[4]}, "198.51.100.9"},
	}
}

func TestClientAddr_LinesJoinInOrder(t *testing.T) {
	t.Parallel()
	runAddrCases(t, newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), splitLists())
}

func missingHeaders() []addrCase {
	return []addrCase{
		{"no header", "", nil, ""},
		{"no line", "", []string{}, ""},
		{"an empty header", "", []string{""}, ""},
		{"a blank header", "", []string{" \t"}, ""},
		{"only commas", "", []string{",,,"}, ""},
		{"commas and blanks", "", []string{" , \t, ", "", ","}, ""},
	}
}

func TestClientAddr_TrustedPeerWithoutHeader(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	runAddrCases(t, c, missingHeaders())
	if got, err := resolve(t, c, proxyPeer, http.Header{"X-Real-Ip": {client}, "Forwarded": {"for=" + client}}); err == nil {
		t.Errorf("only headers the policy does not name: %v, want an error", got)
	}
}

func badPeers() []string {
	return []string{
		"", "@", "/run/x.sock", "198.51.100.1", "203.0.113.7", "2001:db8::1", "[2001:db8::1]", "198.51.100.1:", "198.51.100.1:65536", "198.51.100.1:x", ":80",
		"localhost:80", "[198.51.100.1]:80", "198.51.100.1, 203.0.113.7:80", "[::1", "pipe", " 198.51.100.1:80",
	}
}

// A peer without an IP address, such as one on a Unix socket, has no client
// address under any policy.
func TestClientAddr_UnixPeer(t *testing.T) {
	t.Parallel()
	policies := map[string]*httpmw.ClientAddr{
		"direct":  newClientAddr(t, httpmw.Direct()),
		"trusted": newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)),
	}
	for name, c := range policies {
		for _, peer := range badPeers() {
			if got, err := resolve(t, c, peer, http.Header{xff: {client}}); err == nil {
				t.Errorf("%s: peer %q: %v, want an error", name, peer, got)
			}
		}
	}

	socket := filepath.Join(shortDir(t), "s")
	listener, err := new(net.ListenConfig).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, c := range policies {
			if got, refusal := c.Addr(r); refusal == nil {
				t.Errorf("%s: a peer on a Unix socket, RemoteAddr %q: %v, want an error", name, r.RemoteAddr, got)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	err = server.Listener.Close()
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Start()
	defer server.Close()
	conn, err := new(net.Dialer).DialContext(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	answer := roundTrip(t, conn, "GET / HTTP/1.1\r\nHost: x\r\n"+xff+": "+client+"\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(answer, "HTTP/1.1 204 ") {
		t.Errorf("the server answered %q, want 204", answer)
	}
}

// shortDir returns a directory for a socket: the path of t.TempDir can be longer
// than a socket allows.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if gone := os.RemoveAll(dir); gone != nil {
			t.Error(gone)
		}
	})
	return dir
}

// allAddrCases is every row of this file.
func allAddrCases() []addrCase {
	var all []addrCase
	for _, rows := range [][]addrCase{
		proxyShapes(), forgedEntries(), untrustedPeers(), mappedCases(), elementForms(), elementLengths(), emptyElements(), splitLists(), missingHeaders(),
	} {
		all = append(all, rows...)
	}
	for _, peer := range badPeers() {
		if peer != "" {
			all = append(all, addrCase{"peer " + peer, peer, []string{client}, ""})
		}
	}
	return all
}

func TestClientAddr_NeverEmpty(t *testing.T) {
	t.Parallel()
	trusted, direct := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...)), newClientAddr(t, httpmw.Direct())
	runAddrCases(t, trusted, allAddrCases())
	for _, tc := range allAddrCases() {
		// resolve fails the test on an empty, mapped or zoned answer.
		if _, err := resolve(t, direct, tc.peer, http.Header{xff: tc.lines}); err == nil && tc.peer == "" {
			t.Errorf("%s: an answer without a peer", tc.why)
		}
	}
}

func TestClientAddr_ErrorsHoldNoHeaderValue(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	elements := append(badElements(), "marker"+strings.Repeat("9", 1<<20))
	for _, element := range elements {
		_, err := resolve(t, c, proxyPeer, http.Header{xff: {element}})
		if err == nil {
			t.Fatalf("element %.40q: no error", element)
		}
		// Shorter ones are punctuation any sentence holds.
		if text := err.Error(); len(element) > 3 && strings.Contains(text, element) || len(text) > 200 {
			t.Errorf("element %.40q: the error %.200q holds it, or is long", element, text)
		}
	}
	for _, peer := range badPeers() {
		_, err := resolve(t, c, peer, nil)
		if err == nil {
			t.Fatalf("peer %q: no error", peer)
		}
		if text := err.Error(); len(peer) > 3 && strings.Contains(text, peer) || len(text) > 200 {
			t.Errorf("peer %q: the error %q holds it, or is long", peer, text)
		}
	}
}

// A proxy that writes ip:port must not cost an allocation for each element: the
// bare form is not tried first on a string it cannot be.
func TestClientAddr_PortFormsAllocateNothing(t *testing.T) { //nolint:paralleltest // AllocsPerRun
	c := newClientAddr(t, httpmw.TrustedProxies(xff, netip.MustParsePrefix("198.51.100.0/24")))
	for _, element := range []string{"203.0.113.7", "203.0.113.7:4711", "2001:db8::7", "[2001:db8::7]:4711", "[2001:db8::7]"} {
		r := &http.Request{RemoteAddr: proxyPeer, Header: http.Header{xff: {element}}}
		var err error
		if n := testing.AllocsPerRun(100, func() { _, err = c.Addr(r) }); n != 0 || err != nil {
			t.Errorf("%q: %v allocations, want none, error %v", element, n, err)
		}
	}
}
