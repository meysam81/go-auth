package httpmw_test

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/meysam81/go-auth/v2/httpmw"
)

// A stray that is no character of any address form gives the address nowhere
// inside an element: at its edges only the blanks and the comma of the list do.
// Inside means every position, the port and the insides of the brackets included.
func TestClientAddr_EveryByteAtEveryPosition(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	for _, form := range []struct{ element, addr string }{
		{"203.0.113.7", client},
		{"203.0.113.7:4711", client},
		{"2001:db8:99::7", client6},
		{"[2001:db8:99::7]", client6},
		{"[2001:db8:99::7]:4711", client6},
	} {
		element, addr := form.element, netip.MustParseAddr(form.addr)
		for _, s := range strays() {
			if among(s, alphanumeric+":.%") {
				continue
			}
			for i := range len(element) + 1 {
				line := element[:i] + s + element[i:]
				got, err := resolve(t, c, proxyPeer, http.Header{xff: {line}})
				// A comma leaves the right part to be read: none of these is an address.
				want := (i == 0 || i == len(element)) && (s == "," || among(s, httpBlanks))
				if (err == nil && got == addr) != want {
					t.Errorf("%q answers %v: %v, want %v", line, addr, got, want)
				}
			}
		}
	}
}

// No character of no address form stands anywhere in a peer: net/http writes it,
// and it is read as written.
func TestClientAddr_EveryByteAtEveryPositionOfThePeer(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.Direct())
	for _, form := range []struct{ peer, addr string }{
		{"203.0.113.7:65535", client},
		{"[2001:db8:99::7]:65535", client6},
	} {
		peer, addr := form.peer, netip.MustParseAddr(form.addr)
		for _, s := range strays() {
			if among(s, alphanumeric+":.%") {
				continue
			}
			for i := range len(peer) + 1 {
				stray := peer[:i] + s + peer[i:]
				if got, err := resolve(t, c, stray, nil); err == nil && got == addr {
					t.Errorf("peer %q: %v, the address of another spelling", stray, got)
				}
			}
		}
	}
}

// The default ports are spelled out neither in the Host nor in the Origin, and
// one that is does not equal one that is not.
func TestOriginGuard_DefaultPortIsAnotherHost(t *testing.T) {
	t.Parallel()
	for _, port := range []string{":80", ":443"} {
		for _, scheme := range []string{"https://", "http://"} {
			for host, origin := range map[string]string{"ab" + port: scheme + "ab", "ab": scheme + "ab" + port} {
				if got := judge(t, httpmw.NewOriginGuard, []string{trustedOrigin}, request(http.MethodPost, host, "Origin", origin)); got.passed {
					t.Errorf("Host %q, Origin %q: passed", host, origin)
				}
			}
		}
	}
}
