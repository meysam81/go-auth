package httpmw_test

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/meysam81/go-auth/v2/httpmw"
)

// The brackets of a forwarded IPv6 element hold the address and nothing else,
// and an element of one stray character is no empty element: it is not skipped.
func TestClientAddr_EveryByteInsideBracketsAndAloneInTheList(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	addr := netip.MustParseAddr(client6)
	answers := func(line string) bool {
		got, err := resolve(t, c, proxyPeer, http.Header{xff: {line}})
		return err == nil && got == addr
	}
	for _, s := range strays() {
		for _, line := range []string{"[" + s + client6 + "]", "[" + client6 + s + "]"} {
			if answers(line) {
				t.Errorf("%q answers %v", line, addr)
			}
		}
		want := s == "," || among(s, httpBlanks)
		if got := answers(client6 + "," + s); got != want {
			t.Errorf("%q answers %v: %v, want %v", client6+","+s, addr, got, want)
		}
	}
}
