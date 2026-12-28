package httpx

import (
	"errors"
	"net/netip"
	"syscall"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// ErrBlockedAddress is in the chain of a dial refused by the address rule. It
// serves logs, tests and the choice whether to retry; its absence allows
// nothing, because a dialer reports only one of the failures of a name with
// several addresses. An error of the request body and the cause that ended its
// context do not match it, whatever they carry.
var ErrBlockedAddress = verdicts.Register(errors.New("httpx: blocked address"))

// blockedIPv4 is every IPv4 block that is not globally routable unicast, from
// the IANA special-purpose address registry.
var blockedIPv4 = prefixes(
	"0.0.0.0/8",        // this network
	"10.0.0.0/8",       // private use
	"100.64.0.0/10",    // carrier-grade NAT
	"127.0.0.0/8",      // loopback
	"169.254.0.0/16",   // link-local, instance metadata services
	"172.16.0.0/12",    // private use
	"192.0.0.0/24",     // protocol assignments
	"192.0.2.0/24",     // documentation
	"192.88.99.0/24",   // 6to4 relay anycast
	"192.168.0.0/16",   // private use
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // documentation
	"203.0.113.0/24",   // documentation
	"224.0.0.0/4",      // multicast
	"240.0.0.0/4",      // reserved, broadcast
	"168.63.129.16/32", // a cloud platform's host service on a public-range address
)

// blockedIPv6 is what globalUnicast holds that is not globally routable.
var blockedIPv6 = prefixes(
	"2001::/23",     // protocol assignments, Teredo included
	"2001:db8::/32", // documentation
	"3fff::/20",     // documentation
)

var (
	globalUnicast = netip.MustParsePrefix("2000::/3")
	nat64         = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
)

func prefixes(blocks ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(blocks))
	for _, b := range blocks {
		out = append(out, netip.MustParsePrefix(b))
	}
	return out
}

// PublicAddr reports whether a is a globally routable unicast address. IPv4 is
// judged by a deny-list and IPv6 by an allow-list, so an IPv6 block that is
// unallocated today is refused. The zero address and one with a zone are
// refused, and an IPv4-mapped address is judged as the IPv4 address it holds.
// The IPv4 address embedded in a NAT64, 6to4 or ISATAP address must be public
// as well.
func PublicAddr(a netip.Addr) bool {
	// Unmap drops the zone, so the zone is looked at first. The zero address
	// needs no check: no prefix contains it, so the allow-list refuses it.
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if a.Is4() {
		return publicIPv4(a)
	}
	b := a.As16()
	if nat64.Contains(a) {
		return publicIPv4(embedded(b[12:]))
	}
	if !globalUnicast.Contains(a) || within(blockedIPv6, a) {
		return false
	}
	if sixToFour.Contains(a) && !publicIPv4(embedded(b[2:])) {
		return false
	}
	return !isISATAP(b) || publicIPv4(embedded(b[12:]))
}

func publicIPv4(a netip.Addr) bool { return !within(blockedIPv4, a) }

func within(blocks []netip.Prefix, a netip.Addr) bool {
	for _, p := range blocks {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// isISATAP reports whether the interface identifier of b is 0:5efe or 200:5efe
// followed by an IPv4 address (RFC 5214).
func isISATAP(b [16]byte) bool {
	return (b[8] == 0 || b[8] == 2) && b[9] == 0 && b[10] == 0x5e && b[11] == 0xfe
}

// embedded returns the IPv4 address in the first four bytes of b.
func embedded(b []byte) netip.Addr {
	return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
}

// DialControl is a [net.Dialer] Control function that refuses every address
// [PublicAddr] refuses, for an application that keeps its own transport. It
// also refuses an address it cannot parse and a network other than tcp4 or
// tcp6.
//
// It holds only when all of these are true; without any one of them the check
// is passed by or vets the wrong address:
//
//   - it is the Control of a net.Dialer whose ControlContext is nil, because
//     ControlContext replaces Control;
//   - that dialer is the DialContext of the transport, whose Dial, DialTLS and
//     DialTLSContext are nil;
//   - the Proxy of the transport is nil.
//
// The scheme rule and the body cap are then the application's own.
func DialControl(network, address string, _ syscall.RawConn) error {
	a, ok := dialedAddr(network, address)
	if !ok || !PublicAddr(a) {
		return ErrBlockedAddress
	}
	return nil
}

// dialedAddr returns the address a Control hook is asked about.
func dialedAddr(network, address string) (netip.Addr, bool) {
	if network != "tcp4" && network != "tcp6" {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(address)
	return ap.Addr(), err == nil
}
