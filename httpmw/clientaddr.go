package httpmw

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// ProxyPolicy says whom to believe about the client address. The zero value is refused.
type ProxyPolicy struct {
	kind   policyKind
	header string
	nets   []netip.Prefix
}

type policyKind uint8

const (
	policyUnset policyKind = iota
	policyDirect
	policyTrusted
)

// Direct believes the peer only.
func Direct() ProxyPolicy { return ProxyPolicy{kind: policyDirect} }

// TrustedProxies believes header, read from the right, when the peer is inside nets.
//
// The header must be one the trusted proxies set or append to. One they pass
// through from anyone is the client's own claim, and naming it here hands the
// client its address.
func TrustedProxies(header string, nets ...netip.Prefix) ProxyPolicy {
	return ProxyPolicy{kind: policyTrusted, header: header, nets: slices.Clone(nets)}
}

func (p *ProxyPolicy) check() error {
	switch p.kind {
	case policyDirect:
		return nil
	case policyTrusted:
	default:
		return errors.New("httpmw: the ProxyPolicy is not set; choose Direct or TrustedProxies")
	}
	if !tokenChars.spells(p.header) {
		return fmt.Errorf("httpmw: TrustedProxies: %q is not a header name", p.header)
	}
	if strings.EqualFold(p.header, "Forwarded") {
		return errors.New("httpmw: TrustedProxies: the grammar of Forwarded (RFC 7239) is not read; name a header that lists addresses")
	}
	if len(p.nets) == 0 {
		return errors.New("httpmw: TrustedProxies has no network")
	}
	for i, n := range p.nets {
		if !n.IsValid() || n.Bits() == 0 || n.Addr().Is4In6() {
			return fmt.Errorf("httpmw: TrustedProxies: network %d, %v, is invalid, holds every address or is IPv4-mapped", i, n)
		}
	}
	return nil
}

// ClientAddr resolves the client address.
//
// It is immutable and safe for concurrent use. Addr of a nil or zero ClientAddr
// returns an error.
type ClientAddr struct{ policy ProxyPolicy }

// NewClientAddr refuses the zero policy, an empty header name, the header
// "Forwarded", an empty network list, an invalid or IPv4-mapped prefix and a
// prefix of zero bits.
func NewClientAddr(p ProxyPolicy) (*ClientAddr, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	p.header = http.CanonicalHeaderKey(p.header)
	return &ClientAddr{policy: p}, nil
}

// maxElement is the longest element of a forwarded header, in bytes. net/netip
// keeps a copy of the zone of an address, however long; no real element comes
// near this.
const maxElement = 128

// The errors of Addr hold nothing of the request, so no header value reaches a
// log through them.
var (
	errNoPolicy   = errors.New("httpmw: a nil or zero ClientAddr; build one with NewClientAddr")
	errPeer       = errors.New("httpmw: the RemoteAddr of the request is not an IP address and a port")
	errElement    = errors.New("httpmw: the forwarded header holds an element that is not an IP address")
	errNoElements = errors.New("httpmw: the peer is a trusted proxy and the forwarded header holds no address")
)

// Addr returns an unmapped, zoneless address, or an error. Never an invalid
// address with a nil error.
//
// The peer is the answer under Direct, and when it is in no trusted network; the
// header is not read then. Otherwise the header is walked from the right, and
// the first address outside the trusted networks is the client; what lies left
// of it is never parsed. When every address is trusted, the leftmost is the
// client. A peer or an element that is no address, and a list without one, are
// errors.
func (c *ClientAddr) Addr(r *http.Request) (netip.Addr, error) {
	if c == nil || c.policy.kind == policyUnset {
		return netip.Addr{}, errNoPolicy
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, errPeer
	}
	addr := bare(peer.Addr())
	if !c.trusts(addr) {
		return addr, nil
	}
	return c.walk(r.Header[c.policy.header])
}

// trusts reports whether addr is in a trusted network. Under Direct there is
// none.
func (c *ClientAddr) trusts(addr netip.Addr) bool {
	return slices.ContainsFunc(c.policy.nets, func(n netip.Prefix) bool { return n.Contains(addr) })
}

// walk reads the lines as the one comma-separated list they stand for, from the
// right.
func (c *ClientAddr) walk(lines []string) (netip.Addr, error) {
	var leftmost netip.Addr
	for _, line := range slices.Backward(lines) {
		for line != "" {
			comma := strings.LastIndexByte(line, ',')
			element := strings.Trim(line[comma+1:], " \t")
			line = line[:max(comma, 0)]
			if element == "" {
				continue
			}
			addr, ok := parseElement(element)
			if !ok {
				return netip.Addr{}, errElement
			}
			if !c.trusts(addr) {
				return addr, nil
			}
			leftmost = addr
		}
	}
	if !leftmost.IsValid() {
		return netip.Addr{}, errNoElements
	}
	return leftmost, nil
}

// parseElement reads ip, ip:port, [ipv6] or [ipv6]:port.
func parseElement(s string) (netip.Addr, bool) {
	if len(s) > maxElement {
		return netip.Addr{}, false
	}
	addr, ok := parseForms(s)
	// net/netip takes any zone: "[::1%a]:%a]:80" would be ::1 with the zone "a]:%a".
	return bare(addr), ok && !strings.ContainsAny(addr.Zone(), "[]")
}

func parseForms(s string) (netip.Addr, bool) {
	if inner, ok := strings.CutPrefix(s, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok {
			addr, err := netip.ParseAddr(inner)
			return addr, err == nil && addr.Is6()
		}
	} else if strings.Count(s, ":") != 1 {
		// One colon is ip:port: trying it as a bare address would cost an error.
		addr, err := netip.ParseAddr(s)
		return addr, err == nil
	}
	both, err := netip.ParseAddrPort(s)
	return both.Addr(), err == nil
}

// bare returns the address without an IPv4 mapping and without a zone, the form
// that is compared with a network.
func bare(addr netip.Addr) netip.Addr { return addr.Unmap().WithZone("") }
