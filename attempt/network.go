package attempt

import "net/netip"

const (
	narrowBits = 64 // the smallest IPv6 network a site hands to one host
	wideBits   = 48 // the network a provider hands to one site
)

// Networks are the budget buckets of one client address.
type Networks struct {
	Narrow netip.Prefix // IPv4 /32, IPv6 /64
	Wide   netip.Prefix // IPv6 /48; invalid for IPv4
}

// Network buckets a, unmapping an IPv4-mapped address and dropping any zone. An
// invalid address gives the zero Networks.
func Network(a netip.Addr) Networks {
	a = a.WithZone("").Unmap()
	switch {
	case !a.IsValid():
		return Networks{}
	case a.Is4():
		return Networks{Narrow: netip.PrefixFrom(a, a.BitLen())}
	}
	return Networks{
		Narrow: netip.PrefixFrom(a, narrowBits).Masked(),
		Wide:   netip.PrefixFrom(a, wideBits).Masked(),
	}
}

// Strings renders the buckets as budget key parts. An invalid prefix is "".
func (n Networks) Strings() (narrow, wide string) {
	return prefixString(n.Narrow), prefixString(n.Wide)
}

func prefixString(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}
