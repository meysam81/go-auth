package httpx_test

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/httpx"
)

func FuzzParseHTTPSURL(f *testing.F) {
	for _, raw := range refusedURLs() {
		f.Add(raw)
	}
	for _, raw := range []string{
		"https://h", "HTTPS://h:443/p?q=1&r=%23", "https://h/%23", "https://[2606:4700:4700::1111]:8443/",
		"https://[fe80::1%25eth0]/", "https://[fe80::1%25br_l.100]:8443/", "https://xn--bcher-kva.example/", "https://h?", "https://h:00443/",
	} {
		f.Add(raw)
	}
	_, fixed := httpx.ParseHTTPSURL("")
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := httpx.ParseHTTPSURL(raw)
		if err != nil {
			if u != nil || err.Error() != fixed.Error() {
				t.Fatalf("a refusal gives %v and %q", u, err)
			}
			return
		}
		if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
			strings.Contains(raw, "#") {
			t.Fatalf("%q is accepted as %#v", raw, u)
		}
		if name := u.Hostname(); !strings.HasPrefix(u.Host, "[") {
			for i := range len(name) {
				if !hostNameByte(name[i]) {
					t.Fatalf("%q is accepted with the host %q", raw, name)
				}
			}
		} else if _, zone, ok := strings.Cut(name, "%"); ok {
			for i := range len(zone) {
				if !zoneByte(zone[i]) {
					t.Fatalf("%q is accepted with the zone %q", raw, zone)
				}
			}
		}
		if port := u.Port(); port != "" {
			if n, portErr := strconv.Atoi(port); portErr != nil || n < 1 || n > 65535 {
				t.Fatalf("%q is accepted with port %q", raw, port)
			}
		}
		again, err := httpx.ParseHTTPSURL(u.String())
		if err != nil || again.Host != u.Host {
			t.Fatalf("%q becomes %q, which parses to %v, %v", raw, u, again, err)
		}
	})
}

// The forms FuzzPublicAddr builds, so that it reaches the embedded addresses
// at once.
const (
	formIPv6 = iota
	formIPv4
	formMapped
	formNAT64
	form6to4
	formISATAP
	formISATAPUniversal
	form6to4ISATAP
	formZoned
	forms
)

func buildAddr(hi, lo uint64, v4 uint32, form uint8) netip.Addr {
	var b [16]byte
	var four [4]byte
	binary.BigEndian.PutUint32(four[:], v4)
	embedInLast := func(prefix []byte) netip.Addr {
		copy(b[:], prefix)
		copy(b[12:], four[:])
		return netip.AddrFrom16(b)
	}
	binary.BigEndian.PutUint64(b[:], hi)
	switch form % forms {
	case formIPv4:
		return netip.AddrFrom4(four)
	case formMapped:
		return embedInLast([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})
	case formNAT64:
		return embedInLast([]byte{0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0})
	case formISATAP:
		copy(b[8:], []byte{0, 0, 0x5e, 0xfe})
		return embedInLast(b[:12])
	case formISATAPUniversal:
		copy(b[8:], []byte{2, 0, 0x5e, 0xfe})
		return embedInLast(b[:12])
	case form6to4ISATAP:
		copy(b[:], []byte{0x20, 0x02})
		binary.BigEndian.PutUint32(b[2:], uint32(lo))
		copy(b[8:], []byte{0, 0, 0x5e, 0xfe})
		return embedInLast(b[:12])
	}
	binary.BigEndian.PutUint64(b[8:], lo)
	if form%forms == form6to4 {
		copy(b[:], []byte{0x20, 0x02})
		copy(b[2:], four[:])
	}
	a := netip.AddrFrom16(b)
	if form%forms == formZoned {
		return a.WithZone("eth0")
	}
	return a
}

// notPublic is the oracle: the predicates of net/netip, not the package's
// tables.
func notPublic(a netip.Addr) bool {
	return !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
		a.IsUnspecified() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// embeddedIn finds each IPv4 address in a by its text, not by the package's
// offsets.
func embeddedIn(a netip.Addr) []netip.Addr {
	hex := strings.ReplaceAll(a.StringExpanded(), ":", "")
	if len(hex) != 32 {
		return nil
	}
	at := func(i int) netip.Addr {
		n, err := strconv.ParseUint(hex[i:i+8], 16, 32)
		if err != nil {
			return netip.Addr{}
		}
		var four [4]byte
		binary.BigEndian.PutUint32(four[:], uint32(n))
		return netip.AddrFrom4(four)
	}
	var found []netip.Addr
	if strings.HasPrefix(hex, "2002") {
		found = append(found, at(4))
	}
	if id := hex[16:24]; id == "00005efe" || id == "02005efe" || strings.HasPrefix(hex, "0064ff9b"+strings.Repeat("0", 16)) {
		found = append(found, at(24))
	}
	return found
}

func FuzzPublicAddr(f *testing.F) {
	const public6 = 0x2606470047000000
	for form := range uint8(forms) {
		for _, v4 := range []uint32{0x08080808, 0x7f000001, 0x0a000001, 0xa9fea9fe, 0x64400001, 0xa83f8110, 0} {
			f.Add(uint64(public6), uint64(v4), v4, form)
			f.Add(uint64(0xfd00000000000000), uint64(1), v4, form)
		}
	}
	f.Fuzz(func(t *testing.T, hi, lo uint64, v4 uint32, form uint8) {
		a := buildAddr(hi, lo, v4, form)
		public := httpx.PublicAddr(a)
		network := "tcp6"
		if a.Is4() {
			network = "tcp4"
		}
		if err := httpx.DialControl(network, netip.AddrPortFrom(a, 443).String(), nil); (err == nil) != public {
			t.Fatalf("PublicAddr(%s) = %t and DialControl = %v", a, public, err)
		}
		if !public {
			return
		}
		if a.Zone() != "" || notPublic(a.Unmap()) {
			t.Fatalf("%s is accepted", a)
		}
		for _, inner := range embeddedIn(a) {
			if notPublic(inner) {
				t.Fatalf("%s is accepted and embeds %s", a, inner)
			}
		}
	})
}
