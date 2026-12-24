package attempt_test

import (
	"net/netip"
	"testing"

	"github.com/meysam81/go-auth/v2/attempt"
)

func addr(tb testing.TB, s string) netip.Addr {
	tb.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		tb.Fatal(err)
	}
	return a
}

func TestNetwork_Buckets(t *testing.T) {
	t.Parallel()
	four := attempt.Network(addr(t, "192.0.2.77"))
	if want := netip.MustParsePrefix("192.0.2.77/32"); four.Narrow != want || four.Wide.IsValid() {
		t.Errorf("Network of an IPv4 address = %+v, want %v and no wide network", four, want)
	}

	first := attempt.Network(addr(t, "2001:db8:1:2::"))
	if want := netip.MustParsePrefix("2001:db8:1:2::/64"); first.Narrow != want {
		t.Errorf("Narrow = %v, want %v", first.Narrow, want)
	}
	if want := netip.MustParsePrefix("2001:db8:1::/48"); first.Wide != want {
		t.Errorf("Wide = %v, want %v", first.Wide, want)
	}
	for _, tc := range []struct {
		name, addr   string
		narrow, wide bool // the same bucket as the first address
	}{
		{"last address of the /64", "2001:db8:1:2:ffff:ffff:ffff:ffff", true, true},
		{"next /64", "2001:db8:1:3::", false, true},
		{"last address of the /48", "2001:db8:1:ffff:ffff:ffff:ffff:ffff", false, true},
		{"next /48", "2001:db8:2::", false, false},
	} {
		got := attempt.Network(addr(t, tc.addr))
		if (got.Narrow == first.Narrow) != tc.narrow || (got.Wide == first.Wide) != tc.wide {
			t.Errorf("%s: %+v, want the same narrow network %v and the same wide one %v", tc.name, got, tc.narrow, tc.wide)
		}
	}
}

// Only an IPv4-mapped address is unmapped. IPv4 clients behind a translator into
// 64:ff9b::/96 (RFC 6052) are one network; the package comment says so.
func TestNetwork_TranslatedIPv4IsOneNetwork(t *testing.T) {
	t.Parallel()
	one, two := attempt.Network(addr(t, "64:ff9b::192.0.2.1")), attempt.Network(addr(t, "64:ff9b::198.51.100.7"))
	if want := netip.MustParsePrefix("64:ff9b::/64"); one != two || one.Narrow != want {
		t.Errorf("Network of two translated addresses = %+v and %+v, want %v for both", one, two, want)
	}
}

// The attack: one client written in several ways has a budget for each of them
// (CWE-307).
func TestNetwork_UnmapsAndDropsZone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ spelling, plain string }{
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"::ffff:c000:201", "192.0.2.1"},
		{"::ffff:192.0.2.1%eth0", "192.0.2.1"},
		{"fe80::1%eth0", "fe80::1"},
		{"fe80::1%another", "fe80::1"},
	} {
		if got, want := attempt.Network(addr(t, tc.spelling)), attempt.Network(addr(t, tc.plain)); got != want {
			t.Errorf("Network(%s) = %+v, want that of %s, %+v", tc.spelling, got, tc.plain, want)
		}
	}
}

func TestNetwork_IPv4HasNoWideString(t *testing.T) {
	t.Parallel()
	if narrow, wide := attempt.Network(addr(t, "192.0.2.1")).Strings(); narrow != "192.0.2.1/32" || wide != "" {
		t.Errorf("Strings of an IPv4 address = %q, %q, want the /32 and nothing", narrow, wide)
	}
	if narrow, wide := attempt.Network(addr(t, "2001:db8:1:2::9")).Strings(); narrow != "2001:db8:1:2::/64" || wide != "2001:db8:1::/48" {
		t.Errorf("Strings of an IPv6 address = %q, %q, want the /64 and the /48", narrow, wide)
	}
}

func TestNetwork_InvalidIsZero(t *testing.T) {
	t.Parallel()
	got := attempt.Network(netip.Addr{})
	if got != (attempt.Networks{}) {
		t.Errorf("Network of no address = %+v, want the zero Networks", got)
	}
	if narrow, wide := got.Strings(); narrow != "" || wide != "" {
		t.Errorf("Strings of no address = %q, %q, want two empty strings", narrow, wide)
	}
}
