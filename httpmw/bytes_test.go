package httpmw_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
)

// The tests of this file put every byte value, and every space of Unicode, at
// each edge of each value the package reads out of a request or a configuration,
// and state exactly which are taken. A parser that trims or splits at one of
// them more fails.

const (
	digits         = "0123456789"
	lowerHex       = digits + "abcdef"
	lowerLabel     = "abcdefghijklmnopqrstuvwxyz" + digits + "-_"
	hostAlphabet   = alphanumeric + "-_."
	headerAlphabet = alphanumeric + "!#$%&'*+-.^_`|~" // RFC 9110, section 5.6.2
	httpBlanks     = " \t"
	cookieBlanks   = " \t\r\n" // what net/http cuts around a pair and its name
)

// wideSpaces are the spaces of Unicode beyond ASCII, and three characters that
// have no width.
func wideSpaces() []string {
	return []string{
		"\u00a0", "\u0085", "\u1680", "\u2000", "\u2001", "\u2002", "\u2003", "\u2004", "\u2005", "\u2006", "\u2007", "\u2008", "\u2009", "\u200a",
		"\u2028", "\u2029", "\u202f", "\u205f", "\u3000", "\u180e", "\u200b", "\ufeff",
	}
}

func TestWideSpaces_AreAllOfUnicode(t *testing.T) {
	t.Parallel()
	for r := rune(0x80); r <= unicode.MaxRune; r++ {
		if unicode.IsSpace(r) && !slices.Contains(wideSpaces(), string(r)) {
			t.Errorf("%U is a space and not in the list", r)
		}
	}
}

// strays are the 256 byte values, each as a string, and the wide spaces.
func strays() []string {
	all := make([]string, 0, 300)
	for b := range 256 {
		all = append(all, string([]byte{byte(b)}))
	}
	return append(all, wideSpaces()...)
}

// among reports whether s is one of the characters of an alphabet.
func among(s, alphabet string) bool { return strings.Contains(alphabet, s) }

// One spelling per value: a stray character at an edge of an element, inside it
// or between it and another one never gives the address the element has without
// it. Only the blanks and the comma of the list do, at the edges.
func TestClientAddr_EveryByteAroundAnElement(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.TrustedProxies(xff, proxyNets()...))
	answers := func(line string, want netip.Addr) bool {
		got, err := resolve(t, c, proxyPeer, http.Header{xff: {line}})
		return err == nil && got == want
	}
	for _, form := range []struct{ head, tail, addr string }{
		{"203.0", ".113.7", client},
		{"203.0", ".113.7:65535", client},
		{"2001:d", "b8:99::7", client6},
		{"[2001:d", "b8:99::7]", client6},
		{"[2001:d", "b8:99::7]:65535", client6},
	} {
		element, addr := form.head+form.tail, netip.MustParseAddr(form.addr)
		if !answers(element, addr) {
			t.Fatalf("%q does not answer %v", element, addr)
		}
		for _, s := range strays() {
			comma := s == ","
			for line, want := range map[string]bool{
				s + element:                      comma || among(s, httpBlanks),
				element + s:                      comma || among(s, httpBlanks),
				s + element + s:                  comma || among(s, httpBlanks),
				form.head + s + form.tail:        false,
				"junk" + s + element:             comma,
				"192.0.2.66" + s + element:       comma,
				element + s + "198.51.100.8":     comma || s == "%" && form.tail == "b8:99::7", // the rest is a zone, which is dropped
				"junk" + s + element + s + "\t ": comma,
			} {
				if got := answers(line, addr); got != want {
					t.Errorf("%q answers %v: %v, want %v", line, addr, got, want)
				}
			}
		}
	}
	for _, s := range strays() {
		if got, err := resolve(t, c, proxyPeer, http.Header{xff: {s}}); err == nil {
			t.Errorf("%q alone: %v, want an error", s, got)
		}
	}
}

func TestClientAddr_EveryByteAroundThePeer(t *testing.T) {
	t.Parallel()
	c := newClientAddr(t, httpmw.Direct())
	for _, form := range []struct{ head, tail, addr string }{
		{"203.0", ".113.7:65535", client},
		{"[2001:d", "b8:99::7]:65535", client6},
	} {
		peer, addr := form.head+form.tail, netip.MustParseAddr(form.addr)
		if got, err := resolve(t, c, peer, nil); err != nil || got != addr {
			t.Fatalf("peer %q: %v, error %v, want %v", peer, got, err, addr)
		}
		for _, s := range strays() {
			for _, stray := range []string{s + peer, peer + s, s + peer + s, form.head + s + form.tail} {
				if got, err := resolve(t, c, stray, nil); err == nil && got == addr {
					t.Errorf("peer %q: %v, the address of another spelling", stray, got)
				}
			}
		}
	}
}

// reading is what an Extractor answers.
type reading struct {
	value   string
	present bool
}

// Only the blanks of HTTP, space and tab, are cut around an Authorization value,
// and only spaces stand between the scheme and the token.
func TestBearer_EveryByteAroundTheValue(t *testing.T) {
	t.Parallel()
	const v = "abc"
	plain, unusable, missing := reading{v, true}, reading{"", true}, reading{}
	pick := func(is bool, yes, no reading) reading {
		if is {
			return yes
		}
		return no
	}
	bearer := httpmw.Bearer()
	for _, s := range strays() {
		blank, space, inside, pad := among(s, httpBlanks), s == " ", among(s, bearerAlphabet), s == "="
		// A character of a scheme name makes the scheme another one.
		apart := pick(among(s, headerAlphabet), missing, unusable)
		for line, want := range map[string]reading{
			s + "Bearer " + v:       pick(blank, plain, missing),
			s + "Bearer " + v + s:   pick(blank, plain, missing),
			"Bearer" + s + v:        pick(space, plain, apart),
			"Bearer" + s + " " + v:  pick(space, plain, apart),
			"Bearer " + s + v:       pick(inside, reading{s + v, true}, pick(space, plain, unusable)),
			"Bearer " + s + v + s:   pick(inside, reading{s + v + s, true}, pick(space, plain, unusable)),
			"Bearer " + v + s:       pick(inside || pad, reading{v + s, true}, pick(blank, plain, unusable)),
			"Bearer ab" + s + "c":   pick(inside, reading{"ab" + s + "c", true}, unusable),
			"Bearer " + v + s + "=": pick(inside || pad, reading{v + s + "=", true}, unusable),
			"Bearer " + v + "=" + s: pick(pad, reading{v + "==", true}, pick(blank, reading{v + "=", true}, unusable)),
		} {
			value, present := bearer(authorized(line))
			if got := (reading{value.Reveal(), present}); got != want {
				t.Errorf("%q: %+v, want %+v", line, got, want)
			}
		}
	}
}

// What is cut around a pair is what net/http cuts, and nothing is cut around the
// value.
func TestCookie_EveryByteAroundThePair(t *testing.T) {
	t.Parallel()
	const v, name = "abc", hostCookie
	const pair = name + "=" + v
	c := newCookie(t, name)
	extract := httpmw.FromCookie(c)
	pick := func(is bool, value string) string {
		if is {
			return value
		}
		return ""
	}
	for _, s := range strays() {
		blank, next, inside := among(s, cookieBlanks), s == ";", among(s, cookieAlphabet)
		for line, want := range map[string]string{ // the value read, "" for none
			s + pair:                       pick(blank || next, v),
			"a=1" + s + pair:               pick(next, v),
			"a=1; " + s + pair:             pick(blank || next, v),
			pair + s + "b=2":               pick(next, v),
			name + s + "=" + v:             pick(blank, v),
			"__Ho" + s + "st-s=" + v:       "",
			name + "=" + s + v:             pick(inside, s+v),
			name + "=" + s + v + s:         pick(inside, s+v+s),
			name + "=ab" + s + "c":         pick(inside, "ab"+s+"c") + pick(next, "ab"),
			pair + s:                       pick(inside, v+s) + pick(blank || next, v),
			pair + s + "; b=2":             pick(inside, v+s) + pick(blank || next, v),
			name + `="` + v + `"` + s:      "",
			name + `=` + s + `"` + v + `"`: "",
			name + `="` + s + v + `"`:      "",
			name + `="` + v + s + `"`:      "",
			name + `="` + s + v:            "",
			name + "=" + v + s + `"`:       pick(next, v),
		} {
			r := request(http.MethodGet, appHost, "Cookie", line)
			if got, _ := revealed(t)(c.Read(r)); got != want {
				t.Errorf("%q: read %q, want %q", line, got, want)
			}
			if _, present := extract(r); present != (len(r.CookiesNamed(name)) > 0) {
				t.Errorf("%q: present %v, want what net/http says", line, present)
			}
		}
		for _, value := range []string{s + v, v + s, s + v + s} {
			var want []string
			if inside {
				want = []string{name + "=" + value + "; Path=/; Max-Age=1; HttpOnly; Secure; SameSite=Strict"}
			}
			if got, err := set(t, c, nil, value, base.Add(1), base); (err == nil) != inside || !slices.Equal(got, want) {
				t.Errorf("Set of %q: %q, error %v, want %q", value, got, err, want)
			}
		}
	}
}

func TestNames_EveryByte(t *testing.T) {
	t.Parallel()
	hostNamed := func(name string) bool {
		_, err := httpmw.NewCookie(httpmw.CookieConfig{Name: name, SameSite: httpmw.Strict})
		return err == nil
	}
	loopbackNamed := func(name string) bool {
		_, err := httpmw.NewLoopbackCookie(httpmw.CookieConfig{Name: name, SameSite: httpmw.Strict})
		return err == nil
	}
	headerNamed := func(name string) bool {
		_, err := httpmw.NewClientAddr(httpmw.TrustedProxies(name, proxyNets()...))
		return err == nil
	}
	for _, s := range strays() {
		in := among(s, headerAlphabet)
		for _, tc := range []struct {
			accepted func(string) bool
			name     string
			want     bool
		}{
			{hostNamed, s + "__Host-ab", false},
			{hostNamed, "__Host-" + s + "ab", in},
			{hostNamed, "__Host-a" + s + "b", in},
			{hostNamed, "__Host-ab" + s, in},
			{loopbackNamed, s + "ab", in},
			{loopbackNamed, "a" + s + "b", in},
			{loopbackNamed, "ab" + s, in},
			{headerNamed, s + "X-Ip", in},
			{headerNamed, "X-" + s + "Ip", in},
			{headerNamed, "X-Ip" + s, in},
		} {
			if got := tc.accepted(tc.name); got != tc.want {
				t.Errorf("name %q: accepted %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestLoopbackCookie_EveryByteOfTheHost(t *testing.T) {
	t.Parallel()
	c := newLoopbackCookie(t, loopbackCookie)
	for _, name := range []string{"localhost", "127.0.0.1", "[::1]"} {
		for _, s := range strays() {
			for host, want := range map[string]bool{
				s + name:                false,
				name + s:                false,
				s + name + s:            false,
				name[:3] + s + name[3:]: false,
				name + s + "80":         s == ":",
				name + ":" + s + "80":   among(s, digits[1:]),
				name + ":8" + s + "0":   among(s, digits),
				name + ":65535" + s:     false,
			} {
				if _, got := readCookie(t, c, host, "dev-s=abc"); got != want {
					t.Errorf("Host %q: served %v, want %v", host, got, want)
				}
			}
		}
	}
}

// Every character a browser never writes in an origin is refused in a trusted
// one: such an entry would match nothing.
func TestTrustedOrigin_EveryByte(t *testing.T) {
	t.Parallel()
	refuse := func(http.ResponseWriter, *http.Request, audit.Reason, error) {}
	for _, s := range strays() {
		in, digit := among(s, lowerLabel), among(s, digits)
		for origin, want := range map[string]bool{
			s + "https://app.example":          false,
			"https" + s + "://app.example":     false,
			"https:" + s + "//app.example":     false,
			"https://" + s + "app.example":     in,
			"https://a" + s + "b.example":      in || s == ".", // a dot joins two labels
			"https://app.example" + s:          in,
			"https://" + s + "app.example" + s: in,
			"https://app.example:" + s + "80":  among(s, digits[1:]),
			"https://app.example:65535" + s:    false,
			"https://" + s + "[2001:db8::1]":   false,
			"https://[" + s + "2001:db8::1]":   false,
			"https://[2001:db8::1" + s + "]":   among(s, lowerHex),
			"https://[2001:db8::1]" + s:        false,
			"http://" + s + "localhost":        false,
			"http://localhost" + s:             false,
			"http://localhost:65535" + s:       false,
			"http://" + s + "127.0.0.1":        false,
			"http://127.0.0.1" + s:             false,
			"http://[::1" + s + "]":            false,
			"http://[::1]" + s:                 false,
			// A browser takes a last label that is a number for IPv4.
			"https://x." + s:        in && !digit,
			"https://x.1" + s:       in && !digit,
			"https://x." + s + "1":  in && !digit,
			"https://x.0x" + s:      in && !among(s, lowerHex),
			"https://192.0.2.1" + s: in,
		} {
			_, err := httpmw.NewOriginGuard(httpmw.GuardConfig{Trusted: []string{origin}, Audit: audit.Discard(), Refuse: refuse})
			if got := err == nil; got != want {
				t.Errorf("%q: accepted %v, want %v", origin, got, want)
			}
		}
	}
}

// The Origin and the Sec-Fetch-Site of a request are compared as they arrive:
// over HTTP/2 a blank around a value reaches the handler.
func TestGuards_EveryByteAroundAHeader(t *testing.T) {
	t.Parallel()
	const evil = "https://evil.example"
	passes := map[string][]string{"lenient": {"same-origin", "none"}, "strict": {"same-origin", "same-site"}}
	for name, build := range guards() {
		for _, s := range strays() {
			for _, origin := range []string{
				s + trustedOrigin, trustedOrigin + s, s + trustedOrigin + s, "https://app" + s + ".example",
				trustedOrigin + s + evil, evil + s + trustedOrigin,
			} {
				r := request(http.MethodPost, apiHost, "Origin", origin)
				if got := judge(t, build, []string{trustedOrigin}, r); got != (verdict{reason: audit.ReasonOrigin}) {
					t.Errorf("%s: Origin %q: %+v, want it refused for its origin", name, origin, got)
				}
			}
			for _, site := range passes[name] {
				for _, stray := range []string{
					s + site, site + s, s + site + s, site[:2] + s + site[2:], site + s + "cross-site", "cross-site" + s + site,
				} {
					r := request(http.MethodPost, apiHost, "Sec-Fetch-Site", stray)
					if name == "strict" {
						r.Header.Set("Origin", trustedOrigin)
					}
					if got := judge(t, build, []string{trustedOrigin}, r); got != (verdict{reason: audit.ReasonFetchSite}) {
						t.Errorf("%s: Sec-Fetch-Site %q: %+v, want it refused for its site", name, stray, got)
					}
				}
			}
		}
	}
}

func TestGuards_EveryByteAroundAMethod(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
			for _, s := range strays() {
				for _, stray := range []string{s + method, method + s} {
					r := request(http.MethodGet, apiHost, "Origin", "https://evil.example")
					r.Method = stray
					if got := judge(t, build, []string{trustedOrigin}, r); got.passed {
						t.Errorf("%s: method %q passed", name, stray)
					}
				}
			}
		}
	}
}

// The lenient guard passes an Origin that repeats the Host, and only when the
// Host is one.
func TestOriginGuard_EveryByteOfTheOwnHost(t *testing.T) {
	t.Parallel()
	hex := lowerHex + "ABCDEF"
	guard := func(host, origin string) bool {
		got := judge(t, httpmw.NewOriginGuard, []string{trustedOrigin}, request(http.MethodPost, host, "Origin", origin))
		if !got.passed && got.reason != audit.ReasonOrigin {
			t.Errorf("Host %q, Origin %q: %+v, want it refused for its origin", host, origin, got)
		}
		return got.passed
	}
	for _, s := range strays() {
		in := among(s, hostAlphabet)
		for host, want := range map[string]bool{
			s + "ab":           in,
			"a" + s + "b":      in,
			"ab" + s:           in,
			"ab" + s + "80":    in || s == ":",
			"ab:" + s + "80":   among(s, digits[1:]),
			"ab:65535" + s:     false,
			s + "[::1]":        false,
			"[" + s + "::1]":   among(s, hex),
			"[::" + s + "1]":   among(s, hex),
			"[::1" + s + "]":   among(s, hex),
			"[::1]" + s:        false,
			"[::1]" + s + "80": s == ":",
			"[::1]:65535" + s:  false,
		} {
			for _, scheme := range []string{"https://", "http://"} {
				if got := guard(host, scheme+host); got != want {
					t.Errorf("Host %q, Origin %q: passed %v, want %v", host, scheme+host, got, want)
				}
			}
		}
		for _, stray := range []string{s + apiHost, apiHost + s, s + apiHost + s} {
			for host, origin := range map[string]string{apiHost: "https://" + stray, stray: "https://" + apiHost} {
				if guard(host, origin) {
					t.Errorf("Host %q, Origin %q: passed, and they differ", host, origin)
				}
			}
		}
		if guard(apiHost, s+"https://"+apiHost) || guard(apiHost, "https"+s+"://"+apiHost) {
			t.Errorf("Host %q, an Origin with %q at its scheme: passed", apiHost, s)
		}
	}
}

func TestCleanPath_EveryByte(t *testing.T) {
	t.Parallel()
	const want = "/a/x"
	for _, s := range strays() {
		slash, step := s == "/", s == "/" || s == "."
		for p, same := range map[string]bool{
			s + "/a/x":       step,
			"/a/x" + s:       slash,
			"/a/x/" + s:      step,
			"/a" + s + "x":   slash,
			"/a" + s + "/x":  slash,
			"/a/" + s + "x":  slash,
			"/a/" + s + "/x": step,
		} {
			r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			r.URL.Path = p
			if got := httpmw.CleanPath(r); (got == want) != same {
				t.Errorf("CleanPath of the path %q is %q: the key of %q %v, want %v", p, got, want, got == want, same)
			}
		}
	}
}
