package httpmw_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
)

// maxSeed keeps the inputs of 1 MiB out of the corpus: they have a test of their
// own, and each would slow every mutation down.
const maxSeed = 10_000

// What a fuzz target accepts is stated a second time, as patterns.
var (
	valuePattern    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	bearerPattern   = regexp.MustCompile(`^[ \t]*(?i:bearer) +([A-Za-z0-9._~+/-]+=*)[ \t]*$`)
	schemePattern   = regexp.MustCompile("^[ \t]*(?i:bearer)([^A-Za-z0-9!#$%&'*+.^_`|~-]|$)")
	loopbackPattern = regexp.MustCompile(`^(localhost|127\.0\.0\.1|\[::1\])(:([1-9]\d*))?$`)
	hostPattern     = regexp.MustCompile(`^([A-Za-z0-9._-]+|\[([0-9A-Fa-f:.]+)\])(:([1-9]\d*))?$`)
)

// portInRange reports whether a port the patterns let by is one.
func portInRange(port string) bool {
	n, err := strconv.Atoi(port)
	return port == "" || err == nil && n <= 65535
}

func FuzzNewOriginGuard_TrustedOrigin(f *testing.F) {
	for _, o := range slices.Concat(goodOrigins(), badOrigins()) {
		f.Add(o)
	}
	f.Fuzz(func(t *testing.T, origin string) {
		for _, build := range guards() {
			_, err := build(httpmw.GuardConfig{Trusted: []string{origin}, Audit: &recorder{}, Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}})
			if err != nil {
				return
			}
			if got := judge(t, build, []string{origin}, request(http.MethodPost, apiHost, "Origin", origin, "Sec-Fetch-Site", "same-site")); !got.passed {
				t.Errorf("%q is trusted and refused: %+v", origin, got)
			}
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme+"://"+u.Host != origin {
			t.Fatalf("%q is accepted, and is not a scheme and a host: %+v, %v", origin, u, err)
		}
		if err := http.NewCrossOriginProtection().AddTrustedOrigin(origin); err != nil {
			t.Errorf("%q is accepted, and refused by net/http: %v", origin, err)
		}
		if strings.ContainsFunc(origin, func(r rune) bool { return r <= ' ' || r >= 0x7f || r >= 'A' && r <= 'Z' }) {
			t.Errorf("%q is accepted, and holds a character no browser sends", origin)
		}
		if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" || strings.HasSuffix(origin, ":") {
			t.Errorf("%q is accepted with a port no browser sends", origin)
		}
		if u.Scheme != "https" && !loopbackPattern.MatchString(u.Host) {
			t.Errorf("%q is accepted without TLS", origin)
		}
	})
}

// knownDifference reports whether r is one of the five kinds of request that
// net/http.CrossOriginProtection passes and the lenient guard refuses.
func knownDifference(r *http.Request) bool {
	origins, sites := r.Header["Origin"], r.Header["Sec-Fetch-Site"]
	if len(origins) > 1 || len(sites) > 1 {
		return true // a doubled header
	}
	if slices.Contains(origins, "") || slices.Contains(sites, "") {
		return true // present and empty
	}
	if len(origins) == 0 {
		return false
	}
	u, err := url.Parse(origins[0])
	if err != nil || u.Host != r.Host {
		return false
	}
	if r.Host == "" {
		return true // neither names a host
	}
	if origins[0] != "https://"+r.Host && origins[0] != "http://"+r.Host {
		return true // the own host, in another form than a browser writes
	}
	m := hostPattern.FindStringSubmatch(r.Host)
	if len(m) == 0 || !portInRange(m[4]) {
		return true // the own host, and it is none
	}
	_, err = netip.ParseAddr(m[2])
	return m[2] != "" && err != nil
}

func FuzzOriginGuards_Headers(f *testing.F) {
	const single, ownHTTPS, ownHTTP = 1 | 1<<2, 1<<7 | 1<<6 | 1, 1<<7 | 1
	for _, host := range []string{"a:x", "a%41"} {
		f.Add(http.MethodPost, host, "", "", uint8(ownHTTPS))
		f.Add(http.MethodPost, host, "", "", uint8(ownHTTP))
	}
	for _, row := range hostGrammar {
		for _, host := range row.hosts {
			f.Add(http.MethodPost, host, "", "", uint8(ownHTTPS))
			f.Add(http.MethodPost, host, "", "", uint8(ownHTTP))
		}
	}
	for _, origin := range origins() {
		f.Add(http.MethodPost, apiHost, origin, "", uint8(1))
		f.Add(http.MethodPost, "", origin, "", uint8(1))
		f.Add(http.MethodPost, apiHost, origin, "", uint8(2))
		for _, site := range sites() {
			f.Add(http.MethodPost, apiHost, origin, site, uint8(single))
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, "get", ""} {
		f.Add(method, apiHost, "null", "cross-site", uint8(2|2<<2))
	}
	f.Fuzz(func(t *testing.T, method, host, origin, site string, shape uint8) {
		if shape&(1<<7) != 0 {
			origin = "http://" + host
			if shape&(1<<6) != 0 {
				origin = "https://" + host
			}
		}
		r := request(http.MethodGet, host)
		r.Method = method
		r.Header["Origin"] = slices.Repeat([]string{origin}, int(shape&3)%3)
		r.Header["Sec-Fetch-Site"] = slices.Repeat([]string{site}, int(shape>>2&3)%3)
		trusted := []string{trustedOrigin}
		origins, sites := r.Header["Origin"], r.Header["Sec-Fetch-Site"]

		safe := method == "GET" || method == "HEAD" || method == "OPTIONS"
		want := safe || slices.Equal(origins, trusted) && (len(sites) == 0 || len(sites) == 1 && (site == "same-origin" || site == "same-site"))
		if got := judge(t, httpmw.NewStrictOriginGuard, trusted, r); got.passed != want {
			t.Errorf("strict: %q, Host %q, Origin %q, Sec-Fetch-Site %q: %+v, want passed %v", method, host, origins, sites, got, want)
		}

		here, there := judge(t, httpmw.NewOriginGuard, trusted, r).passed, crossOriginProtection(t, trusted, r)
		if here && !there {
			t.Errorf("lenient: %q, Host %q, Origin %q, Sec-Fetch-Site %q: passed, and refused by net/http", method, host, origins, sites)
		}
		if there && !here && !knownDifference(r) {
			t.Errorf("lenient: %q, Host %q, Origin %q, Sec-Fetch-Site %q: refused, and passed by net/http, for no known reason", method, host, origins, sites)
		}
	})
}

// oracleIP reads an address with an optional zone.
func oracleIP(s string) net.IP {
	s, zone, zoned := strings.Cut(s, "%")
	if zoned && (zone == "" || !strings.Contains(s, ":") || strings.ContainsAny(zone, "[]")) {
		return nil
	}
	return net.ParseIP(s)
}

// oracleElement reads an element of a forwarded header with package net only.
func oracleElement(s string) net.IP {
	if len(s) > 128 {
		return nil
	}
	bracketed := strings.HasPrefix(s, "[")
	if ip := oracleIP(s); ip != nil {
		return ip
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		if !bracketed || !strings.HasSuffix(s, "]") {
			return nil
		}
		host, port = s[1:len(s)-1], "0"
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil || bracketed != strings.Contains(host, ":") {
		return nil
	}
	return oracleIP(host)
}

func FuzzClientAddr_Walk(f *testing.F) {
	for i, tc := range allAddrCases() {
		if header := strings.Join(tc.lines, ","); len(header) <= maxSeed {
			f.Add(header, uint8(i), uint8(i))
		}
	}
	trusted := newClientAddr(f, httpmw.TrustedProxies(xff, proxyNets()...))
	peers := []string{proxyPeer, "[::ffff:198.51.100.1]:1", "[2001:db8:20::1%eth0]:1"}
	inside := func(ip net.IP) bool {
		return slices.ContainsFunc(proxyNets(), func(p netip.Prefix) bool {
			_, n, err := net.ParseCIDR(p.String())
			return err == nil && n.Contains(ip)
		})
	}
	f.Fuzz(func(t *testing.T, header string, split, peer uint8) {
		// Every n-th comma becomes the end of a line.
		var lines []string
		elements, n := strings.Split(header, ","), int(split%5)+1
		for chunk := range slices.Chunk(elements, n) {
			lines = append(lines, strings.Join(chunk, ","))
		}
		got, err := resolve(t, trusted, peers[int(peer)%len(peers)], http.Header{xff: lines})

		var want net.IP
		slices.Reverse(elements)
		for _, e := range elements {
			if e = strings.Trim(e, " \t"); e == "" {
				continue
			}
			if want = oracleElement(e); want == nil || !inside(want) {
				break
			}
		}
		if (err == nil) != (want != nil) || err == nil && !want.Equal(got.AsSlice()) {
			t.Fatalf("lines %q: %v, error %v, want %v", lines, got, err, want)
		}
		if err != nil || inside(want) {
			return
		}
		for _, forged := range []string{"192.0.2.66", "198.51.100.8", "garbage", "["} {
			for _, more := range [][]string{append([]string{forged}, lines...), append([]string{forged + "," + lines[0]}, lines[1:]...)} {
				if again, err := resolve(t, trusted, proxyPeer, http.Header{xff: more}); err != nil || again != got {
					t.Errorf("lines %q: %v, error %v, want the %v of the list without what the client added", more, again, err, got)
				}
			}
		}
	})
}

func FuzzBearer(f *testing.F) {
	basic := "Basic " + secret(f, 8)
	for _, lines := range [][]string{unusableBearers(f), noBearers(f)} {
		for _, line := range lines {
			if len(line) <= maxSeed {
				f.Add(line, basic, false)
				f.Add(basic, line, true)
			}
		}
	}
	for line := range usableBearers(f) {
		f.Add(line, line, false)
		f.Add(line, "", true)
	}
	f.Fuzz(func(t *testing.T, first, second string, two bool) {
		lines := []string{first}
		if two {
			lines = append(lines, second)
		}
		value, present := httpmw.Bearer()(authorized(lines...))
		if want := slices.ContainsFunc(lines, schemePattern.MatchString); present != want {
			t.Fatalf("%q: present %v, want %v", lines, present, want)
		}
		want := ""
		if m := bearerPattern.FindStringSubmatch(first); m != nil && !two && len(m[1]) <= 8192 {
			want = m[1]
		}
		if value.Reveal() != want {
			t.Errorf("%q: token %q, want %q", lines, value.Reveal(), want)
		}
	})
}

func FuzzCookie_Read(f *testing.F) {
	v := secret(f, 43)
	for _, line := range []string{
		"", "=", ";", "__Host-s", "__Host-s=", "__Host-s=" + v, " __Host-s = " + v, "a=1; __Host-s=" + v + "; b=2", `__Host-s="` + v + `"`, `__Host-s="`, `__Host-s=""`, hostCookie + `="a"b"`,
		hostCookie + "=a b", hostCookie + "=a,b", hostCookie + `=a\b`, hostCookie + "=a\x7f", "__Host-s=\xff", hostCookie + "=a;b", "=__Host-s=" + v, "__Host-s=__Host-s=" + v, "__host-s=" + v, "__Host-s\t=" + v,
		"__Host-s=" + v + "; __Host-s=" + v, "__Host-s=" + secret(f, 3072), "__Host-s=" + secret(f, 3073), "__Host-s=" + v + "\t", "\u00a0__Host-s=" + v, "__Host-s\x00=" + v, "__Host-s\r=" + v, "\n__Host-s=" + v + "\r",
	} {
		f.Add(line, "")
		f.Add(line, "__Host-s="+v)
		f.Add("a=b", line)
	}
	for _, others := range []int{2998, 2999, 3000} { // the second line is one pair more
		f.Add("__Host-s="+v+strings.Repeat(";", others), "")
		f.Add(strings.Repeat(";", others), "__Host-s="+v)
	}
	c := newCookie(f, hostCookie)
	extract := httpmw.FromCookie(c)
	f.Fuzz(func(t *testing.T, line, second string) {
		r := request(http.MethodGet, apiHost, "Cookie", line, "Cookie", second)
		found := r.CookiesNamed(hostCookie)
		want := ""
		if len(found) == 1 && !found[0].Quoted && len(found[0].Value) <= 3072 && valuePattern.MatchString(found[0].Value) {
			want = found[0].Value
		}
		value, present := extract(r)
		if present != (len(found) > 0) || value.Reveal() != want {
			t.Errorf("%q, %q: present %v with %q, want %d cookies and %q", line, second, present, value.Reveal(), len(found), want)
		}
		if read, ok := revealed(t)(c.Read(r)); read != want || ok != (want != "") {
			t.Errorf("%q, %q: Read answers %q, %v, want %q", line, second, read, ok, want)
		}
	})
}

func FuzzCookie_SetRead(f *testing.F) {
	for _, v := range []string{"", "a", secret(f, 43), secret(f, 3072), secret(f, 3073), "a;b", "a\r\nb", `"a"`, "a b", "a=b", "é", "\x00", "a,b"} {
		for _, left := range []int64{-1 << 63, -1, 0, 1, int64(time.Second), int64(time.Second) + 1, 1<<63 - 1} {
			f.Add(v, left)
		}
	}
	c := newCookie(f, hostCookie)
	f.Fuzz(func(t *testing.T, value string, left int64) {
		w := httptest.NewRecorder()
		err := c.Set(w, nil, keyring.NewSecret(value), base.Add(time.Duration(left)), base)
		lines := w.Header()["Set-Cookie"]
		if want := left > 0 && len(value) <= 3072 && valuePattern.MatchString(value); !want {
			if err == nil || len(lines) != 0 {
				t.Fatalf("%q for %d ns: wrote %q, error %v, want a refusal", value, left, lines, err)
			}
			return
		}
		if err != nil || len(lines) != 1 {
			t.Fatalf("%q for %d ns: wrote %q, error %v, want one line", value, left, lines, err)
		}
		// What a browser keeps of the line is what it sends back.
		kept, err := http.ParseSetCookie(lines[0])
		if err != nil {
			t.Fatal(err)
		}
		if ns := int64(time.Second); int64(kept.MaxAge) != min((left-1)/ns+1, 1<<31-1) {
			t.Errorf("%d ns left: Max-Age %d", left, kept.MaxAge)
		}
		r := request(http.MethodGet, apiHost)
		r.AddCookie(&http.Cookie{Name: kept.Name, Value: kept.Value}) //nolint:gosec // G124: the Cookie header of a request has no attributes
		if got, ok := revealed(t)(c.Read(r)); !ok || got != value {
			t.Errorf("%q read back as %q, %v", value, got, ok)
		}
	})
}

func FuzzLoopbackHost(f *testing.F) {
	for _, host := range otherHosts() {
		if len(host) <= maxSeed {
			f.Add(host)
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "[::1]"} {
		for _, port := range []string{"", ":1", ":8080", ":65535", ":65536", ":0"} {
			f.Add(host + port)
		}
	}
	c := newLoopbackCookie(f, loopbackCookie)
	f.Fuzz(func(t *testing.T, host string) {
		m := loopbackPattern.FindStringSubmatch(host)
		want := len(m) != 0 && portInRange(m[3])
		r := request(http.MethodGet, host, "Cookie", loopbackCookie+"=v")
		if err := c.Set(httptest.NewRecorder(), r, keyring.NewSecret("v"), base.Add(1), base); (err == nil) != want {
			t.Errorf("host %q: Set answers %v, want it served: %v", host, err, want)
		}
		if err := c.Clear(httptest.NewRecorder(), r); (err == nil) != want {
			t.Errorf("host %q: Clear answers %v, want it served: %v", host, err, want)
		}
		if _, ok := c.Read(r); ok != want {
			t.Errorf("host %q: Read answers %v, want %v", host, ok, want)
		}
	})
}

func FuzzCleanPath(f *testing.F) {
	for _, p := range []string{"", "/", "//", "/a/x", "a", "/A/X/", "/a/../x", "/..", "/.", "...", "/a%2Fx", "/\u212a", "/\u0130", "/\xff", "/a\x00", "/a;v=1", "*", "/a/./../b//c/"} {
		f.Add(p)
	}
	clean := func(p string) string { return httpmw.CleanPath(&http.Request{URL: &url.URL{Path: p}}) }
	upper := func(p string) string {
		b := []byte(p)
		for i, c := range b {
			if c >= 'a' && c <= 'z' {
				b[i] = c - 'a' + 'A'
			}
		}
		return string(b)
	}
	f.Fuzz(func(t *testing.T, p string) {
		key := clean(p)
		if !strings.HasPrefix(key, "/") || key != path.Clean(key) || clean(key) != key {
			t.Errorf("CleanPath of %q is %q, which is not clean", p, key)
		}
		for i, segment := range strings.Split(key, "/")[1:] {
			if segment == "." || segment == ".." || segment == "" && (i != 0 || key != "/") {
				t.Errorf("CleanPath of %q is %q, with the segment %q", p, key, segment)
			}
		}
		for _, same := range []string{"/" + p, "//" + p, "/./" + p, "/../" + p, p + "/", p + "//", p + "/.", p + "/x/..", upper(p), strings.ReplaceAll(p, "/", "//"), strings.ReplaceAll(p, "/", "/./")} {
			if got := clean(same); got != key {
				t.Errorf("CleanPath of %q is %q, and of %q %q: two budgets for one path", p, key, same, got)
			}
		}
	})
}
