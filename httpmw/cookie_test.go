package httpmw_test

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
)

const (
	hostCookie     = "__Host-s"
	loopbackCookie = "dev-s"
	appHost        = "app.example"
)

func TestNewCookie_Refusals(t *testing.T) {
	t.Parallel()
	type constructor func(httpmw.CookieConfig) (*httpmw.Cookie, error)
	broken := func(prefix string) []string {
		tails := []string{"a b", "a;b", "a=b", "a,b", "é", "a\r\n", "a\x00", "a\"", "a\\", "a(", "a/", "a:", "a@", "a[", "a{", "a\x7f"}
		for i := range tails {
			tails[i] = prefix + tails[i]
		}
		return tails
	}
	for name, tc := range map[string]struct {
		build       constructor
		good, wrong []string
	}{
		"host": {
			build: httpmw.NewCookie,
			good:  []string{"__Host-s", "__Host-a.b-c_d~1", "__Host-!#$%&'*+^`|", "__Host--"},
			wrong: append(broken("__Host-"), "", "session", "__Host-", "__Host", "__host-s", "__HOST-s", "__Secure-s", " __Host-a", "x__Host-a"),
		},
		"loopback": {
			build: httpmw.NewLoopbackCookie,
			good:  []string{"s", "_s", "a.b-c_d~1", "s__", "Host-s"},
			wrong: append(broken(""), "", "__", "__s", "__Host-s", "__Secure-s", "__host-s", " s"),
		},
	} {
		for _, n := range tc.good {
			for _, site := range []httpmw.SameSite{httpmw.Strict, httpmw.Lax} {
				if c, err := tc.build(httpmw.CookieConfig{Name: n, SameSite: site}); err != nil || c == nil {
					t.Errorf("%s: %q with SameSite %d: %v, want a cookie", name, n, site, err)
				}
			}
			for _, site := range []httpmw.SameSite{httpmw.SameSiteUnset, 3, 4, 255} {
				refuseCookie(t, name, tc.build, httpmw.CookieConfig{Name: n, SameSite: site})
			}
		}
		for _, n := range tc.wrong {
			refuseCookie(t, name, tc.build, httpmw.CookieConfig{Name: n, SameSite: httpmw.Strict})
		}
	}
}

func refuseCookie(t *testing.T, name string, build func(httpmw.CookieConfig) (*httpmw.Cookie, error), cfg httpmw.CookieConfig) {
	t.Helper()
	c, err := build(cfg)
	if err == nil || c != nil {
		t.Errorf("%s: %+v: cookie %v, error %v, want a refusal and no cookie", name, cfg, c, err)
		return
	}
	if !strings.HasPrefix(err.Error(), "httpmw: ") {
		t.Errorf("%s: %+v: error %q does not name the package", name, cfg, err)
	}
}

// set returns the Set-Cookie lines of one Set.
func set(t testing.TB, c *httpmw.Cookie, r *http.Request, value string, expires, now time.Time) ([]string, error) {
	t.Helper()
	w := httptest.NewRecorder()
	err := c.Set(w, r, keyring.NewSecret(value), expires, now)
	return w.Header()["Set-Cookie"], err
}

func TestCookie_Attributes(t *testing.T) {
	t.Parallel()
	v := secret(t, 43)
	for _, tc := range []struct {
		build func(httpmw.CookieConfig) (*httpmw.Cookie, error)
		cfg   httpmw.CookieConfig
		r     *http.Request
		want  string
	}{
		{httpmw.NewCookie, httpmw.CookieConfig{Name: hostCookie, SameSite: httpmw.Strict}, nil, "__Host-s=" + v + "; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict"},
		{httpmw.NewCookie, httpmw.CookieConfig{Name: hostCookie, SameSite: httpmw.Lax}, nil, "__Host-s=" + v + "; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax"},
		{httpmw.NewLoopbackCookie, httpmw.CookieConfig{Name: loopbackCookie, SameSite: httpmw.Strict}, request(http.MethodGet, "localhost"), "dev-s=" + v + "; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict"},
		{httpmw.NewLoopbackCookie, httpmw.CookieConfig{Name: loopbackCookie, SameSite: httpmw.Lax}, request(http.MethodGet, "localhost"), "dev-s=" + v + "; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax"},
	} {
		c, err := tc.build(tc.cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := set(t, c, tc.r, v, base.Add(time.Hour), base)
		if err != nil || len(got) != 1 || got[0] != tc.want {
			t.Errorf("Set wrote %q, error %v, want one line %q", got, err, tc.want)
		}
	}
}

func TestCookie_MaxAgeRoundsUp(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	for left, want := range map[time.Duration]int64{
		1: 1, time.Second - 1: 1, time.Second: 1, time.Second + 1: 2, time.Hour - 1: 3600, time.Hour: 3600, time.Hour + 1: 3601,
		(1<<31 - 1) * time.Second:   1<<31 - 1,
		(1<<31-1)*time.Second + 1:   1<<31 - 1,
		100 * 365 * 24 * time.Hour:  1<<31 - 1,
		1<<63 - 1:                   1<<31 - 1,
		(1<<31-2)*time.Second + 0:   1<<31 - 2,
		(1<<31-3)*time.Second + 500: 1<<31 - 2,
	} {
		got, err := set(t, c, nil, secret(t, 8), base.Add(left), base)
		if err != nil || len(got) != 1 || !strings.Contains(got[0], fmt.Sprintf("; Max-Age=%d;", want)) {
			t.Errorf("%v left: %q, error %v, want Max-Age=%d", left, got, err, want)
		}
	}
	// Farther than a time.Duration reaches.
	got, err := set(t, c, nil, secret(t, 8), base.AddDate(1000, 0, 0), base)
	if err != nil || len(got) != 1 || !strings.Contains(got[0], "; Max-Age=2147483647;") {
		t.Errorf("1000 years left: %q, error %v, want the largest Max-Age", got, err)
	}
}

func TestCookie_ClearRepeatsAttributes(t *testing.T) {
	t.Parallel()
	host, loopback := newCookie(t, hostCookie), newLoopbackCookie(t, loopbackCookie)
	local := request(http.MethodGet, "127.0.0.1:8080")
	for _, tc := range []struct {
		c    *httpmw.Cookie
		r    *http.Request
		from string
		want string
	}{
		{host, nil, "https://app.example/", "__Host-s=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Secure; SameSite=Strict"},
		{loopback, local, "http://127.0.0.1:8080/", "dev-s=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Lax"},
	} {
		w := httptest.NewRecorder()
		if err := tc.c.Clear(w, tc.r); err != nil {
			t.Fatal(err)
		}
		if got := w.Header()["Set-Cookie"]; len(got) != 1 || got[0] != tc.want {
			t.Errorf("Clear wrote %q, want %q", got, tc.want)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(tc.from)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := set(t, tc.c, tc.r, secret(t, 43), time.Now().Add(time.Hour), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		answer := func(lines []string) []*http.Cookie {
			return (&http.Response{Header: http.Header{"Set-Cookie": lines}}).Cookies()
		}
		jar.SetCookies(u, answer(lines))
		if n := len(jar.Cookies(u)); n != 1 {
			t.Fatalf("the jar holds %d cookies after Set, want 1", n)
		}
		jar.SetCookies(u, answer(w.Header()["Set-Cookie"]))
		if n := len(jar.Cookies(u)); n != 0 {
			t.Errorf("the jar holds %d cookies after Clear, want none", n)
		}
	}
}

// CWE-113: a separator or a line break in the value would write another
// attribute or another header.
func TestCookie_SetRefusals(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	refused := func(why, value string, expires, now time.Time) {
		t.Helper()
		got, err := set(t, c, nil, value, expires, now)
		if err == nil || len(got) != 0 {
			t.Errorf("%s: wrote %q, error %v, want an error and no header", why, got, err)
			return
		}
		if len(value) > 3 && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error holds the value", why)
		}
	}
	later := base.Add(time.Hour)
	for b := range 256 {
		one, inside := string([]byte{byte(b)}), "aa"+string([]byte{byte(b)})+"zz"
		if strings.IndexByte(cookieAlphabet, byte(b)) < 0 {
			refused(fmt.Sprintf("byte %#x", b), one, later, base)
			refused(fmt.Sprintf("byte %#x inside", b), inside, later, base)
			continue
		}
		for _, v := range []string{one, inside} {
			if got, err := set(t, c, nil, v, later, base); err != nil || len(got) != 1 {
				t.Errorf("byte %#x of the alphabet: %q, error %v", b, got, err)
			}
		}
	}
	refused("the empty value", "", later, base)
	refused("3073 bytes", secret(t, 3073), later, base)
	if got, err := set(t, c, nil, secret(t, 3072), later, base); err != nil || len(got) != 1 {
		t.Errorf("3072 bytes: %d lines, error %v, want them written", len(got), err)
	}
	good := secret(t, 43)
	refused("expires at now", good, base, base)
	refused("expires before now", good, base.Add(-1), base)
	refused("a zero expires", good, time.Time{}, base)
	refused("a zero now", good, later, time.Time{})
	refused("both zero", good, time.Time{}, time.Time{})
	w := httptest.NewRecorder()
	if err := c.Set(w, nil, keyring.Secret{}, later, base); err == nil || len(w.Header()) != 0 {
		t.Errorf("the zero Secret: header %v, error %v, want an error and no header", w.Header(), err)
	}
}

func TestCookie_ReadTable(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	for _, n := range []int{1, 2, 43, 3071, 3072} {
		v := secret(t, n)
		for why, line := range map[string]string{
			"alone":                          "__Host-s=" + v,
			"among others":                   "a=1; __Host-s=" + v + "; b=2",
			"without blanks":                 "a=1;__Host-s=" + v + ";b=2",
			"with blanks around the pair":    " \t__Host-s=" + v + "\t ",
			"with a blank before the equals": "__Host-s =" + v,
			"with every blank of net/http":   "\r\n __Host-s\r\n\t =" + v + "\r\n",
			"with empty pairs around it":     ";;__Host-s=" + v + ";;",
		} {
			if got, ok := readCookie(t, c, appHost, line); !ok || got != v {
				t.Errorf("%d characters %s: read %v, want the value", n, why, ok)
			}
		}
		if got, ok := readCookie(t, c, appHost, "a=1", "__Host-s="+v); !ok || got != v {
			t.Errorf("%d characters in the second line: read %v, want the value", n, ok)
		}
	}
	v := secret(t, 43)
	unread := map[string]string{
		"no cookie":              "",
		"3073 characters":        "__Host-s=" + secret(t, 3073),
		"1 MiB":                  "__Host-s=" + secret(t, 1<<20),
		"an empty value":         "__Host-s=",
		"no equals sign":         "__Host-s",
		"a blank before it":      "__Host-s= " + v,
		"a comma":                "__Host-s=" + v + ",b",
		"percent-encoded":        hostCookie + "=%61" + v,
		"quoted":                 `__Host-s="` + v + `"`,
		"quoted and empty":       `__Host-s=""`,
		"lower case name":        "__host-s=" + v,
		"upper case name":        "__HOST-S=" + v,
		"the name as a prefix":   "__Host-s2=" + v,
		"the name as a suffix":   "x__Host-s=" + v,
		"the name without a '_'": "_Host-s=" + v,
		"a quoted name":          `"__Host-s"=` + v,
		"the name in a value":    "a=__Host-s=" + v,
	}
	for b := range 256 {
		if strings.IndexByte(cookieAlphabet+";", byte(b)) < 0 {
			unread[fmt.Sprintf("byte %#x", b)] = hostCookie + "=aa" + string([]byte{byte(b)}) + "zz"
		}
	}
	for why, line := range unread {
		if _, ok := readCookie(t, c, appHost, line); ok {
			t.Errorf("%s: read, want it unread", why)
		}
	}
	if _, ok := readCookie(t, c, appHost); ok {
		t.Error("a request without a Cookie header: read")
	}
}

// CWE-400: a request with more than 3000 cookie pairs, counted over all its
// Cookie lines as net/http counts them, has no cookie: not even an unusable one.
func TestCookie_MoreThan3000PairsReadAsAbsent(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	extract := httpmw.FromCookie(c)
	v := secret(t, 43)
	pair := "__Host-s=" + v
	for _, tc := range []struct {
		why    string
		lines  []string
		usable bool
	}{
		{"3000 pairs, the cookie last", []string{strings.Repeat("a=1; ", 2999) + pair}, true},
		{"3001 pairs, the cookie last", []string{strings.Repeat("a=1; ", 3000) + pair}, false},
		{"3000 pairs, the cookie first", []string{pair + strings.Repeat("; a=1", 2999)}, true},
		{"3001 pairs, the cookie first", []string{pair + strings.Repeat("; a=1", 3000)}, false},
		{"3000 pairs, all but one empty", []string{pair + strings.Repeat(";", 2999)}, true},
		{"3001 pairs, all but one empty", []string{pair + strings.Repeat(";", 3000)}, false},
		{"3000 pairs in two lines", []string{pair + strings.Repeat("; a=1", 1499), strings.Repeat("a=1; ", 1499) + "a=1"}, true},
		{"3001 pairs in two lines", []string{pair + strings.Repeat("; a=1", 1499), strings.Repeat("a=1; ", 1500) + "a=1"}, false},
		{"3000 lines", append(slices.Repeat([]string{"a=1"}, 2999), pair), true},
		{"3001 lines", append(slices.Repeat([]string{"a=1"}, 3000), pair), false},
		{"3000 lines, all but one empty", append(make([]string, 2999), pair), true},
		{"3001 lines, all but one empty", append(make([]string, 3000), pair), false},
		{"3001 pairs, two of the name", []string{pair + strings.Repeat("; a=1", 2999) + "; " + pair}, false},
		{"3001 pairs, all of the name", []string{strings.Repeat(pair+"; ", 3000) + pair}, false},
	} {
		r := request(http.MethodGet, apiHost)
		r.Header["Cookie"] = tc.lines
		if got := len(r.CookiesNamed(hostCookie)) == 1; got != tc.usable {
			t.Errorf("%s: net/http reads the cookie: %v, want %v", tc.why, got, tc.usable)
		}
		want := ""
		if tc.usable {
			want = v
		}
		if got, present := extract(r); present != tc.usable || got.Reveal() != want {
			t.Errorf("%s: present %v, the value %v, want both %v", tc.why, present, got.Reveal() == v, tc.usable)
		}
		if got, ok := revealed(t)(c.Read(r)); ok != tc.usable || got != want {
			t.Errorf("%s: read %v, want %v", tc.why, ok, tc.usable)
		}
	}
}

// The limit is this package's own: a program that lifts the one of net/http is
// still bound by it.
func TestCookie_LimitStaysWhenNetHTTPsIsLifted(t *testing.T) {
	t.Setenv("GODEBUG", "httpcookiemaxnum=0")
	r := request(http.MethodGet, apiHost, "Cookie", strings.Repeat("a=1; ", 3000)+"__Host-s="+secret(t, 43))
	if len(r.CookiesNamed(hostCookie)) != 1 {
		t.Fatal("net/http does not read the cookie with its limit lifted")
	}
	if _, present := httpmw.FromCookie(newCookie(t, hostCookie))(r); present {
		t.Error("3001 pairs: present, want absent")
	}
}

// CWE-400: above the limit no pair is looked at, however many there are. The
// work is counted in pairs, not in time.
func TestCookie_RefusalVisitsNoPair(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ pairs, visited int }{{1, 1}, {2999, 2999}, {3000, 3000}, {3001, 0}, {200_000, 0}} {
		one := strings.Repeat("a=1; ", tc.pairs-1) + "a=1"
		for how, lines := range map[string][]string{"in one line": {one}, "a line each": strings.Split(one, "; ")} {
			visited := 0
			for range httpmw.CookiePairs(lines) {
				visited++
			}
			if visited != tc.visited {
				t.Errorf("%d pairs %s: %d visited, want %d", tc.pairs, how, visited, tc.visited)
			}
		}
	}
}

// Cookie tossing (RFC 6265bis, section 8.6): which of two cookies of one name is
// genuine cannot be known.
func TestCookie_DuplicateNameIsUnusable(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	a, b := secret(t, 43), secret(t, 43)
	first, second := "__Host-s="+a, "__Host-s="+b
	many := first + strings.Repeat("; a=1", 1998)
	for why, lines := range map[string][]string{
		"one line":                 {first + "; " + second},
		"two lines":                {first, second},
		"equal values":             {first + "; " + first},
		"one is empty":             {first + "; __Host-s="},
		"the first is empty":       {"__Host-s=; " + first},
		"one has no equals sign":   {first + "; __Host-s"},
		"one is off the alphabet":  {first + "; " + hostCookie + "=a,b"},
		"the first is off it":      {hostCookie + "=a,b; " + first},
		"one holds a blank":        {first + "; " + hostCookie + "=a b"},
		"one holds a tilde":        {first + "; " + hostCookie + "=a~b"},
		"one is quoted":            {first + `; __Host-s="` + b + `"`},
		"one has a CR in its name": {first + "; __Host-s\r=" + b},
		"three":                    {first, second, first},
		"first and last of 2000":   {many + "; " + second},
		"first and last, by lines": {many, second},
	} {
		if _, ok := readCookie(t, c, appHost, lines...); ok {
			t.Errorf("%s: read, want it unusable", why)
		}
	}
	// net/http drops these before a handler sees them, so they are no twin.
	for why, twin := range map[string]string{
		"a stray quote":        hostCookie + `=a"b`,
		"one quote":            `__Host-s="`,
		"a backslash":          hostCookie + `=a\b`,
		"a control byte":       hostCookie + "=a\x01b",
		"0x7f":                 hostCookie + "=a\x7fb",
		"a non-ASCII byte":     "__Host-s=\xc3\xa9",
		"a quote inside a two": hostCookie + `="a"b"`,
	} {
		for _, line := range []string{first + "; " + twin, twin + "; " + first} {
			if got, ok := readCookie(t, c, appHost, line); !ok || got != a {
				t.Errorf("a twin with %s: read %v, want the other cookie", why, ok)
			}
		}
	}
}

// RFC 6265bis, section 5.8.3: a browser sends a nameless cookie as its value
// alone, which looks like a pair.
func TestCookie_PlantedNamelessPrefixValue(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	genuine, planted := secret(t, 43), secret(t, 43)
	if _, ok := readCookie(t, c, appHost, "=__Host-s="+planted); ok {
		t.Error("a nameless cookie whose value looks like the pair was read")
	}
	if got, ok := readCookie(t, c, appHost, "=__Host-s="+planted+"; __Host-s="+genuine); !ok || got != genuine {
		t.Errorf("beside a nameless cookie: read %v, want the genuine value", ok)
	}
	for _, line := range []string{
		"__Host-s=" + planted + "; __Host-s=" + genuine,
		"__Host-s=" + genuine + "; __Host-s=" + planted,
	} {
		if _, ok := readCookie(t, c, appHost, line); ok {
			t.Error("a planted pair beside the genuine one: read, want it unusable")
		}
	}
}

// otherHosts are the Host values the loopback profile does not serve.
func otherHosts() []string {
	return []string{
		"", appHost, "localhost.app.example", "127.0.0.1.app.example", "localhost.", "LOCALHOST", "Localhost", "xlocalhost",
		"127.0.0.2", "127.1", "0.0.0.0", "::1", "::1:80", "[::1", "::1]", "[::1].app.example", "[::1]80", "[::2]",
		"[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "localhost:80:80", "localhost:x", "localhost:123456", "localhost:65536",
		"localhost:", "localhost:0", "localhost:080", "localhost:+80", "localhost:-1", "localhost: 80", "localhost:8 0",
		"localhost ", " localhost", "localhost@app.example", "app.example@localhost", "app.example:80", "localhost/",
		"localhost:80@app.example", ":80", strings.Repeat("a", 1<<20), "localhost:" + strings.Repeat("1", 1<<20),
	}
}

func TestLoopbackCookie_RefusesOtherHosts(t *testing.T) {
	t.Parallel()
	c, v := newLoopbackCookie(t, loopbackCookie), secret(t, 43)
	refused := func(why string, r *http.Request) {
		t.Helper()
		if got, err := set(t, c, r, v, base.Add(time.Hour), base); err == nil || len(got) != 0 {
			t.Errorf("%s: Set wrote %q, error %v, want an error and no header", why, got, err)
		} else if len(err.Error()) > 200 {
			t.Errorf("%s: the error of Set has %d bytes", why, len(err.Error()))
		}
		w := httptest.NewRecorder()
		if err := c.Clear(w, r); err == nil || len(w.Header()) != 0 {
			t.Errorf("%s: Clear wrote %v, error %v, want an error and no header", why, w.Header(), err)
		}
	}
	for _, host := range otherHosts() {
		why := fmt.Sprintf("host %.40q", host)
		refused(why, request(http.MethodGet, host))
		if _, ok := readCookie(t, c, host, "dev-s="+v); ok {
			t.Errorf("%s: Read answers, want nothing read", why)
		}
	}
	forwarded := request(http.MethodGet, appHost, "X-Forwarded-Host", "localhost", "Forwarded", "host=localhost", "Cookie", "dev-s="+v)
	refused("a forwarded host", forwarded)
	if _, ok := c.Read(forwarded); ok {
		t.Error("a forwarded host: Read answers, want nothing read")
	}
	refused("no request", nil)
}

func TestLoopbackCookie_AnyPort(t *testing.T) {
	t.Parallel()
	c, v := newLoopbackCookie(t, loopbackCookie), secret(t, 43)
	for _, name := range []string{"localhost", "127.0.0.1", "[::1]"} {
		for _, port := range []string{"", ":1", ":80", ":8080", ":65535"} {
			r := request(http.MethodGet, name+port, "Cookie", "dev-s="+v)
			if got, err := set(t, c, r, v, base.Add(time.Hour), base); err != nil || len(got) != 1 {
				t.Errorf("%s%s: Set wrote %d lines, error %v", name, port, len(got), err)
			}
			w := httptest.NewRecorder()
			if err := c.Clear(w, r); err != nil || len(w.Header()["Set-Cookie"]) != 1 {
				t.Errorf("%s%s: Clear wrote %v, error %v", name, port, w.Header(), err)
			}
			if got, ok := revealed(t)(c.Read(r)); !ok || got != v {
				t.Errorf("%s%s: Read answers %v, want the value", name, port, ok)
			}
		}
	}
}

func TestCookie_ZeroValueRefuses(t *testing.T) {
	t.Parallel()
	for why, c := range map[string]*httpmw.Cookie{"nil": nil, "zero": new(httpmw.Cookie)} {
		r := request(http.MethodGet, "localhost", "Cookie", "=v; "+hostCookie+"=v; v")
		if got, err := set(t, c, r, "v", base.Add(time.Hour), base); err == nil || len(got) != 0 {
			t.Errorf("%s: Set wrote %q, error %v", why, got, err)
		}
		w := httptest.NewRecorder()
		if err := c.Clear(w, r); err == nil || len(w.Header()) != 0 {
			t.Errorf("%s: Clear wrote %v, error %v", why, w.Header(), err)
		}
		if _, ok := c.Read(r); ok {
			t.Errorf("%s: Read answers", why)
		}
	}
}

func TestCookie_HostProfileIgnoresRequest(t *testing.T) {
	t.Parallel()
	c := newCookie(t, hostCookie)
	for _, r := range []*http.Request{nil, request(http.MethodGet, ""), request(http.MethodGet, "localhost"), request(http.MethodPost, appHost)} {
		if got, err := set(t, c, r, secret(t, 8), base.Add(time.Hour), base); err != nil || len(got) != 1 {
			t.Errorf("Set wrote %d lines, error %v", len(got), err)
		}
		if err := c.Clear(httptest.NewRecorder(), r); err != nil {
			t.Errorf("Clear: %v", err)
		}
	}
}
