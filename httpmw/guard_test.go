package httpmw_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
)

const (
	trustedOrigin = "https://app.example"
	apiHost       = "api.example"
)

type guardConstructor func(httpmw.GuardConfig) (func(http.Handler) http.Handler, error)

// guards are both constructors, by name.
func guards() map[string]guardConstructor {
	return map[string]guardConstructor{"lenient": httpmw.NewOriginGuard, "strict": httpmw.NewStrictOriginGuard}
}

// verdict is what a guard did with one request.
type verdict struct {
	passed bool
	reason audit.Reason
	logErr error
}

// judge sends r through a guard and requires that exactly one of the handler
// and Refuse ran, once, and that the events say the same.
func judge(tb testing.TB, build guardConstructor, trusted []string, r *http.Request) verdict {
	tb.Helper()
	var ran int
	var got []verdict
	log := &recorder{}
	guard, err := build(httpmw.GuardConfig{Trusted: trusted, Audit: log, Refuse: func(w http.ResponseWriter, _ *http.Request, reason audit.Reason, logErr error) {
		got = append(got, verdict{reason: reason, logErr: logErr})
		w.WriteHeader(http.StatusForbidden)
	}})
	if err != nil {
		tb.Fatal(err)
	}
	guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ })).ServeHTTP(httptest.NewRecorder(), r)
	events := log.all()
	switch {
	case ran == 1 && len(got) == 0 && len(events) == 0:
		return verdict{passed: true}
	case ran == 0 && len(got) == 1 && len(events) == 1 && events[0] == audit.Event(audit.RequestRefused{Reason: got[0].reason}):
		return got[0]
	}
	tb.Fatalf("the handler ran %d times beside the refusals %+v and the events %+v", ran, got, events)
	return verdict{}
}

// crossOriginProtection reports what the standard library answers for r.
func crossOriginProtection(tb testing.TB, trusted []string, r *http.Request) bool {
	tb.Helper()
	p := http.NewCrossOriginProtection()
	for _, o := range trusted {
		if err := p.AddTrustedOrigin(o); err != nil {
			tb.Fatal(err)
		}
	}
	return p.Check(r) == nil
}

// goodOrigins are entries a guard takes.
func goodOrigins() []string {
	return []string{
		"https://app.example", "https://app.example:8443", "https://app.example:80", "https://app.example:1", "https://app.example:65535",
		"https://xn--e1afmkfd.example", "https://a_b-c.example", "https://192.0.2.1", "https://192.0.2.1:8443", "https://[2001:db8::1]", "https://[2001:db8::1]:8443",
		"https://localhost", "https://1a.example", "https://4.example",
		"http://localhost", "http://127.0.0.1", "http://[::1]", "http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080",
		"http://localhost:443", "http://127.0.0.1:443", "http://[::1]:443",
	}
}

// badOrigins are entries no browser sends in this form, and what is no origin.
func badOrigins() []string {
	return []string{
		"", "*", "null", "https", "https:", "https://", "http://", "://", "https:app.example", "https:/app.example", "//app.example", "app.example", "app.example:443",
		"http://app.example", "http://localhost.app.example", "http://127.0.0.2", "http://127.1", "http://[::2]", "http://192.0.2.1", "http://localhost@app.example",
		"ftp://app.example", "ws://app.example", "file://", "HTTPS://app.example", "Https://app.example", "https://App.example", "https://é.example", "https://аpp.example",
		"https://*.app.example", "https://*", "https://app.example/", "https://app.example/x", "https://app.example?x", "https://app.example#x", "https://app.example?", "https://app.example#",
		"https://u@app.example", "https://u:p@app.example", "https://app.example\\x",
		"https://app.example:", "https://app.example:0", "https://app.example:065", "https://app.example:65536", "https://app.example:x", "https://app.example:+80", "https://app.example:-1",
		"https://app.example:8443:8443", "https://app.example:99999", "https://app.example:184467440737095517", "https://:8443",
		" https://app.example", "https://app.example ", "\thttps://app.example", "https://app.example\t", "https://app. example", "https://app.example\x00", "https://app.example\n",
		"https://a..b", "https://.a", "https://a.", "https://.", "https://app.example.", "https://app.example.:8443",
		"https://127.1", "https://1.2.3.256", "https://1.2.3", "https://1.2.3.4.5", "https://01.2.3.4", "https://2130706433", "https://a.1", "https://a.0x7f", "https://0x7f000001",
		"https://[::1", "https://::1", "https://[::1]x", "https://[::1]:", "https://[]", "https://[a]", "https://[1.2.3.4]", "https://[[::1]]", "https://[::01]", "https://[2001:DB8::1]",
		"https://[0:0:0:0:0:0:0:1]", "https://[::1%25lo]", "https://[::1%lo]", "https://[::ffff:1.2.3.4]", "https://[::ffff:102:304]", "https://a%41.example", "https://a%2e.example",
		"https://app.example,https://b.example", "https://app.example https://b.example", "https://a,b", "https://a!b", "https://a~b", "https://a;b",
	}
}

func TestNewOriginGuard_Refusals(t *testing.T) {
	t.Parallel()
	refuse := func(http.ResponseWriter, *http.Request, audit.Reason, error) {}
	good := httpmw.GuardConfig{Trusted: []string{trustedOrigin}, Audit: audit.Discard(), Refuse: refuse}
	var typedNil *recorder
	for name, build := range guards() {
		if g, err := build(good); err != nil || g == nil {
			t.Fatalf("%s: a complete configuration is refused: %v", name, err)
		}
		for why, edit := range map[string]func(*httpmw.GuardConfig){
			"nil Trusted":         func(c *httpmw.GuardConfig) { c.Trusted = nil },
			"empty Trusted":       func(c *httpmw.GuardConfig) { c.Trusted = []string{} },
			"a bad entry":         func(c *httpmw.GuardConfig) { c.Trusted = []string{"*"} },
			"a bad entry at last": func(c *httpmw.GuardConfig) { c.Trusted = []string{trustedOrigin, "*"} },
			"nil Audit":           func(c *httpmw.GuardConfig) { c.Audit = nil },
			"typed-nil Audit":     func(c *httpmw.GuardConfig) { c.Audit = typedNil },
			"nil Refuse":          func(c *httpmw.GuardConfig) { c.Refuse = nil },
		} {
			cfg := good
			edit(&cfg)
			g, err := build(cfg)
			if err == nil || g != nil {
				t.Errorf("%s: %s: accepted", name, why)
			} else if !strings.HasPrefix(err.Error(), "httpmw: ") {
				t.Errorf("%s: %s: error %q does not name the package", name, why, err)
			}
		}
		// The guard keeps no hold of the slice.
		cfg := good
		cfg.Trusted = []string{trustedOrigin}
		log := &recorder{}
		cfg.Audit = log
		g, err := build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Trusted[0] = "https://evil.example"
		for origin, want := range map[string]int{trustedOrigin: 0, "https://evil.example": 1} {
			g(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), request(http.MethodPost, apiHost, "Origin", origin))
			if got := len(log.all()); got != want {
				t.Errorf("%s: %s after the caller edited its slice: %d refusals, want %d", name, origin, got, want)
			}
			log.events = nil
		}
	}
}

func TestTrustedOrigin_Grammar(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		cfg := httpmw.GuardConfig{Audit: audit.Discard(), Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}}
		for _, o := range badOrigins() {
			for _, list := range [][]string{{o}, {trustedOrigin, o}} {
				cfg.Trusted = list
				if g, err := build(cfg); err == nil || g != nil {
					t.Errorf("%s: %q is accepted", name, list)
				}
			}
		}
		for _, o := range goodOrigins() {
			if got := judge(t, build, []string{o}, request(http.MethodPost, apiHost, "Origin", o)); !got.passed {
				t.Errorf("%s: %q is trusted and refused: %+v", name, o, got)
			}
		}
		cfg.Trusted = append(goodOrigins(), trustedOrigin)
		if _, err := build(cfg); err != nil {
			t.Errorf("%s: a list with an entry twice: %v", name, err)
		}
	}
}

// A browser never sends the default port, so such an entry would match nothing.
func TestGuard_DefaultPortRefused(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, o := range []string{"https://app.example:443", "https://[2001:db8::1]:443", "http://localhost:80", "http://127.0.0.1:80", "http://[::1]:80"} {
			_, err := build(httpmw.GuardConfig{Trusted: []string{o}, Audit: audit.Discard(), Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}})
			if err == nil {
				t.Errorf("%s: %s is accepted", name, o)
			}
		}
	}
}

func TestGuards_SafeMethodsPass(t *testing.T) {
	t.Parallel()
	foreign := map[string][]string{
		"cross-site": {"Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"},
		"doubled":    {"Origin", "https://evil.example", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Site", "cross-site"},
		"null":       {"Origin", "null"},
		"override":   {"Origin", "https://evil.example", "X-HTTP-Method-Override", http.MethodPost, "X-Http-Method-Override", http.MethodPost},
	}
	for name, build := range guards() {
		for why, header := range foreign {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
				if got := judge(t, build, []string{trustedOrigin}, request(method, apiHost, header...)); !got.passed {
					t.Errorf("%s: %s with %s headers: %+v, want it passed", name, method, why, got)
				}
			}
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodTrace, "PROPFIND", "get", "Get", "Post", "head", "GET ", ""} {
				r := request(http.MethodGet, apiHost, header...)
				r.Method = method
				if got := judge(t, build, []string{trustedOrigin}, r); got.passed {
					t.Errorf("%s: %q with %s headers passed", name, method, why)
				}
			}
		}
	}
}

// absent marks a header that is not sent.
const absent = "(absent)"

func sites() []string {
	return []string{absent, "", "same-origin", "same-site", "cross-site", "none", "SAME-ORIGIN", "same-origin, cross-site", "same-origin ", " none", "unknown"}
}

func origins() []string {
	return []string{
		absent, "", trustedOrigin, "https://" + apiHost, "http://" + apiHost, "https://evil.example", "null",
		"https://" + apiHost + "/x", "https://" + apiHost + "/", "https://" + apiHost + "?x", "https://" + apiHost + "#x", "https://u@" + apiHost, "https://" + apiHost + ":443",
		"HTTPS://" + apiHost, "x-app://" + apiHost, "ws://" + apiHost, "https:" + apiHost, "//" + apiHost, apiHost,
	}
}

func siteAndOrigin(site, origin string) *http.Request {
	var header []string
	if origin != absent {
		header = append(header, "Origin", origin)
	}
	if site != absent {
		header = append(header, "Sec-Fetch-Site", site)
	}
	return request(http.MethodPost, apiHost, header...)
}

func TestOriginGuard_Table(t *testing.T) {
	t.Parallel()
	passesAlone := map[string]bool{"same-origin": true, "none": true}
	passesWithoutSite := map[string]bool{absent: true, trustedOrigin: true, "https://" + apiHost: true, "http://" + apiHost: true}
	for _, site := range sites() {
		for _, origin := range origins() {
			want := verdict{reason: audit.ReasonFetchSite}
			switch {
			case passesAlone[site], origin == trustedOrigin, site == absent && passesWithoutSite[origin]:
				want = verdict{passed: true}
			case site == absent:
				want.reason = audit.ReasonOrigin
			}
			r := siteAndOrigin(site, origin)
			got := judge(t, httpmw.NewOriginGuard, []string{trustedOrigin}, r)
			if got != want {
				t.Errorf("Sec-Fetch-Site %q, Origin %q: %+v, want %+v", site, origin, got, want)
			}
			if got.passed && !crossOriginProtection(t, []string{trustedOrigin}, r) {
				t.Errorf("Sec-Fetch-Site %q, Origin %q: passed here and refused by CrossOriginProtection", site, origin)
			}
		}
	}
}

func TestStrictOriginGuard_Table(t *testing.T) {
	t.Parallel()
	siteAllows := map[string]bool{absent: true, "same-origin": true, "same-site": true}
	for _, site := range sites() {
		for _, origin := range origins() {
			want := verdict{passed: true}
			switch {
			case origin != trustedOrigin:
				want = verdict{reason: audit.ReasonOrigin}
			case !siteAllows[site]:
				want = verdict{reason: audit.ReasonFetchSite}
			}
			if got := judge(t, httpmw.NewStrictOriginGuard, []string{trustedOrigin}, siteAndOrigin(site, origin)); got != want {
				t.Errorf("Sec-Fetch-Site %q, Origin %q: %+v, want %+v", site, origin, got, want)
			}
		}
	}
}

// Login CSRF (CWE-352): a form on another site signs the visitor into the
// attacker's account.
func TestOriginGuard_CrossSiteFormPost(t *testing.T) {
	t.Parallel()
	session := newCookie(t, hostCookie)
	value := secret(t, 43)
	for name, build := range guards() {
		for why, header := range map[string][]string{
			"with Sec-Fetch-Site":    {"Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"},
			"without Sec-Fetch-Site": {"Origin", "https://evil.example"},
			"from a sibling host":    {"Origin", "https://evil." + apiHost, "Sec-Fetch-Site", "same-site"},
		} {
			r := httptest.NewRequest(http.MethodPost, "/signin", strings.NewReader("user=attacker"))
			r.Host = apiHost
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for i := range len(header) / 2 {
				r.Header.Set(header[2*i], header[2*i+1])
			}
			guard, err := build(httpmw.GuardConfig{
				Trusted: []string{trustedOrigin}, Audit: audit.Discard(),
				Refuse: func(w http.ResponseWriter, _ *http.Request, _ audit.Reason, _ error) {
					w.WriteHeader(http.StatusForbidden)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Errorf("%s: %s: the sign-in handler ran", name, why)
				if _, err := set(t, session, nil, value, base.AddDate(0, 0, 1), base); err != nil {
					t.Error(err)
				}
				w.Header().Set("Set-Cookie", "x=y")
			})).ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || len(w.Header()["Set-Cookie"]) != 0 {
				t.Errorf("%s: %s: status %d, cookies %q", name, why, w.Code, w.Header()["Set-Cookie"])
			}
		}
	}
}

// A sandboxed frame and a data: URL send the origin null.
func TestGuards_NullOrigin(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, host := range []string{apiHost, ""} {
			for _, site := range sites() {
				if name == "lenient" && (site == "same-origin" || site == "none") {
					continue // the browser itself says that the request is the application's own
				}
				r := siteAndOrigin(site, "null")
				r.Host = host
				want := audit.ReasonOrigin
				if name == "lenient" && site != absent {
					want = audit.ReasonFetchSite
				}
				if got := judge(t, build, []string{trustedOrigin}, r); got.passed || got.reason != want {
					t.Errorf("%s: host %q, Sec-Fetch-Site %q: %+v, want reason %s", name, host, site, got, want)
				}
			}
		}
	}
}

func TestGuards_LookAlikeOrigin(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, o := range []string{
			"https://app.example.evil.example", "https://evilapp.example", "https://evil-app.example", "https://sub.app.example", "https://app.exampl", "https://app.example2",
			"http://app.example", "https://app.example:8443", "https://app.example:443", "https://APP.example", "https://app.example.", "https://app.example/", "https://app.example/x",
			"https://app.example@evil.example", "https://evil.example@app.example", "https://evil.example#https://app.example", "https://evil.example?https://app.example",
			"https://app.example, https://evil.example", "https://evil.example, https://app.example", "https://app.example https://evil.example", "https://app. example",
			"https://app.example ", " https://app.example", "https://app.example\t", "https://app.example\x00", "https://\u0430pp.example", "https://app%2eexample", "https://app\u3002example",
		} {
			if got := judge(t, build, []string{trustedOrigin}, request(http.MethodPost, apiHost, "Origin", o)); got != (verdict{reason: audit.ReasonOrigin}) {
				t.Errorf("%s: %q: %+v, want it refused for its origin", name, o, got)
			}
		}
	}
}

func TestGuards_TwoOriginHeaders(t *testing.T) {
	t.Parallel()
	const evil = "https://evil.example"
	for name, build := range guards() {
		for _, two := range [][]string{{trustedOrigin, trustedOrigin}, {trustedOrigin, evil}, {evil, trustedOrigin}, {"", trustedOrigin}, {"https://" + apiHost, "https://" + apiHost}} {
			for _, more := range [][]string{nil, {"Sec-Fetch-Site", "same-origin"}, {"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Site", "same-origin"}, {"Origin", trustedOrigin}} {
				header := append([]string{"Origin", two[0], "Origin", two[1]}, more...)
				if got := judge(t, build, []string{trustedOrigin}, request(http.MethodPost, apiHost, header...)); got != (verdict{reason: audit.ReasonOrigin}) {
					t.Errorf("%s: %q: %+v, want it refused for its origin", name, header, got)
				}
			}
		}
	}
}

func TestTwoSecFetchSiteHeaders(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, two := range [][]string{{"same-origin", "same-origin"}, {"same-origin", "cross-site"}, {"cross-site", "same-origin"}, {"", "same-origin"}, {"same-origin", ""}} {
			for _, more := range [][]string{{"Origin", trustedOrigin}, {"Sec-Fetch-Site", "same-origin", "Origin", trustedOrigin}, nil} {
				header := append([]string{"Sec-Fetch-Site", two[0], "Sec-Fetch-Site", two[1]}, more...)
				if got := judge(t, build, []string{trustedOrigin}, request(http.MethodPost, apiHost, header...)); got != (verdict{reason: audit.ReasonFetchSite}) {
					t.Errorf("%s: %q: %+v, want it refused for its site", name, header, got)
				}
			}
		}
	}
}

// hostGrammar is every form of Host the lenient guard meets, and whether the
// Origin that repeats it passes here and in net/http.
var hostGrammar = []struct {
	hosts     []string
	here, std bool // passed by the guard, by CrossOriginProtection
}{
	{[]string{
		"app.example", "app.example:8443", "app.example:443", "app.example:1", "app.example:65535", "App.example", "a_b.example", "app.example.", "a..b",
		"127.0.0.1:80", "[::1]", "[::1]:8080", "[2001:db8::1]:8443", "[2001:DB8::1]", "[::ffff:1.2.3.4]", "[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]",
	}, true, true},
	{[]string{
		"a:x", "a%41", "a%2e", "a%zz", "a%C3%A9", "%", "a:1:2", "::1", "[::1", "[::1]x", "[::1]:x", "[::1%lo]", "[::1%25lo]", "[1.2.3.4]", "[]", "[a]", "u@a", "a/b", "a?b", "a#b",
		`a\b`, "a b", " a", "a ", "a\tb", "a\x00", "a\x7f",
	}, false, false},
	{[]string{"a:", "a:0", "a:080", "a:65536", "a:99999", ":80", "[::1]:", "a!b", "a,b", "a~b", "é.example"}, false, true},
}

func TestOriginGuard_SameHostOtherScheme(t *testing.T) {
	t.Parallel()
	trusted := []string{trustedOrigin}
	post := func(host, origin string, more ...string) *http.Request {
		return request(http.MethodPost, host, append([]string{"Origin", origin}, more...)...)
	}
	refused := verdict{reason: audit.ReasonOrigin}
	for _, scheme := range []string{"https://", "http://"} {
		if got := judge(t, httpmw.NewStrictOriginGuard, trusted, post(apiHost, scheme+apiHost)); got != refused {
			t.Errorf("strict: the own host over %s: %+v", scheme, got)
		}
		for _, row := range hostGrammar {
			for _, host := range row.hosts {
				r, want := post(host, scheme+host), refused
				if row.here {
					want = verdict{passed: true}
				}
				if got := judge(t, httpmw.NewOriginGuard, trusted, r); got != want {
					t.Errorf("Host %q, Origin %q: %+v, want %+v", host, scheme+host, got, want)
				}
				if got := crossOriginProtection(t, trusted, r); got != row.std {
					t.Errorf("Host %q, Origin %q: CrossOriginProtection passes it: %v, want %v", host, scheme+host, got, row.std)
				}
				for why, r := range map[string]*http.Request{
					"a trusted Origin": post(host, trustedOrigin),
					"same-origin":      post(host, scheme+host, "Sec-Fetch-Site", "same-origin"),
				} {
					if got := judge(t, httpmw.NewOriginGuard, trusted, r); !got.passed {
						t.Errorf("Host %q with %s: %+v, want it passed", host, why, got)
					}
				}
			}
		}
		for _, other := range []string{apiHost + ":8443", apiHost + ":443", apiHost + ".", "x." + apiHost, strings.ToUpper(apiHost), ""} {
			if got := judge(t, httpmw.NewOriginGuard, trusted, post(apiHost, scheme+other)); got != refused {
				t.Errorf("Host %q, Origin %q: %+v, want it refused", apiHost, scheme+other, got)
			}
			if got := judge(t, httpmw.NewOriginGuard, trusted, post(other, scheme+apiHost)); got != refused {
				t.Errorf("Host %q, Origin %q: %+v, want it refused", other, scheme+apiHost, got)
			}
		}
	}
	// A request without a Host has no own host, whatever else has none.
	for _, o := range []string{"null", "file:///x", "https:", "https://", "http://", " ", "", "x", "//"} {
		if got := judge(t, httpmw.NewOriginGuard, trusted, post("", o)); got != refused {
			t.Errorf("no Host, Origin %q: %+v, want it refused", o, got)
		}
	}
	for b := range 256 {
		host := "a" + string([]byte{byte(b)}) + "b"
		r := post(host, "https://"+host)
		if judge(t, httpmw.NewOriginGuard, trusted, r).passed && !crossOriginProtection(t, trusted, r) {
			t.Errorf("Host %q: passed here and refused by CrossOriginProtection", host)
		}
	}
}

func TestGuard_LogFailureStillRefuses(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		for _, failure := range []error{nil, errors.New("the sink is down")} {
			var refusals int
			guard, err := build(httpmw.GuardConfig{
				Trusted: []string{trustedOrigin}, Audit: &recorder{err: failure},
				Refuse: func(w http.ResponseWriter, _ *http.Request, reason audit.Reason, logErr error) {
					refusals++
					if reason != audit.ReasonOrigin || errors.Is(logErr, audit.ErrNotRecorded) != (failure != nil) || (logErr == nil) != (failure == nil) {
						t.Errorf("%s: the logger answers %v: reason %q, logging error %v", name, failure, reason, logErr)
					}
					w.WriteHeader(http.StatusForbidden)
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s: the handler ran", name) })).
				ServeHTTP(w, request(http.MethodPost, apiHost, "Origin", "https://evil.example"))
			if refusals != 1 || w.Code != http.StatusForbidden {
				t.Errorf("%s: the logger answers %v: %d refusals, status %d", name, failure, refusals, w.Code)
			}
		}
	}
}

func TestGuard_SilentRefuseStillStops(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		guard, err := build(httpmw.GuardConfig{
			Trusted: []string{trustedOrigin}, Audit: audit.Discard(),
			Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Errorf("%s: the handler ran", name)
			w.WriteHeader(http.StatusTeapot)
		})))
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", "https://evil.example")
		answer, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(answer.Body)
		if err != nil || answer.StatusCode != http.StatusOK || len(body) != 0 {
			t.Errorf("%s: status %d, body %q, error %v, want an empty 200", name, answer.StatusCode, body, err)
		}
		if err := answer.Body.Close(); err != nil {
			t.Error(err)
		}
		server.Close()
	}
}

func TestGuard_EventCarriesNoHeaderValue(t *testing.T) {
	t.Parallel()
	const marker = "marker.example"
	for name, build := range guards() {
		for want, header := range map[audit.Reason][]string{
			audit.ReasonOrigin:    {"Origin", "https://" + marker, "Referer", "https://" + marker, "Cookie", "a=" + marker},
			audit.ReasonFetchSite: {"Origin", trustedOrigin, "Sec-Fetch-Site", marker, "Sec-Fetch-Site", marker},
		} {
			log := &recorder{}
			guard, err := build(httpmw.GuardConfig{Trusted: []string{trustedOrigin}, Audit: log, Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}})
			if err != nil {
				t.Fatal(err)
			}
			handler := guard(http.NotFoundHandler())
			handler.ServeHTTP(httptest.NewRecorder(), request(http.MethodPost, "host-"+marker, header...))
			events := log.all()
			if len(events) != 1 || events[0] != audit.Event(audit.RequestRefused{Reason: want}) || strings.Contains(fmt.Sprintf("%+v", events), marker) {
				t.Errorf("%s: events %+v, want one refusal for %s and nothing of the request", name, events, want)
			}
			handler.ServeHTTP(httptest.NewRecorder(), request(http.MethodPost, marker, "Origin", trustedOrigin))
			if n := len(log.all()); n != 1 {
				t.Errorf("%s: a passing request recorded %d events", name, n-1)
			}
		}
	}
}

type ctxKey struct{}

func TestLog_CancelledRequestStillRecords(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		log := &recorder{}
		guard, err := build(httpmw.GuardConfig{Trusted: []string{trustedOrigin}, Audit: log, Refuse: func(http.ResponseWriter, *http.Request, audit.Reason, error) {}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "caller"))
		cancel()
		r := request(http.MethodPost, apiHost, "Origin", "https://evil.example").WithContext(ctx)
		guard(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
		if len(log.all()) != 1 {
			t.Fatalf("%s: %d events, want 1", name, len(log.all()))
		}
		got := log.ctxs[0]
		if got.Err() != nil || got.Done() != nil || got.Value(ctxKey{}) != "caller" {
			t.Errorf("%s: the logger got a context with error %v and value %v, want the caller's values and no cancellation", name, got.Err(), got.Value(ctxKey{}))
		}
	}
}
