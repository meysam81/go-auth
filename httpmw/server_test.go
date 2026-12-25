package httpmw_test

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/keyring"
)

// writes are the store methods that change something, but Touch.
func writes() []string {
	return []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Purge", "SetAttrs"}
}

// A middleware that cleared the cookie of a refused request would clear the one
// a rotation has just written; one that minted would promote a planted value.
func TestMiddleware_NeverWritesCookies(t *testing.T) {
	t.Parallel()
	for _, kind := range kinds() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			rows := append(refusals(t, kind), admissions(t, kind)...)
			if kind != byStateless {
				rows = append(rows, outages(t, kind)...)
			}
			for _, tc := range rows {
				w, p := newWorldFor(t, kind), &probe{TB: t}
				r := tc.prepare(w)
				w.forget()
				o := p.send(w.middleware(kind, p), r)
				if got := o.response.Header(); len(got) != 0 {
					t.Errorf("%s: the response has the headers %v, want none", tc.why, got)
				}
				if n := w.st.made(writes()...); n != 0 {
					t.Errorf("%s: %d calls that write", tc.why, n)
				}
			}
		})
	}
}

func TestGuards_BeforeAuthentication(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		w, p := newWorld(t), &probe{TB: t}
		asked := 0
		cfg := w.sessionConfig(p)
		cfg.Extractors = []httpmw.Extractor{func(r *http.Request) (keyring.Secret, bool) {
			asked++
			return w.cookie.Read(r)
		}}
		m, err := httpmw.NewSessionMiddleware(cfg)
		if err != nil {
			t.Fatal(err)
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
		cookie := hostCookie + "=" + w.mint(w.subject).Token.Reveal()
		w.forget()
		post := func(origin string) int {
			response := httptest.NewRecorder()
			guard(m(p.next())).ServeHTTP(response, request(http.MethodPost, apiHost, "Cookie", cookie, "Origin", origin))
			return response.Code
		}
		if status := post("https://evil.example"); status != http.StatusForbidden || asked != 0 || w.opened.Load() != 0 || w.st.made() != 0 {
			t.Errorf("%s: a foreign origin: status %d, credential read %d times, stores opened %d times", name, status, asked, w.opened.Load())
		}
		if status := post(trustedOrigin); status != http.StatusNoContent || asked != 1 || w.opened.Load() != 1 {
			t.Errorf("%s: a trusted origin: status %d, credential read %d times, stores opened %d times", name, status, asked, w.opened.Load())
		}
	}
}

// A variable the requests share between the check and the context is reported by
// the race detector: the requests meet in the handler, too late for its own
// comparison to see that fault every time. The test needs -race to rule it out.
func TestMiddleware_ConcurrentRequestsKeepTheirOwnSession(t *testing.T) {
	t.Parallel()
	const n = 32
	for _, kind := range kinds() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			w, p := newWorldFor(t, kind), &probe{TB: t}
			// Every request waits in the handler for all the others, so all of them
			// are between the middleware and its return at once.
			var inside sync.WaitGroup
			inside.Add(n)
			full := make(chan struct{})
			go func() { inside.Wait(); close(full) }()
			handler := w.middleware(kind, p)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				inside.Done()
				select {
				case <-full:
				case <-time.After(time.Minute):
					t.Error("the requests never met in the handler")
				}
				want := r.Header.Get("X-Subject")
				if kind != byStateless {
					if s, ok := httpmw.SessionFrom(r.Context()); !ok || s.Subject != want {
						t.Errorf("the request of %s sees the session of %q", want, s.Subject)
					}
				}
				if kind != bySession {
					if c, ok := httpmw.ClaimsFrom[role](r.Context()); !ok || c.Subject != want {
						t.Errorf("the request of %s sees the claims of %q", want, c.Subject)
					}
				}
			}))
			start := make(chan struct{})
			var done sync.WaitGroup
			for i := range n {
				subject := fmt.Sprintf("user-%d", i)
				issued := w.mint(subject)
				token := issued.Token.Reveal()
				if kind != bySession {
					token = w.access(issued.Session)
				}
				r := request(http.MethodGet, apiHost, "Authorization", "Bearer "+token, "X-Subject", subject)
				done.Go(func() {
					<-start
					handler.ServeHTTP(httptest.NewRecorder(), r)
				})
			}
			close(start)
			done.Wait()
			if len(p.seen) != 0 {
				t.Errorf("%d requests were not admitted: %+v", len(p.seen), p.seen)
			}
		})
	}
}

func TestServer_CookieRoundTrip(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cookie *httpmw.Cookie
		start  func(*httptest.Server)
	}{
		"__Host- over TLS":         {newCookie(t, hostCookie), (*httptest.Server).StartTLS},
		"loopback over plain HTTP": {newLoopbackCookie(t, loopbackCookie), (*httptest.Server).Start},
	} {
		w, p := newWorld(t), &probe{TB: t}
		w.cookie = tc.cookie
		s := w.mint(w.subject)
		mux := http.NewServeMux()
		mux.HandleFunc("POST /signin", func(rw http.ResponseWriter, r *http.Request) {
			if err := tc.cookie.Set(rw, r, s.Token, s.Session.ExpiresAt, base); err != nil {
				t.Errorf("%s: Set: %v", name, err)
			}
		})
		mux.HandleFunc("POST /signout", func(rw http.ResponseWriter, r *http.Request) {
			if err := tc.cookie.Clear(rw, r); err != nil {
				t.Errorf("%s: Clear: %v", name, err)
			}
		})
		mux.Handle("GET /", w.middleware(bySession, p)(p.next()))
		server := httptest.NewUnstartedServer(mux)
		tc.start(server)
		browser := server.Client()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		browser.Jar = jar
		for i, step := range []struct {
			method, path string
			want         int
		}{
			{http.MethodGet, "/", http.StatusUnauthorized},
			{http.MethodPost, "/signin", http.StatusOK},
			{http.MethodGet, "/", http.StatusNoContent},
			{http.MethodGet, "/deep/er", http.StatusNoContent},
			{http.MethodPost, "/signout", http.StatusOK},
			{http.MethodGet, "/", http.StatusUnauthorized},
		} {
			r, err := http.NewRequestWithContext(t.Context(), step.method, server.URL+step.path, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			if status, _ := do(t, browser, r); status != step.want {
				t.Errorf("%s: step %d, %s %s: status %d, want %d", name, i, step.method, step.path, status, step.want)
			}
		}
		server.Close()
	}
}

// do sends r and returns the status and the body.
func do(t *testing.T, c *http.Client, r *http.Request) (int, string) {
	t.Helper()
	answer, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := answer.Body.Close(); err != nil {
		t.Error(err)
	}
	return answer.StatusCode, string(body)
}

// echo answers what the package reads from a request as the server hands it on.
func echo(t *testing.T) http.Handler {
	t.Helper()
	c := newCookie(t, hostCookie)
	verdicts := make(map[string]http.Handler, 2)
	for name, build := range guards() {
		guard, err := build(httpmw.GuardConfig{
			Trusted: []string{trustedOrigin}, Audit: audit.Discard(),
			Refuse: func(w http.ResponseWriter, _ *http.Request, reason audit.Reason, _ error) {
				if _, err := fmt.Fprintf(w, "%s guard: %s\n", name, reason); err != nil {
					t.Error(err)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		verdicts[name] = guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := fmt.Fprintf(w, "%s guard: passed\n", name); err != nil {
				t.Error(err)
			}
		}))
	}
	state := func(v keyring.Secret, present bool) string {
		return map[bool]string{false: "absent", true: map[bool]string{false: "usable", true: "unusable"}[v.IsZero()]}[present]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprintf(w, "HTTP/%d.%d\nbearer: %s, %d lines\ncookie: %s, %d lines\n", r.ProtoMajor, r.ProtoMinor, //nolint:gosec // G705: words and numbers of the test, no part of the request
			state(httpmw.Bearer()(r)), len(r.Header["Authorization"]), state(httpmw.FromCookie(c)(r)), len(r.Header["Cookie"])); err != nil {
			t.Error(err)
		}
		verdicts["lenient"].ServeHTTP(w, r)
		verdicts["strict"].ServeHTTP(w, r)
	})
}

func TestServer_HeadersAsSent(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(echo(t))
	defer plain.Close()
	raw := func(lines ...string) string {
		t.Helper()
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", plain.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return roundTrip(t, conn, strings.Join(lines, "\r\n")+"\r\n\r\n")
	}
	const post, end = "POST / HTTP/1.1", "Connection: close"
	v, pair := secret(t, 8), hostCookie+"="+secret(t, 8)
	for _, tc := range []struct {
		why   string
		lines []string
		want  []string
	}{
		{"blanks before the scheme", []string{post, "Host: x", end, "Authorization:  \tBearer " + v + " \t"}, []string{"bearer: usable, 1 lines"}},
		{"a tab after the scheme", []string{post, "Host: x", end, "Authorization: Bearer\t" + v}, []string{"bearer: unusable, 1 lines"}},
		{"two Authorization lines", []string{post, "Host: x", end, "Authorization: Basic " + v, "authorization: Bearer " + v}, []string{"bearer: unusable, 2 lines"}},
		{"two Cookie lines", []string{post, "Host: x", end, "Cookie: " + pair, "cookie: " + pair + v}, []string{"cookie: unusable, 2 lines"}},
		{"one Cookie line", []string{post, "Host: x", end, "Cookie: " + pair}, []string{"cookie: usable, 1 lines"}},
		{"two Origin lines", []string{post, "Host: x", end, "Origin: https://app.example", "origin: https://app.example"}, []string{"lenient guard: origin", "strict guard: origin"}},
		{"two Sec-Fetch-Site lines", []string{post, "Host: x", end, "Origin: https://app.example", "Sec-Fetch-Site: same-origin", "sec-fetch-site: same-origin"}, []string{"lenient guard: fetch_site", "strict guard: fetch_site"}},
		{"a trusted Origin", []string{post, "Host: x", end, "Origin: https://app.example"}, []string{"lenient guard: passed", "strict guard: passed"}},
		{"the own host", []string{post, "Host: x", end, "Origin: https://x"}, []string{"lenient guard: passed", "strict guard: origin"}},
		{"a Host with a port that is none", []string{post, "Host: a:x", end, "Origin: https://a:x"}, []string{"lenient guard: origin", "strict guard: origin"}},
		{"a Host with an escape", []string{post, "Host: a%41", end, "Origin: https://a%41"}, []string{"lenient guard: origin", "strict guard: origin"}},
		{"HTTP/1.0 without a Host", []string{"POST / HTTP/1.0", "Origin: null"}, []string{"HTTP/1.0\n", "lenient guard: origin", "strict guard: origin"}},
	} {
		got := raw(tc.lines...)
		for _, want := range tc.want {
			if !strings.HasPrefix(got, "HTTP/1.") || !strings.Contains(got, want) {
				t.Errorf("%s: the server answered %q, want it to hold %q", tc.why, got, want)
			}
		}
	}

	second := httptest.NewUnstartedServer(echo(t))
	second.EnableHTTP2 = true
	second.StartTLS()
	defer second.Close()
	for _, tc := range []struct {
		why    string
		header http.Header
		want   []string
	}{
		{"a leading blank before the scheme", http.Header{"Authorization": {" Bearer " + v}}, []string{"bearer: usable, 1 lines"}},
		{"two Authorization fields", http.Header{"Authorization": {"Bearer " + v, "Bearer " + v}}, []string{"bearer: unusable, 2 lines"}},
		{"two Origin fields", http.Header{"Origin": {trustedOrigin, trustedOrigin}}, []string{"lenient guard: origin", "strict guard: origin"}},
		{"two cookies of the name", http.Header{"Cookie": {pair, pair + v}}, []string{"cookie: unusable"}},
	} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, second.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		r.Header = tc.header
		_, got := do(t, second.Client(), r)
		for _, want := range append(tc.want, "HTTP/2.0\n") {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the server answered %q, want it to hold %q", tc.why, got, want)
			}
		}
	}
}
