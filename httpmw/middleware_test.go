package httpmw_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

func kinds() []string { return []string{bySession, byAccess, byStateless} }

// row is one request against a world of its own.
type row struct {
	why     string
	prepare func(w *world) *http.Request
	call    string // of an outage: what fails, and must have been called
	cause   error  // of an outage: what the error must still match
	closed  bool   // of an outage: no store may be opened
}

// base64url returns n random characters of the alphabet of an opaque token.
func base64url(tb testing.TB, n int) string {
	tb.Helper()
	return strings.ReplaceAll(secret(tb, n), ".", "x")
}

// refusals are the requests the named middleware answers with Unauthorized.
func refusals(tb testing.TB, kind string) []row {
	tb.Helper()
	constant := func(why string, r *http.Request) row {
		return row{why: why, prepare: func(*world) *http.Request { return r }}
	}
	v, headers := secret(tb, 43), unusableBearers(tb)
	rows := make([]row, 0, 2*len(headers))
	rows = append(rows,
		constant("no credential", request(http.MethodGet, apiHost)),
		constant("another scheme", authorized("Basic "+v)),
		constant("another cookie", request(http.MethodGet, apiHost, "Cookie", "a="+v)),
		constant("two Authorization headers", authorized("Bearer "+v, "Bearer "+v)),
		constant("an empty cookie", withCookie("")),
		constant("a cookie outside the alphabet", withCookie("a,b")),
		constant("a quoted cookie", withCookie(`"`+v+`"`)),
		constant("an oversized cookie", withCookie(secret(tb, 3073))),
		constant("two cookies", withCookie(v+"; "+hostCookie+"="+v)),
	)
	for i, line := range headers {
		rows = append(rows, constant(fmt.Sprintf("unusable bearer header %d", i), authorized(line)))
	}
	switch kind {
	case bySession:
		rows = append(rows, sessionRefusals(tb)...)
	case byAccess:
		rows = append(rows, append(tokenRefusals(tb), familyRefusals()...)...)
	case byStateless:
		rows = append(rows, tokenRefusals(tb)...)
	default:
		tb.Fatalf("no middleware %q", kind)
	}
	return rows
}

func sessionRefusals(tb testing.TB) []row {
	tb.Helper()
	rows := make([]row, 0, 14)
	rows = append(rows,
		row{why: "an unknown session", prepare: func(*world) *http.Request { return withCookie(base64url(tb, 43)) }},
		row{why: "a short token", prepare: func(*world) *http.Request { return withCookie(base64url(tb, 21)) }},
		row{why: "a long token", prepare: func(*world) *http.Request { return withCookie(base64url(tb, 129)) }},
		row{why: "a token outside base64url", prepare: func(*world) *http.Request { return withCookie(base64url(tb, 42) + ".") }},
	)
	for why, end := range map[string]func(w *world, s *session.Issued){
		"a rotated token": func(w *world, s *session.Issued) {
			if _, err := w.m.Refresh(context.Background(), w.st, w, session.AdmitAll(), s.Token, base); err != nil {
				w.Fatal(err)
			}
		},
		"a revoked session":    func(w *world, s *session.Issued) { w.revoke(s.Session) },
		"an expired session":   func(w *world, _ *session.Issued) { w.at(base.Add(lifetime)) },
		"an idle session":      func(w *world, _ *session.Issued) { w.at(base.Add(idle)) },
		"a changed credential": func(w *world, _ *session.Issued) { w.change() },
	} {
		for from, carry := range map[string]func(string) *http.Request{
			"in the cookie": withCookie,
			"in the header": func(v string) *http.Request { return authorized("Bearer " + v) },
		} {
			rows = append(rows, row{why: why + " " + from, prepare: func(w *world) *http.Request {
				s := w.mint(w.subject)
				end(w, &s)
				return carry(s.Token.Reveal())
			}})
		}
	}
	return rows
}

// admissions are requests the named middleware admits.
func admissions(tb testing.TB, kind string) []row {
	tb.Helper()
	switch kind {
	case bySession:
		return []row{
			{why: "a cookie", prepare: func(w *world) *http.Request { return withCookie(w.mint(w.subject).Token.Reveal()) }},
			{why: "a header", prepare: func(w *world) *http.Request { return authorized("Bearer " + w.mint(w.subject).Token.Reveal()) }},
			{why: "a cookie, a visit is due", prepare: func(w *world) *http.Request {
				w.at(base.Add(visit))
				return withCookie(w.mint(w.subject).Token.Reveal())
			}},
		}
	case byAccess, byStateless:
		return tokenAdmissions()
	default:
		tb.Fatalf("no middleware %q", kind)
		return nil
	}
}

// causes are the errors a store can fail with: a plain one, and ones that wrap a
// sentinel a middleware compares.
func causes() map[string]error {
	return map[string]error{
		"a plain error":           errDown,
		"a wrapped refusal":       fmt.Errorf("%w: %w", errDown, session.ErrInvalidSession),
		"a wrapped token refusal": fmt.Errorf("%w: %w", errDown, jwtx.ErrInvalidToken),
		"a wrapped log failure":   fmt.Errorf("%w: %w", errDown, audit.ErrNotRecorded),
	}
}

// outages are the requests the named middleware answers with Unavailable.
func outages(tb testing.TB, kind string) []row {
	tb.Helper()
	carry := func(w *world) *http.Request { return admissions(tb, kind)[0].prepare(w) }
	calls := map[string][]string{bySession: {"Lookup", "CredentialState", "Touch"}, byAccess: {"Get", "CredentialState", "Touch"}}[kind]
	var rows []row
	for why, err := range causes() {
		// A cause that carries a sentinel of any package is kept as text.
		kept := err
		if errors.Is(err, session.ErrInvalidSession) || errors.Is(err, jwtx.ErrInvalidToken) || errors.Is(err, audit.ErrNotRecorded) {
			kept = nil
		}
		rows = append(rows, row{why: "Stores fails with " + why, cause: err, prepare: func(w *world) *http.Request {
			r := carry(w)
			w.stores = func(*http.Request) (session.Store, session.CredentialReader, error) { return nil, nil, err }
			return r
		}})
		for _, call := range calls {
			rows = append(rows, row{why: call + " fails with " + why, call: call, cause: kept, prepare: func(w *world) *http.Request {
				r := carry(w)
				w.at(base.Add(visit)) // so that Touch is called, while an access token lives
				w.st.fail[call] = err
				return r
			}})
		}
	}
	return append(rows,
		row{why: "Stores answers nothing and no error", prepare: func(w *world) *http.Request {
			r := carry(w)
			w.stores = func(*http.Request) (session.Store, session.CredentialReader, error) { return nil, nil, nil }
			return r
		}},
		row{why: "Stores answers no reader", prepare: func(w *world) *http.Request {
			r := carry(w)
			w.stores = func(*http.Request) (session.Store, session.CredentialReader, error) { return w.st, nil, nil }
			return r
		}},
		row{why: "the request was canceled", call: calls[0], cause: context.Canceled, prepare: func(w *world) *http.Request {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return carry(w).WithContext(ctx)
		}},
		row{why: "the clock answers the zero time", closed: kind == byAccess, prepare: func(w *world) *http.Request {
			r := carry(w)
			w.at(time.Time{})
			return r
		}},
	)
}

// Handlers of the kinds that can be nil, and of one that cannot.
type (
	mapHandler   map[string]int
	sliceHandler []int
	chanHandler  chan int
	valueHandler struct{ status int }
)

func (mapHandler) ServeHTTP(http.ResponseWriter, *http.Request)         {}
func (sliceHandler) ServeHTTP(http.ResponseWriter, *http.Request)       {}
func (chanHandler) ServeHTTP(http.ResponseWriter, *http.Request)        {}
func (h valueHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(h.status) }

func TestNewSessionMiddleware_Refusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := w.sessionConfig(&probe{TB: t})
	for why, edit := range map[string]func(*httpmw.SessionConfig){
		"no Extractors":               func(c *httpmw.SessionConfig) { c.Extractors = nil },
		"empty Extractors":            func(c *httpmw.SessionConfig) { c.Extractors = []httpmw.Extractor{} },
		"a nil extractor":             func(c *httpmw.SessionConfig) { c.Extractors = []httpmw.Extractor{nil} },
		"a nil extractor at last":     func(c *httpmw.SessionConfig) { c.Extractors = []httpmw.Extractor{httpmw.Bearer(), nil} },
		"the cookie that was not":     func(c *httpmw.SessionConfig) { c.Extractors = []httpmw.Extractor{httpmw.FromCookie(nil)} },
		"a nil Manager":               func(c *httpmw.SessionConfig) { c.Manager = nil },
		"a zero Manager":              func(c *httpmw.SessionConfig) { c.Manager = new(session.Manager) },
		"nil Stores":                  func(c *httpmw.SessionConfig) { c.Stores = nil },
		"nil Unauthorized":            func(c *httpmw.SessionConfig) { c.Unauthorized = nil },
		"a nil function as a Handler": func(c *httpmw.SessionConfig) { c.Unauthorized = http.HandlerFunc(nil) },
		"a nil pointer as a Handler":  func(c *httpmw.SessionConfig) { c.Unauthorized = (*http.ServeMux)(nil) },
		"a nil map as a Handler":      func(c *httpmw.SessionConfig) { c.Unauthorized = mapHandler(nil) },
		"a nil slice as a Handler":    func(c *httpmw.SessionConfig) { c.Unauthorized = sliceHandler(nil) },
		"a nil channel as a Handler":  func(c *httpmw.SessionConfig) { c.Unauthorized = chanHandler(nil) },
		"nil Unavailable":             func(c *httpmw.SessionConfig) { c.Unavailable = nil },
	} {
		cfg := good
		edit(&cfg)
		requireRefusedConfig(t, why)(httpmw.NewSessionMiddleware(cfg))
	}
	for _, h := range []http.Handler{valueHandler{}, mapHandler{}, sliceHandler{}, make(chanHandler)} {
		cfg := good
		cfg.Unauthorized = h
		if _, err := httpmw.NewSessionMiddleware(cfg); err != nil {
			t.Errorf("a %T as the Handler: %v", h, err)
		}
	}
	// A nil Now is the wall clock, against which this session begins in 2100.
	p := &probe{TB: t}
	cfg := w.sessionConfig(p)
	cfg.Now = nil
	m, err := httpmw.NewSessionMiddleware(cfg)
	if err != nil {
		t.Fatalf("a nil Now is refused: %v", err)
	}
	if o := p.send(m, withCookie(w.mint(w.subject).Token.Reveal())); o.how != admitted {
		t.Errorf("with the wall clock: %s, want it admitted", o.how)
	}
	// The middleware keeps no hold of the slice.
	cfg = w.sessionConfig(p)
	m, err = httpmw.NewSessionMiddleware(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Extractors[0] = func(*http.Request) (keyring.Secret, bool) { return keyring.Secret{}, true }
	cfg.Extractors[1] = nil
	if o := p.send(m, withCookie(w.mint(w.subject).Token.Reveal())); o.how != admitted {
		t.Errorf("after the caller edited its slice: %s, want it admitted", o.how)
	}
}

// requireRefusedConfig requires an error of the package and no middleware.
func requireRefusedConfig(t *testing.T, why string) func(func(http.Handler) http.Handler, error) {
	t.Helper()
	return func(m func(http.Handler) http.Handler, err error) {
		t.Helper()
		if err == nil || m != nil {
			t.Errorf("%s: accepted", why)
			return
		}
		if !strings.HasPrefix(err.Error(), "httpmw: ") || errors.Is(err, session.ErrInvalidSession) || errors.Is(err, jwtx.ErrInvalidToken) {
			t.Errorf("%s: error %q does not name the package, or matches a sentinel", why, err)
		}
	}
}

// requireSameRequest requires that the handler got the request that came in,
// with a longer context and nothing else changed.
func requireSameRequest(t *testing.T, in, got *http.Request) {
	t.Helper()
	if got.Context().Value(ctxKey{}) != "caller" {
		t.Error("the handler does not see the caller's context values")
	}
	if same := got.WithContext(in.Context()); !reflect.DeepEqual(same, in) {
		t.Errorf("the handler got the request %+v, want %+v", same, in)
	}
}

func TestSessionMiddleware_Admits(t *testing.T) {
	t.Parallel()
	for mode, edit := range map[string]func(*session.Config){"live": func(*session.Config) {}, "stateless": stateless} {
		for _, tc := range admissions(t, bySession) {
			w, p := newWorld(t, edit), &probe{TB: t}
			r := tc.prepare(w)
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, "caller"))
			o := p.send(w.middleware(bySession, p), r)
			if o.how != admitted {
				t.Fatalf("%s: %s: %s, error %v", mode, tc.why, o.how, o.err)
			}
			got, ok := httpmw.SessionFrom(o.r.Context())
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if token == "" {
				token = strings.TrimPrefix(r.Header.Get("Cookie"), hostCookie+"=")
			}
			want, err := w.m.Verify(context.Background(), w.st, w, keyring.NewSecret(token), w.clock())
			if err != nil {
				t.Fatal(err)
			}
			if !ok || got.Subject != w.subject || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s: SessionFrom answers %+v, %v, want %+v", mode, tc.why, got, ok, want)
			}
			requireSameRequest(t, r, o.r)
		}
	}
}

func TestExtractors_FirstPresentDecides(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	byCookie, byHeader := w.mint("cookie-user").Token.Reveal(), w.mint("header-user").Token.Reveal()
	const (
		none = iota
		good
		broken
	)
	for _, cookieFirst := range []bool{true, false} {
		for cookieState := none; cookieState <= broken; cookieState++ {
			for headerState := none; headerState <= broken; headerState++ {
				var header []string
				if cookieState != none {
					header = append(header, "Cookie", hostCookie+"="+[]string{"", byCookie, "a,b"}[cookieState])
				}
				if headerState != none {
					header = append(header, "Authorization", "Bearer "+[]string{"", byHeader, "a,b"}[headerState])
				}
				var asked [2]int
				count := func(i int, e httpmw.Extractor) httpmw.Extractor {
					return func(r *http.Request) (keyring.Secret, bool) { asked[i]++; return e(r) }
				}
				states, subjects := []int{cookieState, headerState}, []string{"cookie-user", "header-user"}
				from := []httpmw.Extractor{httpmw.FromCookie(w.cookie), httpmw.Bearer()}
				if !cookieFirst {
					states[0], states[1] = states[1], states[0]
					subjects[0], subjects[1] = subjects[1], subjects[0]
					from[0], from[1] = from[1], from[0]
				}
				p := &probe{TB: t}
				cfg := w.sessionConfig(p)
				cfg.Extractors = []httpmw.Extractor{count(0, from[0]), count(1, from[1])}
				m, err := httpmw.NewSessionMiddleware(cfg)
				if err != nil {
					t.Fatal(err)
				}
				decides := 0
				if states[0] == none {
					decides = 1
				}
				want := map[int]string{none: refused, good: admitted, broken: refused}[states[decides]]
				o := p.send(m, request(http.MethodGet, apiHost, header...))
				s, _ := httpmw.SessionFrom(o.r.Context())
				if o.how != want || want == admitted && s.Subject != subjects[decides] {
					t.Errorf("cookie first %v, states %v: %s as %q, want %s as %s", cookieFirst, states, o.how, s.Subject, want, subjects[decides])
				}
				if asked != [2]int{1, decides} {
					t.Errorf("cookie first %v, states %v: the extractors were asked %v times", cookieFirst, states, asked)
				}
			}
		}
	}
	// A value that is not there is no value.
	p := &probe{TB: t}
	cfg := w.sessionConfig(p)
	cfg.Extractors = []httpmw.Extractor{func(*http.Request) (keyring.Secret, bool) { return keyring.NewSecret(byCookie), false }}
	m, err := httpmw.NewSessionMiddleware(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if o := p.send(m, request(http.MethodGet, apiHost)); o.how != refused {
		t.Errorf("a value beside present false: %s, want it refused", o.how)
	}
}

// A request that is a bearer request to one layer, one that lifts its CSRF check
// for them, must not authenticate by cookie at the next.
func TestExtractors_BrokenBearerDoesNotFallBackToCookie(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t), &probe{TB: t}
	m, cookie := w.middleware(bySession, p), hostCookie+"="+w.mint(w.subject).Token.Reveal()
	if o := p.send(m, request(http.MethodGet, apiHost, "Cookie", cookie)); o.how != admitted {
		t.Fatalf("the cookie alone: %s", o.how)
	}
	w.forget()
	for _, line := range unusableBearers(t) {
		if o := p.send(m, request(http.MethodGet, apiHost, "Cookie", cookie, "Authorization", line)); o.how != refused {
			t.Errorf("%.40q beside a valid cookie: %s, want it refused", line, o.how)
		}
	}
	if o := p.send(m, request(http.MethodGet, apiHost, "Cookie", cookie, "Authorization", "Bearer "+secret(t, 8), "Authorization", "Basic "+secret(t, 8))); o.how != refused {
		t.Errorf("two headers beside a valid cookie: %s, want it refused", o.how)
	}
	if n := w.opened.Load(); n != 0 || w.st.made() != 0 {
		t.Errorf("the stores were opened %d times and called %d times, want neither", n, w.st.made())
	}
}

// Whoever probes learns nothing of why: every failure to authenticate is one
// answer. That one handler ran, with the request that came in and an untouched
// response, is what send requires of every row.
func TestMiddleware_OneUnauthorizedAnswer(t *testing.T) {
	t.Parallel()
	for _, kind := range kinds() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			for _, tc := range refusals(t, kind) {
				w, p := newWorldFor(t, kind), &probe{TB: t}
				r := tc.prepare(w)
				if o := p.send(w.middleware(kind, p), r); o.how != refused {
					t.Errorf("%s: %s, error %v, want it refused", tc.why, o.how, o.err)
				}
			}
			for _, tc := range admissions(t, kind) {
				w, p := newWorldFor(t, kind), &probe{TB: t}
				r := tc.prepare(w)
				if o := p.send(w.middleware(kind, p), r); o.how != admitted {
					t.Errorf("%s: %s, error %v, want it admitted", tc.why, o.how, o.err)
				}
			}
		})
	}
}

// An outage answered as a refusal would sign every user out.
func TestMiddleware_StoreOutageIsUnavailable(t *testing.T) {
	t.Parallel()
	for _, kind := range kinds() {
		if kind == byStateless {
			continue // it opens no store
		}
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			for _, tc := range outages(t, kind) {
				w, p := newWorldFor(t, kind), &probe{TB: t}
				r := tc.prepare(w)
				w.forget()
				o := p.send(w.middleware(kind, p), r)
				if o.how != unavailable {
					t.Errorf("%s: %s, want it unavailable", tc.why, o.how)
					continue
				}
				if tc.cause != nil && !errors.Is(o.err, tc.cause) {
					t.Errorf("%s: the error %q does not match its cause", tc.why, o.err)
				}
				if n := w.opened.Load(); tc.closed != (n == 0) {
					t.Errorf("%s: the stores were opened %d times", tc.why, n)
				}
				if tc.call != "" && w.st.made(tc.call) != 1 {
					t.Errorf("%s: %s was called %d times, want once", tc.why, tc.call, w.st.made(tc.call))
				}
			}
		})
	}
}

// A refusal stands when its event cannot be recorded, and stays a refusal.
func TestLog_FailureKeepsRefusal(t *testing.T) {
	t.Parallel()
	for name, build := range guards() {
		guard, err := build(httpmw.GuardConfig{
			Trusted: []string{trustedOrigin}, Audit: &recorder{err: errDown},
			Refuse: func(w http.ResponseWriter, _ *http.Request, _ audit.Reason, _ error) {
				w.WriteHeader(http.StatusForbidden)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s guard: the handler ran", name) })).
			ServeHTTP(w, request(http.MethodPost, apiHost, "Origin", "https://evil.example"))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s guard: status %d, want 403", name, w.Code)
		}
	}
	w, p := newWorld(t), &probe{TB: t}
	s := w.mint(w.subject)
	w.revoke(s.Session)
	w.log.err = errDown
	if _, err := w.m.Verify(t.Context(), w.st, w, s.Token, base); !errors.Is(err, audit.ErrNotRecorded) || !errors.Is(err, session.ErrInvalidSession) {
		t.Fatalf("the manager answers %v, want a refusal that was not recorded", err)
	}
	if o := p.send(w.middleware(bySession, p), withCookie(s.Token.Reveal())); o.how != refused {
		t.Errorf("a revoked session: %s, error %v, want it refused", o.how, o.err)
	}
	if o := p.send(w.middleware(byAccess, p), authorized("Bearer "+w.access(s.Session))); o.how != refused {
		t.Errorf("an access token of a revoked session: %s, error %v, want it refused", o.how, o.err)
	}
	if got := w.log.all(); len(got) == 0 {
		t.Error("nothing was sent to the logger")
	}
}

func TestSessionMiddleware_ExpiryBoundary(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t, func(c *session.Config) { c.Idle, c.TouchEvery = c.Lifetime, session.NoTouch }), &probe{TB: t}
	m, s := w.middleware(bySession, p), w.mint(w.subject)
	for _, tc := range []struct {
		now  time.Time
		want string
	}{
		{s.Session.ExpiresAt.Add(-time.Microsecond), admitted},
		{s.Session.ExpiresAt, refused},
		{s.Session.ExpiresAt.Add(time.Hour), refused},
		{base.Add(-time.Hour), admitted},
	} {
		w.at(tc.now)
		if o := p.send(m, withCookie(s.Token.Reveal())); o.how != tc.want {
			t.Errorf("at the expiry %+v: %s, want %s", tc.now.Sub(s.Session.ExpiresAt), o.how, tc.want)
		}
	}
}

func TestSessionFrom_Absent(t *testing.T) {
	t.Parallel()
	if s, ok := httpmw.SessionFrom(t.Context()); ok || !reflect.DeepEqual(s, session.Session{}) {
		t.Errorf("an empty context: %+v, %v", s, ok)
	}
	w, p := newWorld(t, stateless), &probe{TB: t}
	r := authorized("Bearer " + w.access(w.mint(w.subject).Session))
	o := p.send(w.middleware(byStateless, p), r)
	if o.how != admitted {
		t.Fatalf("a good token: %s", o.how)
	}
	if s, ok := httpmw.SessionFrom(o.r.Context()); ok || !reflect.DeepEqual(s, session.Session{}) {
		t.Errorf("behind the stateless middleware: %+v, %v", s, ok)
	}
}
