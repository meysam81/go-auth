package httpmw_test

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// otherFamily is a token of another family under the same key, issuer and
// audience: only its typ differs.
func otherFamily(c *jwtx.Config)   { c.Family = "refresh" }
func otherAudience(c *jwtx.Config) { c.Audience = "admin" }
func otherIssuer(c *jwtx.Config)   { c.Issuer = "https://evil.example" }

// tokenRefusals are the tokens both token middlewares refuse. Each names a live
// session, so nothing but the token can be the reason.
func tokenRefusals(tb testing.TB) []row {
	tb.Helper()
	signed := func(why string, n int, edits ...func(*jwtx.Config)) row {
		return row{why: why, prepare: func(w *world) *http.Request {
			s := w.mint(w.subject)
			return authorized("Bearer " + issue(w, accessTokens(edits...), n, jwtx.Claims[role]{Subject: w.subject, SessionID: s.Session.Family}, base))
		}}
	}
	return []row{
		signed("a signature of another key", 1),
		signed("a token of another family", 0, otherFamily),
		signed("a token for another audience", 0, otherAudience),
		signed("a token of another issuer", 0, otherIssuer),
		{why: "an expired token", prepare: func(w *world) *http.Request {
			r := authorized("Bearer " + w.access(w.mint(w.subject).Session))
			w.at(base.Add(maxAccess + leeway))
			return r
		}},
		{why: "a token from the future", prepare: func(w *world) *http.Request {
			r := authorized("Bearer " + w.access(w.mint(w.subject).Session))
			w.at(base.Add(-time.Hour))
			return r
		}},
		{why: "an opaque session token", prepare: func(w *world) *http.Request { return authorized("Bearer " + w.mint(w.subject).Token.Reveal()) }},
		{why: "an opaque session token in the cookie", prepare: func(w *world) *http.Request { return withCookie(w.mint(w.subject).Token.Reveal()) }},
		{why: "a token cut short", prepare: func(w *world) *http.Request {
			token := w.access(w.mint(w.subject).Session)
			return authorized("Bearer " + token[:len(token)-1])
		}},
	}
}

// familyRefusals are good tokens whose session is not.
func familyRefusals() []row {
	about := func(why string, claims func(w *world, s session.Session) jwtx.Claims[role]) row {
		return row{why: why, prepare: func(w *world) *http.Request {
			s := w.mint(w.subject)
			return authorized("Bearer " + issue(w, accessTokens(), 0, claims(w, s.Session), base))
		}}
	}
	return []row{
		about("no sid", func(_ *world, s session.Session) jwtx.Claims[role] { return jwtx.Claims[role]{Subject: s.Subject} }),
		about("an unknown session", func(w *world, s session.Session) jwtx.Claims[role] {
			return jwtx.Claims[role]{Subject: s.Subject, SessionID: base64url(w, 22)}
		}),
		about("another subject's session", func(w *world, s session.Session) jwtx.Claims[role] {
			return jwtx.Claims[role]{Subject: s.Subject, SessionID: w.mint("user-2").Session.Family}
		}),
		about("a revoked session", func(w *world, s session.Session) jwtx.Claims[role] {
			w.revoke(s)
			return jwtx.Claims[role]{Subject: s.Subject, SessionID: s.Family}
		}),
		about("a changed credential", func(w *world, s session.Session) jwtx.Claims[role] {
			w.change()
			return jwtx.Claims[role]{Subject: s.Subject, SessionID: s.Family}
		}),
		{why: "an idle session", prepare: func(w *world) *http.Request {
			s := w.mint(w.subject)
			w.at(base.Add(idle))
			return authorized("Bearer " + issue(w, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject, SessionID: s.Session.Family}, base.Add(idle)))
		}},
	}
}

func tokenAdmissions() []row {
	return []row{
		{why: "a header", prepare: func(w *world) *http.Request { return authorized("Bearer " + w.access(w.mint(w.subject).Session)) }},
		{why: "a cookie", prepare: func(w *world) *http.Request { return withCookie(w.access(w.mint(w.subject).Session)) }},
		{why: "a header, a visit is due", prepare: func(w *world) *http.Request {
			w.at(base.Add(visit))
			return authorized("Bearer " + w.access(w.mint(w.subject).Session))
		}},
		{why: "a token of a session that rotated since", prepare: func(w *world) *http.Request {
			s := w.mint(w.subject)
			if _, err := w.m.Refresh(context.Background(), w.st, w, session.AdmitAll(), s.Token, base); err != nil {
				w.Fatal(err)
			}
			return authorized("Bearer " + w.access(s.Session))
		}},
	}
}

func TestNewAccessMiddleware_Refusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := w.accessConfig(&probe{TB: t})
	for why, edit := range map[string]func(*httpmw.AccessConfig[role]){
		"no Extractors":               func(c *httpmw.AccessConfig[role]) { c.Extractors = nil },
		"a nil extractor":             func(c *httpmw.AccessConfig[role]) { c.Extractors = []httpmw.Extractor{nil} },
		"a nil extractor at last":     func(c *httpmw.AccessConfig[role]) { c.Extractors = []httpmw.Extractor{httpmw.Bearer(), nil} },
		"a nil Verifier":              func(c *httpmw.AccessConfig[role]) { c.Verifier = nil },
		"a zero Verifier":             func(c *httpmw.AccessConfig[role]) { c.Verifier = new(jwtx.Verifier[role]) },
		"a nil Manager":               func(c *httpmw.AccessConfig[role]) { c.Manager = nil },
		"a zero Manager":              func(c *httpmw.AccessConfig[role]) { c.Manager = new(session.Manager) },
		"nil Stores":                  func(c *httpmw.AccessConfig[role]) { c.Stores = nil },
		"nil Unauthorized":            func(c *httpmw.AccessConfig[role]) { c.Unauthorized = nil },
		"a nil function as a Handler": func(c *httpmw.AccessConfig[role]) { c.Unauthorized = http.HandlerFunc(nil) },
		"a nil pointer as a Handler":  func(c *httpmw.AccessConfig[role]) { c.Unauthorized = (*http.ServeMux)(nil) },
		"nil Unavailable":             func(c *httpmw.AccessConfig[role]) { c.Unavailable = nil },
	} {
		cfg := good
		edit(&cfg)
		requireRefusedConfig(t, why)(httpmw.NewAccessMiddleware(cfg))
	}
	// A nil Now is the wall clock, against which these tokens are from the future.
	p := &probe{TB: t}
	cfg := w.accessConfig(p)
	cfg.Now = nil
	m, err := httpmw.NewAccessMiddleware(cfg)
	if err != nil {
		t.Fatalf("a nil Now is refused: %v", err)
	}
	s := w.mint(w.subject)
	if o := p.send(m, authorized("Bearer "+w.access(s.Session))); o.how != refused {
		t.Errorf("a token of 2100 with the wall clock: %s, want it refused", o.how)
	}
	current := issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject, SessionID: s.Session.Family}, time.Now())
	if o := p.send(m, authorized("Bearer "+current)); o.how != admitted {
		t.Errorf("a token of today with the wall clock: %s, error %v, want it admitted", o.how, o.err)
	}
	cfg = w.accessConfig(p)
	m, err = httpmw.NewAccessMiddleware(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Extractors[0] = func(*http.Request) (keyring.Secret, bool) { return keyring.Secret{}, true }
	if o := p.send(m, authorized("Bearer "+w.access(s.Session))); o.how != admitted {
		t.Errorf("after the caller edited its slice: %s, want it admitted", o.how)
	}
}

func TestNewStateless_Refusals(t *testing.T) {
	t.Parallel()
	w := newWorld(t, stateless)
	good := w.statelessConfig(&probe{TB: t})
	for why, edit := range map[string]func(*httpmw.StatelessConfig[role]){
		"no Extractors":               func(c *httpmw.StatelessConfig[role]) { c.Extractors = nil },
		"a nil extractor":             func(c *httpmw.StatelessConfig[role]) { c.Extractors = []httpmw.Extractor{nil} },
		"a nil extractor at last":     func(c *httpmw.StatelessConfig[role]) { c.Extractors = []httpmw.Extractor{httpmw.Bearer(), nil} },
		"a nil Verifier":              func(c *httpmw.StatelessConfig[role]) { c.Verifier = nil },
		"a zero Verifier":             func(c *httpmw.StatelessConfig[role]) { c.Verifier = new(jwtx.Verifier[role]) },
		"a nil Manager":               func(c *httpmw.StatelessConfig[role]) { c.Manager = nil },
		"a zero Manager":              func(c *httpmw.StatelessConfig[role]) { c.Manager = new(session.Manager) },
		"nil Unauthorized":            func(c *httpmw.StatelessConfig[role]) { c.Unauthorized = nil },
		"a nil function as a Handler": func(c *httpmw.StatelessConfig[role]) { c.Unauthorized = http.HandlerFunc(nil) },
		"a nil pointer as a Handler":  func(c *httpmw.StatelessConfig[role]) { c.Unauthorized = (*http.ServeMux)(nil) },
	} {
		cfg := good
		edit(&cfg)
		requireRefusedConfig(t, why)(httpmw.NewStatelessAccessMiddleware(cfg))
	}
	p := &probe{TB: t}
	cfg := w.statelessConfig(p)
	cfg.Now = nil
	m, err := httpmw.NewStatelessAccessMiddleware(cfg)
	if err != nil {
		t.Fatalf("a nil Now is refused: %v", err)
	}
	for want, now := range map[string]time.Time{refused: base, admitted: time.Now()} {
		token := issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject}, now)
		if o := p.send(m, authorized("Bearer "+token)); o.how != want {
			t.Errorf("a token of %d with the wall clock: %s, want %s", now.Year(), o.how, want)
		}
	}
}

func TestNewAccessMiddleware_RefusesStateless(t *testing.T) {
	t.Parallel()
	requireRefusedConfig(t, "a Stateless manager")(httpmw.NewAccessMiddleware(newWorld(t, stateless).accessConfig(&probe{TB: t})))
}

func TestNewStateless_RefusesLiveManager(t *testing.T) {
	t.Parallel()
	// The lag of LiveSessions is a bound too, and no token is that short.
	for _, lag := range []time.Duration{0, time.Minute} {
		w := newWorld(t, func(c *session.Config) { c.Revocation = session.LiveSessions(lag) })
		cfg := w.statelessConfig(&probe{TB: t})
		cfg.Verifier = newVerifier(t, accessTokens(func(c *jwtx.Config) { c.Lifetime = time.Second }))
		requireRefusedConfig(t, "a LiveSessions manager")(httpmw.NewStatelessAccessMiddleware(cfg))
	}
}

// The manager promises that an ended session stops working within its bound; a
// verifier that takes longer tokens breaks the promise.
func TestNewStateless_RefusesLongerVerifier(t *testing.T) {
	t.Parallel()
	w := newWorld(t, stateless)
	for longest, accepted := range map[time.Duration]bool{
		time.Second: true, maxAccess - time.Second: true, maxAccess: true, maxAccess + time.Second: false, time.Hour: false,
	} {
		for _, leeway := range []time.Duration{0, time.Minute} {
			cfg := w.statelessConfig(&probe{TB: t})
			cfg.Verifier = newVerifier(t, accessTokens(func(c *jwtx.Config) { c.Lifetime, c.Leeway = longest, leeway }))
			m, err := httpmw.NewStatelessAccessMiddleware(cfg)
			if accepted && (err != nil || m == nil) {
				t.Errorf("tokens of %v and a leeway of %v: %v, want them accepted", longest, leeway, err)
			}
			if !accepted {
				requireRefusedConfig(t, "tokens of "+longest.String())(m, err)
			}
		}
	}
}

func TestAccess_Admits(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{byAccess, byStateless} {
		w, p := newWorldFor(t, kind), &probe{TB: t}
		s := w.mint(w.subject)
		token := w.access(s.Session)
		for from, r := range map[string]*http.Request{"header": authorized("Bearer " + token), "cookie": withCookie(token)} {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, "caller"))
			o := p.send(w.middleware(kind, p), r)
			if o.how != admitted {
				t.Fatalf("%s: %s: %s, error %v", kind, from, o.how, o.err)
			}
			requireSameRequest(t, r, o.r)
			want, err := newVerifier(t, accessTokens()).Verify(keyring.NewSecret(token), base)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := httpmw.ClaimsFrom[role](o.r.Context()); !ok || got.Custom.Role != "reader" || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s: ClaimsFrom answers %+v, %v, want %+v", kind, from, got, ok, want)
			}
			if kind == byStateless {
				continue
			}
			wantSession, err := w.m.VerifyFamily(context.Background(), w.st, w, s.Session.Family, w.subject, base)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := httpmw.SessionFrom(o.r.Context()); !ok || got.Subject != w.subject || !reflect.DeepEqual(got, wantSession) {
				t.Errorf("%s: %s: SessionFrom answers %+v, %v, want %+v", kind, from, got, ok, wantSession)
			}
		}
	}
}

// The token's methods are as old as the token; the record's are current.
func TestAccess_SessionRecordIsCurrent(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t), &probe{TB: t}
	s := w.mint(w.subject)
	token := issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject, SessionID: s.Session.Family, Methods: []amr.Method{amr.PWD, amr.HWK, amr.MFA}}, base)
	o := p.send(w.middleware(byAccess, p), authorized("Bearer "+token))
	got, _ := httpmw.SessionFrom(o.r.Context())
	if o.how != admitted || !reflect.DeepEqual(got.Methods, []amr.Method{amr.PWD}) {
		t.Errorf("%s with the methods %v, want those of the record", o.how, got.Methods)
	}
}

func TestAccess_ClaimsWithoutSidRefused(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t), &probe{TB: t}
	w.mint(w.subject)
	w.forget()
	token := issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject}, base)
	if o := p.send(w.middleware(byAccess, p), authorized("Bearer "+token)); o.how != refused {
		t.Errorf("%s, want it refused", o.how)
	}
	if n := w.opened.Load(); n != 0 || w.st.made() != 0 {
		t.Errorf("the stores were opened %d times and called %d times, want neither", n, w.st.made())
	}
}

// F-02: a refresh token presented as an access token, under the same key.
func TestAccess_RefreshTokenRefused(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{byAccess, byStateless} {
		w, p := newWorldFor(t, kind), &probe{TB: t}
		s := w.mint(w.subject)
		claims := jwtx.Claims[role]{Subject: w.subject, SessionID: s.Session.Family}
		w.forget()
		for why, given := range map[string]string{
			"a refresh token":              issue(t, accessTokens(otherFamily), 0, claims, base),
			"a token for another audience": issue(t, accessTokens(otherAudience), 0, claims, base),
			"an opaque session token":      s.Token.Reveal(),
		} {
			for _, r := range []*http.Request{authorized("Bearer " + given), withCookie(given)} {
				if o := p.send(w.middleware(kind, p), r); o.how != refused {
					t.Errorf("%s: %s: %s, want it refused", kind, why, o.how)
				}
			}
		}
		if n := w.opened.Load(); n != 0 || w.st.made() != 0 {
			t.Errorf("%s: the stores were opened %d times and called %d times, want neither", kind, n, w.st.made())
		}
		if o := p.send(w.middleware(kind, p), authorized("Bearer "+issue(t, accessTokens(), 0, claims, base))); o.how != admitted {
			t.Errorf("%s: the access token of the same claims: %s, want it admitted", kind, o.how)
		}
	}
}

func TestAccess_RevokedFamilyRefused(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t), &probe{TB: t}
	m := w.middleware(byAccess, p)
	s := w.mint(w.subject)
	r := authorized("Bearer " + w.access(s.Session))
	if o := p.send(m, r); o.how != admitted {
		t.Fatalf("before the revoke: %s, error %v", o.how, o.err)
	}
	w.revoke(s.Session)
	if o := p.send(m, r); o.how != refused {
		t.Errorf("between two requests: %s, want it refused", o.how)
	}
	gone := w.mint(w.subject)
	w.revoke(gone.Session)
	if o := p.send(m, authorized("Bearer "+w.access(gone.Session))); o.how != refused {
		t.Errorf("before the first request: %s, want it refused", o.how)
	}
}

func TestAccess_SubjectMismatchRefused(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t), &probe{TB: t}
	a, b := w.mint("user-a").Session, w.mint("user-b").Session
	for _, tc := range []struct{ subject, family, want string }{
		{"user-a", a.Family, admitted}, {"user-b", b.Family, admitted}, {"user-a", b.Family, refused}, {"user-b", a.Family, refused},
	} {
		token := issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: tc.subject, SessionID: tc.family}, base)
		if o := p.send(w.middleware(byAccess, p), authorized("Bearer "+token)); o.how != tc.want {
			t.Errorf("sub %s, the session of a %v: %s, want %s", tc.subject, tc.family == a.Family, o.how, tc.want)
		}
	}
}

// Two instants would let a token be judged before its expiry and its session
// after it, or the reverse.
func TestAccess_OneInstantPerRequest(t *testing.T) {
	t.Parallel()
	for _, kind := range kinds() {
		w, p := newWorldFor(t, kind), &probe{TB: t}
		r := admissions(t, kind)[0].prepare(w)
		asked := 0
		w.clock = func() time.Time {
			asked++
			return base.Add(time.Duration(asked-1) * idle)
		}
		if o := p.send(w.middleware(kind, p), r); o.how != admitted || asked != 1 {
			t.Errorf("%s: %s after the clock was asked %d times, want it admitted after one", kind, o.how, asked)
		}
	}
}

func TestStateless_ReadsNoStore(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t, stateless), &probe{TB: t}
	s := w.mint(w.subject)
	token := w.access(s.Session)
	w.revoke(s.Session)
	w.forget()
	for why, given := range map[string]string{
		"a revoked session": token,
		"no sid":            issue(t, accessTokens(), 0, jwtx.Claims[role]{Subject: w.subject}, base),
	} {
		o := p.send(w.middleware(byStateless, p), authorized("Bearer "+given))
		if o.how != admitted {
			t.Errorf("%s: %s, want it admitted", why, o.how)
			continue
		}
		if c, ok := httpmw.ClaimsFrom[role](o.r.Context()); !ok || c.Subject != w.subject {
			t.Errorf("%s: ClaimsFrom answers %+v, %v", why, c, ok)
		}
		if _, ok := httpmw.SessionFrom(o.r.Context()); ok {
			t.Errorf("%s: SessionFrom answers", why)
		}
	}
	if n := w.opened.Load(); n != 0 || w.st.made() != 0 {
		t.Errorf("the stores were opened %d times and called %d times, want neither", n, w.st.made())
	}
}

func TestStateless_UntilExpiryPlusLeeway(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t, stateless), &probe{TB: t}
	r := authorized("Bearer " + w.access(w.mint(w.subject).Session))
	end := base.Add(maxAccess + leeway)
	for now, want := range map[time.Time]string{base: admitted, base.Add(maxAccess): admitted, end.Add(-1): admitted, end: refused, end.Add(1): refused} {
		w.at(now)
		if o := p.send(w.middleware(byStateless, p), r); o.how != want {
			t.Errorf("%v from the end: %s, want %s", now.Sub(end), o.how, want)
		}
	}
}

// Against the zero time every expiry lies ahead.
func TestStateless_ZeroClockRefuses(t *testing.T) {
	t.Parallel()
	w, p := newWorld(t, stateless), &probe{TB: t}
	r := authorized("Bearer " + w.access(w.mint(w.subject).Session))
	w.at(time.Time{})
	if o := p.send(w.middleware(byStateless, p), r); o.how != refused {
		t.Errorf("%s, want it refused", o.how)
	}
}

func TestClaimsFrom_OtherType(t *testing.T) {
	t.Parallel()
	type twin struct {
		Role string `json:"role"`
	}
	type other struct{ N int }
	for _, kind := range []string{byAccess, byStateless} {
		w, p := newWorldFor(t, kind), &probe{TB: t}
		o := p.send(w.middleware(kind, p), authorized("Bearer "+w.access(w.mint(w.subject).Session)))
		ctx := o.r.Context()
		if _, ok := httpmw.ClaimsFrom[role](ctx); !ok {
			t.Errorf("%s: no claims of the verifier's type", kind)
		}
		if c, ok := httpmw.ClaimsFrom[twin](ctx); ok || !reflect.DeepEqual(c, jwtx.Claims[twin]{}) {
			t.Errorf("%s: a type with the same fields: %+v, %v", kind, c, ok)
		}
		if c, ok := httpmw.ClaimsFrom[other](ctx); ok || !reflect.DeepEqual(c, jwtx.Claims[other]{}) {
			t.Errorf("%s: another type: %+v, %v", kind, c, ok)
		}
	}
	if c, ok := httpmw.ClaimsFrom[role](t.Context()); ok || !reflect.DeepEqual(c, jwtx.Claims[role]{}) {
		t.Errorf("an empty context: %+v, %v", c, ok)
	}
	w, p := newWorld(t), &probe{TB: t}
	o := p.send(w.middleware(bySession, p), withCookie(w.mint(w.subject).Token.Reveal()))
	if _, ok := httpmw.ClaimsFrom[role](o.r.Context()); ok {
		t.Error("behind the session middleware: ClaimsFrom answers")
	}
}
