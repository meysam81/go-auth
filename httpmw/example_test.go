package httpmw_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// app stands for an application: its stores, its session manager and its cookie.
type app struct {
	sessions *sessiontest.MemoryStore // a database in production
	manager  *session.Manager
	cookie   *httpmw.Cookie
}

// must ends an example that could not be set up.
func must[V any](v V, err error) V {
	if err != nil {
		panic(err)
	}
	return v
}

func newApp(revocation session.Revocation) *app {
	secret := make([]byte, 32)
	must(rand.Read(secret))
	return &app{
		sessions: sessiontest.NewMemoryStore(),
		cookie:   must(httpmw.NewCookie(httpmw.CookieConfig{Name: "__Host-session", SameSite: httpmw.Lax})),
		manager: must(session.New(session.Config{
			Ring:  must(keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(secret)), State: keyring.Active})),
			Audit: audit.Discard(), Policy: amr.Standard(),
			Lifetime: 30 * 24 * time.Hour, Idle: 7 * 24 * time.Hour, Deadline: 5 * time.Second, TouchEvery: time.Minute,
			Revocation: revocation, Rotation: session.NoRotation(), Reads: session.ReadYourWrites,
		})),
	}
}

// CredentialState reads what the user holds from the application's tables.
func (a *app) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

func (a *app) stores(*http.Request) (session.Store, session.CredentialReader, error) {
	return a.sessions, a, nil
}

// signIn is what follows a verified password.
func (a *app) signIn(ctx context.Context, now time.Time) (session.Issued, error) {
	since, err := a.manager.Fingerprint(ctx, a, "user-1")
	if err != nil {
		return session.Issued{}, err
	}
	return a.manager.Mint(ctx, a.sessions, a, session.AdmitAll(), session.MintRequest{
		Subject: "user-1", Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: now, Phase: session.PhaseSignIn,
	}, now)
}

// unauthorized is the one answer to every request that is not signed in.
func unauthorized(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "sign in", http.StatusUnauthorized)
}

// outage answers a request that could not be checked. err is for the log.
func outage(w http.ResponseWriter, _ *http.Request, _ error) {
	http.Error(w, "try again later", http.StatusServiceUnavailable)
}

func refuseOrigin(w http.ResponseWriter, _ *http.Request, _ audit.Reason, _ error) {
	http.Error(w, "refused", http.StatusForbidden)
}

func hello(w http.ResponseWriter, r *http.Request) {
	s, _ := httpmw.SessionFrom(r.Context())
	if _, err := fmt.Fprintf(w, "hello %s", s.Subject); err != nil {
		return
	}
}

// answer sends one request with the headers given as name and value in turn.
func answer(h http.Handler, method string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://app.example/", http.NoBody)
	for i := range len(header) / 2 {
		r.Header.Set(header[2*i], header[2*i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// accessTokensFor returns an issuer and a verifier of one family of tokens.
func accessTokensFor(lifetime time.Duration) (*jwtx.Issuer[struct{}], *jwtx.Verifier[struct{}]) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	cfg := jwtx.Config{
		Family: "access", Issuer: "https://auth.example", Audience: "https://api.example", Lifetime: lifetime,
		Keys: must(jwtx.NewKeySet(jwtx.Key{ID: "2100-01", Algorithm: jwtx.ES256, State: keyring.Active, Signer: key, Public: key.Public()})),
	}
	return must(jwtx.NewIssuer[struct{}](cfg)), must(jwtx.NewVerifier[struct{}](cfg))
}

// A sign-in sets the session cookie.
func ExampleNewCookie() {
	a := newApp(session.LiveSessions(0))
	signIn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Here the password is verified.
		now := time.Now()
		issued, err := a.signIn(r.Context(), now)
		if err != nil {
			outage(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store") // the response holds a credential
		if err := a.cookie.Set(w, r, issued.Token, issued.Session.ExpiresAt, now); err != nil {
			outage(w, r, err)
		}
	})
	got := answer(signIn, http.MethodPost)
	_, attributes, _ := strings.Cut(got.Header().Get("Set-Cookie"), "; ")
	fmt.Println(got.Code, got.Header().Get("Cache-Control"))
	fmt.Println(attributes)
	// Output:
	// 200 no-store
	// Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax
}

// The origin guard stands outside the middleware, and the middleware outside the
// handler.
func ExampleNewSessionMiddleware() {
	a := newApp(session.LiveSessions(0))
	guard := must(httpmw.NewOriginGuard(httpmw.GuardConfig{Trusted: []string{"https://app.example"}, Audit: audit.Discard(), Refuse: refuseOrigin}))
	signedIn := must(httpmw.NewSessionMiddleware(httpmw.SessionConfig{
		Extractors: []httpmw.Extractor{httpmw.Bearer(), httpmw.FromCookie(a.cookie)}, Manager: a.manager, Stores: a.stores,
		Unauthorized: http.HandlerFunc(unauthorized), Unavailable: outage,
	}))
	handler := guard(signedIn(http.HandlerFunc(hello)))

	issued := must(a.signIn(context.Background(), time.Now()))
	cookie := "__Host-session=" + issued.Token.Reveal()
	fmt.Println(answer(handler, http.MethodPost, "Origin", "https://app.example", "Cookie", cookie).Body)
	fmt.Println(answer(handler, http.MethodPost, "Origin", "https://evil.example", "Cookie", cookie).Code)
	none := answer(handler, http.MethodPost, "Origin", "https://app.example")
	fmt.Println(none.Code, none.Header().Get("WWW-Authenticate"))
	// Output:
	// hello user-1
	// 403
	// 401 Bearer
}

// An access token is good only while the session it names is.
func ExampleNewAccessMiddleware() {
	a := newApp(session.LiveSessions(0))
	issuer, verifier := accessTokensFor(10 * time.Minute)
	signedIn := must(httpmw.NewAccessMiddleware(httpmw.AccessConfig[struct{}]{
		Extractors: []httpmw.Extractor{httpmw.Bearer()}, Verifier: verifier, Manager: a.manager, Stores: a.stores,
		Unauthorized: http.HandlerFunc(unauthorized), Unavailable: outage,
	}))
	handler := signedIn(http.HandlerFunc(hello))

	ctx, now := context.Background(), time.Now()
	s := must(a.signIn(ctx, now)).Session
	token, _, err := issuer.Issue(jwtx.Claims[struct{}]{Subject: s.Subject, SessionID: s.Family}, now)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(answer(handler, http.MethodGet, "Authorization", "Bearer "+token.Reveal()).Body)
	if err := a.manager.Revoke(ctx, a.sessions, s.Subject, s.Family, now); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(answer(handler, http.MethodGet, "Authorization", "Bearer "+token.Reveal()).Code)
	// Output:
	// hello user-1
	// 401
}

// A service without the session store trusts a token until it expires.
func ExampleNewStatelessAccessMiddleware() {
	a := newApp(session.Stateless(5 * time.Minute))
	issuer, verifier := accessTokensFor(5 * time.Minute)
	signedIn := must(httpmw.NewStatelessAccessMiddleware(httpmw.StatelessConfig[struct{}]{
		Extractors: []httpmw.Extractor{httpmw.Bearer()}, Verifier: verifier, Manager: a.manager, Unauthorized: http.HandlerFunc(unauthorized),
	}))
	handler := signedIn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := httpmw.ClaimsFrom[struct{}](r.Context())
		if _, err := fmt.Fprintf(w, "hello %s", c.Subject); err != nil {
			return
		}
	}))
	token, _, err := issuer.Issue(jwtx.Claims[struct{}]{Subject: "user-1"}, time.Now())
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(answer(handler, http.MethodGet, "Authorization", "Bearer "+token.Reveal()).Body)

	_, longer := accessTokensFor(time.Hour)
	_, err = httpmw.NewStatelessAccessMiddleware(httpmw.StatelessConfig[struct{}]{
		Extractors: []httpmw.Extractor{httpmw.Bearer()}, Verifier: longer, Manager: a.manager, Unauthorized: http.HandlerFunc(unauthorized),
	})
	fmt.Println(err)
	// Output:
	// hello user-1
	// httpmw: Verifier accepts tokens of 1h0m0s, and the Revocation of Manager allows 5m0s
}

func ExampleNewOriginGuard() {
	guard := must(httpmw.NewOriginGuard(httpmw.GuardConfig{Trusted: []string{"https://www.example"}, Audit: audit.Discard(), Refuse: refuseOrigin}))
	handler := guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, headers := range [][]string{
		nil, // no browser sent it
		{"Sec-Fetch-Site", "same-origin", "Origin", "https://app.example"},
		{"Sec-Fetch-Site", "cross-site", "Origin", "https://www.example"},
		{"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"},
	} {
		fmt.Println(answer(handler, http.MethodPost, headers...).Code)
	}
	// Output:
	// 200
	// 200
	// 200
	// 403
}

func ExampleNewStrictOriginGuard() {
	guard := must(httpmw.NewStrictOriginGuard(httpmw.GuardConfig{Trusted: []string{"https://app.example"}, Audit: audit.Discard(), Refuse: refuseOrigin}))
	handler := guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	fmt.Println(answer(handler, http.MethodPost, "Origin", "https://app.example").Code)
	fmt.Println(answer(handler, http.MethodPost).Code)
	// Output:
	// 200
	// 403
}

func ExampleNewClientAddr() {
	addrs := must(httpmw.NewClientAddr(httpmw.TrustedProxies("X-Forwarded-For", netip.MustParsePrefix("198.51.100.0/24"))))
	r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	r.RemoteAddr = "198.51.100.1:4711" // the proxy
	// The client sent the first address itself, and the proxy added the second.
	r.Header.Set("X-Forwarded-For", "192.0.2.66, 203.0.113.7")
	fmt.Println(addrs.Addr(r))
	// Output:
	// 203.0.113.7 <nil>
}

func ExampleCleanPath() {
	for _, target := range []string{"/signin", "//signin", "/SignIn/", "/a/../signin"} {
		fmt.Println(httpmw.CleanPath(httptest.NewRequest(http.MethodPost, target, http.NoBody)))
	}
	// Output:
	// /signin
	// /signin
	// /signin
	// /signin
}
