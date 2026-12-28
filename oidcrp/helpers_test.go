package oidcrp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/store"
)

const (
	providerID  = "idp"
	callbackURI = "https://app.example.test/callback/idp"
	flowKind    = "oidcrp.flow.v1"
	handoffKind = "oidcrp.handoff.v1"
	tenant      = "11111111-2222-4333-8444-555555555555"
	person      = "person@workplace.example"
)

// start is far from the clock of the machine.
var start = time.Date(2041, time.March, 4, 5, 6, 7, 0, time.UTC)

// random is a value made for this run: no test holds a credential.
func random(t testing.TB) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// clock is the one now of a test, of the mock too.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) move(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// recorder keeps the events and fails on demand.
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
	before func() // runs before the next event is recorded
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.before != nil {
		r.before()
		r.before = nil
	}
	if err := errors.Join(ctx.Err(), r.err); err != nil {
		return err
	}
	r.events = append(r.events, e)
	return nil
}

func (r *recorder) fail(err error) { r.set(func() { r.err = err }) }

func (r *recorder) set(change func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change()
}

// take returns the events since the last call.
func (r *recorder) take() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

// catalog is a resolver whose answer a test edits.
type catalog struct {
	mu    sync.Mutex
	held  map[string]oidcrp.Provider
	err   error
	calls int
}

func (c *catalog) Resolve(_ context.Context, id string) (oidcrp.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.err != nil {
		return oidcrp.Provider{}, c.err
	}
	p, ok := c.held[id]
	if !ok {
		return oidcrp.Provider{}, store.ErrNotFound
	}
	return p, nil
}

func (c *catalog) edit(id string, change func(*oidcrp.Provider)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.held[id]
	change(&p)
	c.held[id] = p
}

func (c *catalog) set(change func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change()
}

func (c *catalog) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

// spyStore counts the calls of a flow store, fails or answers on demand, and can
// hold every Take until a number of callers have arrived.
type spyStore struct {
	next store.FlowStore

	mu      sync.Mutex
	puts    []stored
	takes   []stored
	failing map[string]error // by "put" or "take"
	answer  func(store.Flow, error) (store.Flow, error)
	meeting *meeting
}

type stored struct {
	id   string
	flow store.Flow
}

func (s *spyStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	s.mu.Lock()
	s.puts = append(s.puts, stored{id: id, flow: f})
	err := s.failing["put"]
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.next.Put(ctx, id, f, now)
}

func (s *spyStore) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	s.mu.Lock()
	s.takes = append(s.takes, stored{id: id, flow: store.Flow{Kind: kind}})
	err, answer, meet := s.failing["take"], s.answer, s.meeting
	s.mu.Unlock()
	if meet != nil {
		meet.arrive()
	}
	if err != nil {
		return store.Flow{}, err
	}
	f, err := s.next.Take(ctx, id, kind, now)
	if answer != nil {
		return answer(f, err)
	}
	return f, err
}

func (s *spyStore) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.puts) + len(s.takes)
}

// last returns the newest record that was put.
func (s *spyStore) last() stored {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts[len(s.puts)-1]
}

func (s *spyStore) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// meeting lets callers go on only when all have arrived. A caller that waits ten
// seconds fails the test: the overlap did not happen.
type meeting struct {
	t    testing.TB
	mu   sync.Mutex
	left int
	open chan struct{}
}

func newMeeting(t testing.TB, callers int) *meeting {
	t.Helper()
	return &meeting{t: t, left: callers, open: make(chan struct{})}
}

func (m *meeting) arrive() {
	m.mu.Lock()
	m.left--
	if m.left == 0 {
		close(m.open)
	}
	m.mu.Unlock()
	select {
	case <-m.open:
	case <-time.After(10 * time.Second):
		m.t.Error("the callers did not meet within 10 seconds")
	}
}

// core is a Client with everything it is given.
type core struct {
	t       testing.TB
	client  *oidcrp.Client
	flows   *spyStore
	log     *recorder
	catalog *catalog
	clock   *clock
}

func config(h *httpx.Client, l audit.Logger) oidcrp.Config {
	return oidcrp.Config{
		HTTP: h, Audit: l, Cookie: oidcrp.HostCookie(),
		FlowTTL: 10 * time.Minute, HandoffTTL: time.Minute, MetadataTTL: time.Hour, ClockSkew: time.Minute,
	}
}

func newCore(t testing.TB, h *httpx.Client, change func(*oidcrp.Config)) *core {
	t.Helper()
	c := &core{
		t: t, flows: &spyStore{next: flowtest.NewMemoryStore(), failing: map[string]error{}}, log: &recorder{},
		catalog: &catalog{held: map[string]oidcrp.Provider{}}, clock: &clock{now: start},
	}
	cfg := config(h, c.log)
	if change != nil {
		change(&cfg)
	}
	var err error
	if c.client, err = oidcrp.New(cfg); err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func (c *core) add(p oidcrp.Provider) {
	c.catalog.mu.Lock()
	defer c.catalog.mu.Unlock()
	c.catalog.held[p.ID] = p
}

func (c *core) tryBegin(change ...func(*oidcrp.BeginRequest)) (oidcrp.Begun, error) {
	req := oidcrp.BeginRequest{ProviderID: providerID, Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn}
	for _, edit := range change {
		edit(&req)
	}
	return c.client.Begin(c.t.Context(), c.flows, c.catalog, req, c.clock.read())
}

func (c *core) begin(change ...func(*oidcrp.BeginRequest)) oidcrp.Begun {
	c.t.Helper()
	begun, err := c.tryBegin(change...)
	if err != nil {
		c.t.Fatalf("Begin: %v", err)
	}
	return begun
}

// finish completes with the request that came back to the route of idp.
func (c *core) finish(r *http.Request, change ...func(*oidcrp.Callback)) (oidcrp.Result, error) {
	cb := oidcrp.Callback{Request: r, Route: providerID}
	for _, edit := range change {
		edit(&cb)
	}
	return c.client.Complete(c.t.Context(), c.flows, c.catalog, cb, c.clock.read())
}

func route(id string) func(*oidcrp.Callback) { return func(cb *oidcrp.Callback) { cb.Route = id } }

// asked is the query of the redirect to the provider.
func asked(t testing.TB, b oidcrp.Begun) url.Values {
	t.Helper()
	u, err := url.Parse(b.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// back is a callback request with a query written by hand.
func back(t testing.TB, query string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, callbackURI+"?"+query, http.NoBody)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

// rig is a core on the mock provider.
type rig struct {
	*core
	idp *oidcrptest.IdP
}

func newRig(t *testing.T, p oidcrptest.Profile, change ...func(*oidcrp.Provider)) *rig {
	t.Helper()
	return newRigWith(t, p, nil, change...)
}

func newRigWith(t *testing.T, p oidcrptest.Profile, cfg func(*oidcrp.Config), change ...func(*oidcrp.Provider)) *rig {
	t.Helper()
	idp := oidcrptest.NewIdP(t, p)
	r := &rig{core: newCore(t, idp.Client(), cfg), idp: idp}
	r.adopt(idp, providerID, callbackURI, p, change...)
	return r
}

// adopt adds a provider of the mock under id, signed in and on the clock of the
// test.
func (r *rig) adopt(idp *oidcrptest.IdP, id, uri string, p oidcrptest.Profile, change ...func(*oidcrp.Provider)) {
	r.t.Helper()
	idp.SetNow(r.clock.read)
	idp.SignIn(account(p))
	given := idp.Provider(id, uri)
	for _, edit := range change {
		edit(&given)
	}
	r.add(given)
}

// account is a person each profile can sign in.
func account(p oidcrptest.Profile) oidcrptest.Identity {
	id := oidcrptest.Identity{
		Subject: "subject-1", Email: person, EmailVerified: oidcrptest.True, Name: "Ada Person", PreferredUsername: "ada",
	}
	switch p {
	case oidcrptest.GoogleProfile:
		id.HostedDomain = "workplace.example"
	case oidcrptest.MicrosoftProfile:
		id.Tenant, id.Membership, id.DomainOwnerVerified = tenant, oidcrptest.Member, oidcrptest.True
	case oidcrptest.GitHubProfile:
		id.Subject = "9007199254740993"
	default:
	}
	return id
}

// visit is the browser at the provider.
func (r *rig) visit(b oidcrp.Begun) *http.Request {
	r.t.Helper()
	request, err := r.idp.Authorize(b.RedirectURL, b.Binding)
	if err != nil {
		r.t.Fatalf("Authorize: %v", err)
	}
	return request
}

func (r *rig) complete() (oidcrp.Result, error) {
	r.t.Helper()
	return r.finish(r.visit(r.begin()))
}

// received counts the requests of idp to a path that ends in suffix.
func received(idp *oidcrptest.IdP, suffix string) int {
	n := 0
	for _, r := range idp.Requests() {
		if strings.HasSuffix(r.Path, suffix) {
			n++
		}
	}
	return n
}

// exchanges counts the visits of the token endpoint.
func exchanges(idp *oidcrptest.IdP) int {
	return received(idp, "/token") + received(idp, "/access_token")
}

var (
	profiles = map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile,
		"microsoft": oidcrptest.MicrosoftProfile, "github": oidcrptest.GitHubProfile,
	}
	// protocols has one profile of each protocol. The browser, binding and mix-up
	// cases run over it.
	protocols = map[string]oidcrptest.Profile{"oidc": oidcrptest.GenericOIDC, "oauth2": oidcrptest.GitHubProfile}
)

// each runs body once per profile.
func each(t *testing.T, over map[string]oidcrptest.Profile, body func(*testing.T, oidcrptest.Profile)) {
	t.Helper()
	for name, p := range over {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body(t, p)
		})
	}
}

// wire is a core on a provider whose every byte the test writes.
type wire struct {
	*core
	server *httptest.Server
	key    *ecdsa.PrivateKey

	mu     sync.Mutex
	routes map[string]http.HandlerFunc
	hits   map[string]int
	posted url.Values // the last form of the token endpoint
	basic  []string
}

func newWire(t testing.TB, protocol oidcrp.Protocol, change ...func(*oidcrp.Provider)) *wire {
	t.Helper()
	return newWireWith(t, protocol, nil, httpx.Config{}, change...)
}

func newWireWith(t testing.TB, protocol oidcrp.Protocol, cfg func(*oidcrp.Config), bounds httpx.Config, change ...func(*oidcrp.Provider)) *wire {
	t.Helper()
	w := &wire{routes: map[string]http.HandlerFunc{}, hits: map[string]int{}}
	w.server = httptest.NewUnstartedServer(w)
	w.server.Config.ErrorLog = log.New(io.Discard, "", 0) // a client that hangs up is what some tests are about
	w.server.StartTLS()
	t.Cleanup(w.server.Close)
	var err error
	if w.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if bounds.Timeout == 0 {
		bounds.Timeout = 30 * time.Second
	}
	if bounds.MaxResponseBytes == 0 {
		bounds.MaxResponseBytes = 1 << 20
	}
	bounds.RootCAs = x509.NewCertPool()
	bounds.RootCAs.AddCert(w.server.Certificate())
	h, err := httpx.NewPinned(httpx.PinnedConfig{Config: bounds, Address: w.server.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	w.core = newCore(t, h, cfg)
	w.reply("/.well-known/openid-configuration", http.StatusOK, w.discovery(nil))
	w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1","use":"sig"`)))
	w.add(w.provider(protocol, change...))
	return w
}

func (w *wire) provider(protocol oidcrp.Protocol, change ...func(*oidcrp.Provider)) oidcrp.Provider {
	p := oidcrp.GenericOIDC(w.server.URL)
	if protocol == oidcrp.OAuth2 {
		p = oidcrp.Provider{
			Protocol: oidcrp.OAuth2, Issuer: w.server.URL, IssuerRule: oidcrp.ExactIssuer, ClientAuth: oidcrp.ClientSecretPost,
			Endpoints: oidcrp.Endpoints{
				Authorization: w.server.URL + "/authorize", Token: w.server.URL + "/token",
				User: w.server.URL + "/user", Emails: w.server.URL + "/emails",
			},
			EmailProof: oidcrp.PrimaryVerifiedEmail, Authority: oidcrp.NoDomainAuthority,
			ResponseIssuer: oidcrp.ResponseIssuerIfAdvertised, GrantErrors: []string{"bad_verification_code"},
		}
	}
	p.ID, p.Source, p.RedirectURI = providerID, oidcrp.Configured, callbackURI
	p.ClientID = "client"
	p.ClientSecret = keyring.NewSecret(random(w.t))
	for _, edit := range change {
		edit(&p)
	}
	return p
}

func (w *wire) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.hits[r.URL.Path]++
	serve := w.routes[r.URL.Path]
	if r.Method == http.MethodPost && r.ParseForm() == nil {
		w.posted = r.PostForm
		name, word, _ := r.BasicAuth()
		w.basic = []string{name, word}
	}
	w.mu.Unlock()
	if serve == nil {
		http.NotFound(rw, r)
		return
	}
	serve(rw, r)
}

func (w *wire) serve(path string, h http.HandlerFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.routes[path] = h
}

// reply makes a path answer these bytes. header is name, value, name, value.
func (w *wire) reply(path string, status int, body string, header ...string) {
	w.serve(path, func(rw http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(header); i += 2 {
			rw.Header().Set(header[i], header[i+1])
		}
		rw.WriteHeader(status)
		if _, err := rw.Write([]byte(body)); err != nil {
			return
		}
	})
}

func (w *wire) seen(path string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hits[path]
}

// object writes the members of base with those of change over them, as raw JSON.
// An empty value leaves the member out.
func object(base, change map[string]string) string {
	all := maps.Clone(base)
	maps.Copy(all, change)
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if all[name] != "" {
			parts = append(parts, strconv.Quote(name)+":"+all[name])
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func (w *wire) discovery(change map[string]string) string {
	at := func(path string) string { return strconv.Quote(w.server.URL + path) }
	return object(map[string]string{
		"issuer": at(""), "authorization_endpoint": at("/authorize"), "token_endpoint": at("/token"), "jwks_uri": at("/keys"),
	}, change)
}

// publicKey is a published key with these further members.
func publicKey(k *ecdsa.PrivateKey, more string) string {
	point, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	half := (len(point) - 1) / 2
	enc := base64.RawURLEncoding.EncodeToString
	return `{"kty":"EC","crv":"P-256","x":"` + enc(point[1:1+half]) + `","y":"` + enc(point[1+half:]) + `",` + more + `}`
}

func keySet(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

// signES256 signs any payload under any header.
func signES256(t testing.TB, k *ecdsa.PrivateKey, header, payload string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(header)) + "." + enc([]byte(payload))
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

const headerES256 = `{"alg":"ES256","kid":"k1"}`

// claims is an ID token payload of the wire for this flow.
func (w *wire) claims(nonce string, change map[string]string) string {
	now := w.clock.read()
	return object(map[string]string{
		"iss": strconv.Quote(w.server.URL), "sub": `"subject-1"`, "aud": `"client"`, "nonce": strconv.Quote(nonce),
		"iat": seconds(now), "exp": seconds(now.Add(5 * time.Minute)),
	}, change)
}

// seconds is an instant as a NumericDate, its fraction kept.
func seconds(at time.Time) string {
	return strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(float64(at.UnixMilli())/1000, 'f', 3, 64), "0"), ".")
}

// answerWith makes the token endpoint answer with this ID token.
func (w *wire) answerWith(raw string) {
	w.reply("/token", http.StatusOK, object(map[string]string{
		"access_token": strconv.Quote(random(w.t)), "token_type": `"Bearer"`, "id_token": strconv.Quote(raw),
	}, nil))
}

// back is the honest callback of a flow of the wire.
func (w *wire) back(b oidcrp.Begun) *http.Request {
	w.t.Helper()
	return back(w.t, url.Values{"state": {asked(w.t, b).Get("state")}, "code": {random(w.t)}}.Encode(), b.Binding)
}

// signIn runs one flow whose ID token holds these claims.
func (w *wire) signIn(change map[string]string) (oidcrp.Result, error) {
	w.t.Helper()
	return w.present(func(nonce string) string { return signES256(w.t, w.key, headerES256, w.claims(nonce, change)) })
}

// present runs one flow that is answered with the ID token of token.
func (w *wire) present(token func(nonce string) string) (oidcrp.Result, error) {
	w.t.Helper()
	b := w.begin()
	w.answerWith(token(asked(w.t, b).Get("nonce")))
	return w.finish(w.back(b))
}

// zero reports whether a Result holds nothing.
func zero(r oidcrp.Result) bool {
	b, err := json.Marshal(r)
	empty, err2 := json.Marshal(oidcrp.Result{})
	return err == nil && err2 == nil && bytes.Equal(b, empty)
}

var sentinels = []error{oidcrp.ErrRefused, oidcrp.ErrInvalidCallback, oidcrp.ErrNoEndSession, store.ErrNotFound, store.ErrDuplicate}

// refused checks that err matches one sentinel and that one event says why.
func (c *core) refused(t testing.TB, res oidcrp.Result, err, sentinel error, reason audit.Reason) {
	t.Helper()
	if !zero(res) {
		t.Errorf("a refusal returned %+v", res)
	}
	for _, s := range sentinels {
		if errors.Is(err, s) != errors.Is(sentinel, s) {
			t.Errorf("error %v: matches %q = %v", err, s, errors.Is(err, s))
		}
	}
	var got []audit.Reason
	for _, e := range c.log.take() {
		if r, ok := e.(audit.FederationRefused); ok {
			got = append(got, r.Reason)
		}
	}
	if !slices.Equal(got, []audit.Reason{reason}) {
		t.Errorf("refusals recorded: %q, want one of %q (%v)", got, reason, err)
	}
}

func (c *core) invalid(t testing.TB, res oidcrp.Result, err error, reason audit.Reason) {
	t.Helper()
	c.refused(t, res, err, oidcrp.ErrInvalidCallback, reason)
}

// broken checks that err is an infrastructure failure: no sentinel, no event.
func (c *core) broken(t testing.TB, res oidcrp.Result, err error) {
	t.Helper()
	if err == nil || !zero(res) {
		t.Errorf("result %+v, error %v; want an infrastructure failure", res, err)
	}
	for _, s := range sentinels[:3] {
		if errors.Is(err, s) {
			t.Errorf("error %v matches %q", err, s)
		}
	}
	for _, e := range c.log.take() {
		if e.Refusal() {
			t.Errorf("an infrastructure failure recorded %+v", e)
		}
	}
}

// accepted checks that a run succeeded, and forgets its events.
func (c *core) accepted(t testing.TB, res oidcrp.Result, err error) {
	t.Helper()
	if err != nil || res.Verified.Subject == "" {
		t.Errorf("result %+v, error %v; want a verified sign-in", res, err)
	}
	c.log.take()
}

// boundsOf is the bounds of an HTTP client; zero means those of the helpers.
func boundsOf(timeout time.Duration, most int64) httpx.Config {
	return httpx.Config{Timeout: timeout, MaxResponseBytes: most}
}
