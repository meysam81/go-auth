package httpmw_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/jwtx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

const (
	alphanumeric   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	cookieAlphabet = alphanumeric + "-_."
)

// base is the instant the tests count from, far from the wall clock.
var base = time.Date(2100, 2, 3, 4, 5, 6, 0, time.UTC)

// secret returns n random characters of the cookie alphabet. No test holds a
// token as a literal.
func secret(tb testing.TB, n int) string {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	for i := range b {
		b[i] = cookieAlphabet[int(b[i])%len(cookieAlphabet)]
	}
	return string(b)
}

// request returns a request for host with the header lines given as name and
// value in turn. The lines reach the header map as they are.
func request(method, host string, header ...string) *http.Request {
	r := httptest.NewRequest(method, "/", http.NoBody)
	r.Host = host
	for line := range slices.Chunk(header, 2) {
		r.Header[line[0]] = append(r.Header[line[0]], line[1])
	}
	return r
}

func newCookie(tb testing.TB, name string) *httpmw.Cookie {
	tb.Helper()
	c, err := httpmw.NewCookie(httpmw.CookieConfig{Name: name, SameSite: httpmw.Strict})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

func newLoopbackCookie(tb testing.TB, name string) *httpmw.Cookie {
	tb.Helper()
	c, err := httpmw.NewLoopbackCookie(httpmw.CookieConfig{Name: name, SameSite: httpmw.Lax})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// readCookie returns the value c reads from a request to host with these Cookie
// lines, and fails when a value and its flag disagree.
func readCookie(tb testing.TB, c *httpmw.Cookie, host string, lines ...string) (string, bool) {
	tb.Helper()
	r := request(http.MethodGet, host)
	r.Header["Cookie"] = lines
	return revealed(tb)(c.Read(r))
}

// revealed checks that a Secret is there exactly when ok is true.
func revealed(tb testing.TB) func(keyring.Secret, bool) (string, bool) {
	tb.Helper()
	return func(v keyring.Secret, ok bool) (string, bool) {
		tb.Helper()
		if ok == v.IsZero() {
			tb.Fatalf("read %v beside a value that is zero: %v", ok, v.IsZero())
		}
		return v.Reveal(), ok
	}
}

// recorder is an audit.Logger that keeps what it got.
type recorder struct {
	err    error // what Log answers
	mu     sync.Mutex
	events []audit.Event
	ctxs   []context.Context
}

func (l *recorder) Log(ctx context.Context, e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events, l.ctxs = append(l.events, e), append(l.ctxs, ctx)
	return l.err
}

func (l *recorder) all() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// roundTrip writes raw to conn and returns everything that comes back.
func roundTrip(tb testing.TB, conn net.Conn, raw string) string {
	tb.Helper()
	defer func() {
		if err := conn.Close(); err != nil {
			tb.Error(err)
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		tb.Fatal(err)
	}
	if _, err := io.WriteString(conn, raw); err != nil {
		tb.Fatal(err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil {
		tb.Fatal(err)
	}
	return string(answer)
}

const (
	lifetime  = 24 * time.Hour
	idle      = 2 * time.Hour
	visit     = 2 * time.Minute
	maxAccess = 5 * time.Minute
	leeway    = 30 * time.Second
)

// The three middlewares, by the name the tests give them.
const (
	bySession   = "session"
	byAccess    = "access"
	byStateless = "stateless"
)

// errDown is a plain infrastructure failure.
var errDown = errors.New("the database is down")

// faulty is the memory store with every call counted. A call whose name is in
// fail answers that error; every call answers the error of a context that is
// done, as a database does and MemoryStore does not.
type faulty struct {
	*sessiontest.MemoryStore
	mu    sync.Mutex
	calls map[string]int
	fail  map[string]error
}

func (f *faulty) step(ctx context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[name]++
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.fail[name]
}

// made returns how often a call was made; without a name, all calls.
func (f *faulty) made(names ...string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for name, times := range f.calls {
		if len(names) == 0 || slices.Contains(names, name) {
			n += times
		}
	}
	return n
}

func (f *faulty) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.calls)
}

func (f *faulty) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if err := f.step(ctx, "Create"); err != nil {
		return err
	}
	return f.MemoryStore.Create(ctx, r, t, now)
}

func (f *faulty) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	if err := f.step(ctx, "Activate"); err != nil {
		return false, err
	}
	return f.MemoryStore.Activate(ctx, a, now)
}

func (f *faulty) Get(ctx context.Context, family string) (session.Record, error) {
	if err := f.step(ctx, "Get"); err != nil {
		return session.Record{}, err
	}
	return f.MemoryStore.Get(ctx, family)
}

func (f *faulty) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	if err := f.step(ctx, "Lookup"); err != nil {
		return session.Record{}, session.TokenRow{}, err
	}
	return f.MemoryStore.Lookup(ctx, digests)
}

func (f *faulty) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if err := f.step(ctx, "Rekey"); err != nil {
		return false, err
	}
	return f.MemoryStore.Rekey(ctx, k, now)
}

func (f *faulty) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	if err := f.step(ctx, "Revoke"); err != nil {
		return false, err
	}
	return f.MemoryStore.Revoke(ctx, subject, family, now)
}

func (f *faulty) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	if err := f.step(ctx, "RevokeSubject"); err != nil {
		return 0, err
	}
	return f.MemoryStore.RevokeSubject(ctx, subject, except, now)
}

func (f *faulty) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	if err := f.step(ctx, "Rotate"); err != nil {
		return session.RotateResult{}, err
	}
	return f.MemoryStore.Rotate(ctx, r, now)
}

func (f *faulty) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	if err := f.step(ctx, "EraseSuccessors"); err != nil {
		return 0, err
	}
	return f.MemoryStore.EraseSuccessors(ctx, before)
}

func (f *faulty) Purge(ctx context.Context, subject string, now time.Time) error {
	if err := f.step(ctx, "Purge"); err != nil {
		return err
	}
	return f.MemoryStore.Purge(ctx, subject, now)
}

func (f *faulty) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	if err := f.step(ctx, "SetAttrs"); err != nil {
		return false, err
	}
	return f.MemoryStore.SetAttrs(ctx, family, rev, sealed, version, now)
}

func (f *faulty) Touch(ctx context.Context, family string, seen time.Time) error {
	if err := f.step(ctx, "Touch"); err != nil {
		return err
	}
	return f.MemoryStore.Touch(ctx, family, seen)
}

// world is a session.Manager over a faulty store, with subjects that hold a
// password.
type world struct {
	testing.TB
	st      *faulty
	log     *recorder
	m       *session.Manager
	cookie  *httpmw.Cookie
	subject string
	clock   func() time.Time // what the middleware reads
	stores  httpmw.Stores    // what the middleware calls
	opened  atomic.Int64     // how often it did

	mu     sync.Mutex
	epochs map[string]uint64 // of each subject
}

func newWorld(tb testing.TB, edits ...func(*session.Config)) *world {
	tb.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		tb.Fatal(err)
	}
	ring, err := keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(key)), State: keyring.Active})
	if err != nil {
		tb.Fatal(err)
	}
	w := &world{
		TB: tb, log: &recorder{}, cookie: newCookie(tb, hostCookie), subject: "user-1",
		st:     &faulty{MemoryStore: sessiontest.NewMemoryStore(), calls: map[string]int{}, fail: map[string]error{}},
		epochs: map[string]uint64{},
	}
	w.at(base)
	w.stores = func(*http.Request) (session.Store, session.CredentialReader, error) { return w.st, w, nil }
	cfg := session.Config{
		Ring: ring, Audit: w.log, Policy: amr.Standard(),
		Lifetime: lifetime, Idle: idle, Deadline: 30 * time.Second, TouchEvery: visit,
		Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1000), Reads: session.ReadYourWrites,
	}
	for _, edit := range edits {
		edit(&cfg)
	}
	w.m, err = session.New(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return w
}

// stateless makes the manager one that trusts an access token until it expires.
func stateless(c *session.Config) { c.Revocation = session.Stateless(maxAccess) }

// newWorldFor returns a world whose manager the named middleware takes.
func newWorldFor(tb testing.TB, kind string) *world {
	tb.Helper()
	if kind == byStateless {
		return newWorld(tb, stateless)
	}
	return newWorld(tb)
}

// at stops the clock of the middleware at now.
func (w *world) at(now time.Time) { w.clock = func() time.Time { return now } }

// CredentialState makes world a session.CredentialReader: every subject holds a
// password.
func (w *world) CredentialState(ctx context.Context, subject string) (amr.CredentialState, error) {
	if err := w.st.step(ctx, "CredentialState"); err != nil {
		return amr.CredentialState{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return amr.CredentialState{
		Epoch: 1 + w.epochs[subject], Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NoneHeld(), Other: amr.NotOffered(),
	}, nil
}

// change is a credential change of the subject: it raises the epoch.
func (w *world) change() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.epochs[w.subject]++
}

// mint signs subject in at base.
func (w *world) mint(subject string) session.Issued {
	w.Helper()
	ctx := context.Background()
	since, err := w.m.Fingerprint(ctx, w, subject)
	if err != nil {
		w.Fatal(err)
	}
	issued, err := w.m.Mint(ctx, w.st, w, session.AdmitAll(), session.MintRequest{
		Subject: subject, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: base, Phase: session.PhaseSignIn,
	}, base)
	if err != nil {
		w.Fatal(err)
	}
	return issued
}

func (w *world) revoke(s session.Session) {
	w.Helper()
	if err := w.m.Revoke(context.Background(), w.st, s.Subject, s.Family, base); err != nil {
		w.Fatal(err)
	}
}

// open is the Stores of every configuration.
func (w *world) open(r *http.Request) (session.Store, session.CredentialReader, error) {
	w.opened.Add(1)
	return w.stores(r)
}

// forget clears the calls and the events so far.
func (w *world) forget() {
	w.st.forget()
	w.log.mu.Lock()
	defer w.log.mu.Unlock()
	w.log.events, w.log.ctxs = nil, nil
	w.opened.Store(0)
}

// The three ways a request ends.
const (
	admitted    = "next"
	refused     = "Unauthorized"
	unavailable = "Unavailable"
)

// outcome is how one request ended.
type outcome struct {
	how      string
	r        *http.Request // as the handler got it
	err      error         // of Unavailable
	response *httptest.ResponseRecorder
}

// probe stands behind and beside a middleware and records which handler ran.
type probe struct {
	testing.TB
	mu   sync.Mutex
	seen []outcome
}

func (p *probe) saw(w http.ResponseWriter, o outcome, status int) {
	if n := len(w.Header()); n != 0 {
		p.Errorf("%s: %d headers were written before it: %v", o.how, n, w.Header())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, o)
	w.WriteHeader(status)
}

func (p *probe) next() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.saw(w, outcome{how: admitted, r: r}, http.StatusNoContent)
	})
}

func (p *probe) unauthorized() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.saw(w, outcome{how: refused, r: r}, http.StatusUnauthorized)
	})
}

func (p *probe) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		p.Error("Unavailable got no error")
	}
	p.saw(w, outcome{how: unavailable, r: r, err: err}, http.StatusServiceUnavailable)
}

// send sends r through a middleware and requires that exactly one of the three
// handlers ran, once, with nothing written before it, and that a refusal got the
// request that came in.
func (p *probe) send(middleware func(http.Handler) http.Handler, r *http.Request) outcome {
	p.Helper()
	p.seen = nil
	response := httptest.NewRecorder()
	middleware(p.next()).ServeHTTP(response, r)
	if len(p.seen) != 1 {
		p.Fatalf("%d handlers ran, want 1: %+v", len(p.seen), p.seen)
	}
	o := p.seen[0]
	o.response = response
	want := map[string]int{admitted: http.StatusNoContent, refused: http.StatusUnauthorized, unavailable: http.StatusServiceUnavailable}[o.how]
	if response.Code != want || response.Body.Len() != 0 {
		p.Errorf("%s: status %d and %d bytes, want %d and none beside the handler's own", o.how, response.Code, response.Body.Len(), want)
	}
	if o.how != admitted && o.r != r {
		p.Errorf("%s: got another request than the one that came in", o.how)
	}
	return o
}

func (w *world) sessionConfig(p *probe) httpmw.SessionConfig {
	return httpmw.SessionConfig{
		Extractors: []httpmw.Extractor{httpmw.Bearer(), httpmw.FromCookie(w.cookie)}, Manager: w.m, Stores: w.open,
		Unauthorized: p.unauthorized(), Unavailable: p.unavailable, Now: func() time.Time { return w.clock() },
	}
}

func (w *world) accessConfig(p *probe) httpmw.AccessConfig[role] {
	c := w.sessionConfig(p)
	return httpmw.AccessConfig[role]{
		Extractors: c.Extractors, Verifier: newVerifier(p, accessTokens()), Manager: c.Manager, Stores: c.Stores,
		Unauthorized: c.Unauthorized, Unavailable: c.Unavailable, Now: c.Now,
	}
}

func (w *world) statelessConfig(p *probe) httpmw.StatelessConfig[role] {
	c := w.sessionConfig(p)
	return httpmw.StatelessConfig[role]{
		Extractors: c.Extractors, Verifier: newVerifier(p, accessTokens()), Manager: c.Manager, Unauthorized: c.Unauthorized, Now: c.Now,
	}
}

// middleware builds the named one over the world.
func (w *world) middleware(kind string, p *probe) func(http.Handler) http.Handler {
	w.Helper()
	var built func(http.Handler) http.Handler
	var err error
	switch kind {
	case bySession:
		built, err = httpmw.NewSessionMiddleware(w.sessionConfig(p))
	case byAccess:
		built, err = httpmw.NewAccessMiddleware(w.accessConfig(p))
	case byStateless:
		built, err = httpmw.NewStatelessAccessMiddleware(w.statelessConfig(p))
	default:
		w.Fatalf("no middleware %q", kind)
	}
	if err != nil {
		w.Fatal(err)
	}
	return built
}

// withCookie returns a request that carries value in the cookie of the tests.
func withCookie(value string) *http.Request {
	return request(http.MethodGet, apiHost, "Cookie", hostCookie+"="+value)
}

// role is the custom claims of the tests.
type role struct {
	Role string `json:"role"`
}

// signingKeys are made once per run: the key of the tests, and a stranger's.
var signingKeys = sync.OnceValues(func() ([2]*ecdsa.PrivateKey, error) {
	own, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, otherErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return [2]*ecdsa.PrivateKey{own, other}, errors.Join(err, otherErr)
})

// keySet holds one of the two keys, always under the same id.
func keySet(tb testing.TB, n int) *jwtx.KeySet {
	tb.Helper()
	keys, err := signingKeys()
	if err != nil {
		tb.Fatal(err)
	}
	set, err := jwtx.NewKeySet(jwtx.Key{ID: "e1", Algorithm: jwtx.ES256, State: keyring.Active, Signer: keys[n], Public: keys[n].Public()})
	if err != nil {
		tb.Fatal(err)
	}
	return set
}

// accessTokens is the family the middlewares take, without its keys.
func accessTokens(edits ...func(*jwtx.Config)) jwtx.Config {
	cfg := jwtx.Config{Family: "access", Issuer: "https://auth.example", Audience: "api", Lifetime: maxAccess, Leeway: leeway}
	for _, edit := range edits {
		edit(&cfg)
	}
	return cfg
}

func newVerifier(tb testing.TB, cfg jwtx.Config) *jwtx.Verifier[role] {
	tb.Helper()
	cfg.Keys = keySet(tb, 0)
	v, err := jwtx.NewVerifier[role](cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return v
}

// issue signs c at now under key n of signingKeys.
func issue(tb testing.TB, cfg jwtx.Config, n int, c jwtx.Claims[role], now time.Time) string {
	tb.Helper()
	cfg.Keys = keySet(tb, n)
	i, err := jwtx.NewIssuer[role](cfg)
	if err != nil {
		tb.Fatal(err)
	}
	token, _, err := i.Issue(c, now)
	if err != nil {
		tb.Fatal(err)
	}
	return token.Reveal()
}

// access returns a good access token of the session.
func (w *world) access(s session.Session) string {
	w.Helper()
	return issue(w, accessTokens(), 0, jwtx.Claims[role]{Subject: s.Subject, SessionID: s.Family, Methods: s.Methods, Custom: role{"reader"}}, base)
}
