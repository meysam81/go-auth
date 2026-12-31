package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// The tests run on SQLite. With these two set they run on that server instead, each in a
// schema of its own, with a build that adds the driver.
const (
	testDriver = "COMPLETE_TEST_DRIVER"
	testDSN    = "COMPLETE_TEST_DSN"
)

// world is one instance of the program on a database of its own.
type world struct {
	t       testing.TB
	app     *app
	w       *wrapper
	shared  *shared
	opts    options
	handler http.Handler
}

// shared is what every instance on one database has in common.
type shared struct {
	clock clock
	ring  *keyring.Ring
	out   outbox
	log   logLines
	// dsn is the address of the database, and sessions that of the other one, "" for none.
	dsn, sessions string
	own           *idp // the program's stand-in for a provider, which answers

	once  sync.Once
	admin *sql.DB // a connection to ask the server with
}

// otherIDP is a provider, or several, that a test brings.
type otherIDP struct {
	outbound *httpx.Client
	offered  []oidcrp.Provider
	visit    func(to string) string // the browser there; it returns where it is sent
}

// outbound is how an instance reaches its providers, and which it has.
func (s *shared) outbound(t testing.TB, o *options) (*httpx.Client, []oidcrp.Provider) {
	t.Helper()
	if o.idp != nil {
		return o.idp.outbound, o.idp.offered
	}
	c, err := s.own.outbound()
	if err != nil {
		t.Fatal(err)
	}
	return c, []oidcrp.Provider{s.own.provider()}
}

func (s *shared) administration(t testing.TB) *sql.DB {
	t.Helper()
	s.once.Do(func() { s.admin = openPool(t, &wrapper{}, s.dsn, 1) })
	return s.admin
}

type options struct {
	split   bool
	hashing hashing
	limits  func(l *limits)
	conns   int
	ring    *keyring.Ring    // in place of the shared one
	now     func() time.Time // in place of the shared clock
	lose    audit.Kind       // no event of this kind can be recorded
	idp     *otherIDP        // in place of the program's own
}

type option func(*options)

// splitSessions keeps the sessions in a second database.
func splitSessions(o *options) { o.split = true }

func withHashing(h hashing) option { return func(o *options) { o.hashing = h } }

// withLimits changes limits. Several of them all apply.
func withLimits(f func(l *limits)) option {
	return func(o *options) {
		before := o.limits
		o.limits = func(l *limits) {
			if before != nil {
				before(l)
			}
			f(l)
		}
	}
}

// clock is the wall clock and an offset the test moves: go-webauthn judges the expiry of its
// own part of a flow by the wall clock, whatever the program is given.
type clock struct{ offset atomic.Int64 }

func (c *clock) now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) advance(d time.Duration) { c.offset.Add(int64(d)) }

func newWorld(t testing.TB, opts ...option) *world {
	t.Helper()
	var o options
	for _, f := range opts {
		f(&o)
	}
	s := &shared{ring: testRing(t)}
	s.own = serveIDP(t, s.clock.now)
	s.dsn = newDatabase(t)
	if o.split {
		s.sessions = newDatabase(t)
	}
	w := newInstance(t, s, o)
	for _, db := range []*sql.DB{w.app.db, w.app.sessionsDB} {
		if err := migrate(t.Context(), db, w.app.dialect); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	return w
}

// another is a second instance of the program on the same database, with a pool of its own.
func (w *world) another() *world {
	w.t.Helper()
	return newInstance(w.t, w.shared, w.opts)
}

// anotherWith is another instance that differs from this one.
func (w *world) anotherWith(change option) *world {
	w.t.Helper()
	o := w.opts
	change(&o)
	return newInstance(w.t, w.shared, o)
}

func newInstance(t testing.TB, s *shared, o options) *world {
	t.Helper()
	w := &world{t: t, w: &wrapper{}, shared: s, opts: o}
	cfg := config{Listen: "localhost:8080", Origin: testOrigin, Driver: testDriverName(), Limits: defaultLimits()}
	// A request that waits in a test waits for the test. SQLite and the pool give up later
	// than the test does.
	cfg.Limits.Request, cfg.Limits.Deadline = 3*overlapLimit, 30*time.Second
	if o.limits != nil {
		o.limits(&cfg.Limits)
	}
	log := slog.New(slog.NewTextHandler(&s.log, nil))
	recorder, err := audit.NewSlog(log)
	if err != nil {
		t.Fatal(err)
	}
	if o.hashing == nil {
		o.hashing = quickPolicy{}
	}
	ring, now := s.ring, s.clock.now
	if o.ring != nil {
		ring = o.ring
	}
	if o.now != nil {
		now = o.now
	}
	db := openPool(t, w.w, s.dsn, max(o.conns, 1))
	sessionsDB := db
	if s.sessions != "" {
		sessionsDB = openPool(t, w.w, s.sessions, max(o.conns, 1))
	}
	outbound, offered := s.outbound(t, &o)
	w.app, err = newApp(cfg, deps{
		db: db, sessionsDB: sessionsDB, dialect: dialectOf(cfg.Driver), ring: ring, log: log, events: lossy{recorder, o.lose},
		mail: &s.out, hashing: o.hashing, now: now, outbound: outbound, offered: offered,
	})
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	w.handler = w.app.routes()
	return w
}

const testOrigin = "http://localhost:8080"

func testRing(t testing.TB) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keyring.Key{ID: "k1", Secret: randomKey(), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func randomKey() keyring.Secret {
	raw := make([]byte, keyBytes)
	rand.Read(raw) //nolint:errcheck,gosec // it never fails, or ends the program
	return keyring.NewSecret(string(raw))
}

func testDriverName() string {
	if name := os.Getenv(testDriver); name != "" {
		return name
	}
	return driverSQLite
}

func onServer() bool { return testDriverName() != driverSQLite }

// newDatabase returns the address of an empty database: a file, or a schema on the server.
func newDatabase(t testing.TB) string {
	t.Helper()
	if !onServer() {
		return "file:" + filepath.Join(databaseDir(t), "complete.db") +
			fmt.Sprintf("?_pragma=busy_timeout(%d)&_pragma=synchronous(OFF)&_pragma=journal_mode(WAL)&_txlock=immediate", overlapLimit.Milliseconds())
	}
	base := os.Getenv(testDSN)
	u, err := url.Parse(base)
	if err != nil || base == "" {
		t.Fatalf("%s holds no address of a server", testDSN)
	}
	schema := "complete_" + strings.ToLower(rand.Text())
	admin := openPool(t, &wrapper{}, base, 1)
	if _, err = admin.ExecContext(t.Context(), `CREATE SCHEMA "`+schema+`"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), overlapLimit)
		defer cancel()
		if _, dropErr := admin.ExecContext(ctx, `DROP SCHEMA "`+schema+`" CASCADE`); dropErr != nil {
			t.Errorf("drop the schema: %v", dropErr)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// databaseDir is in memory where the machine has such a directory. The tests see no power
// cut, and with disk syncs a line of writers measures the disk.
func databaseDir(t testing.TB) string {
	t.Helper()
	const memory = "/dev/shm"
	if info, err := os.Stat(memory); err != nil || !info.IsDir() {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp(memory, "complete-") //nolint:usetesting // TempDir is on the disk
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			t.Errorf("remove the database: %v", rmErr)
		}
	})
	return dir
}

// openPool takes the driver from database/sql, so that no test imports one.
func openPool(t testing.TB, w *wrapper, dsn string, conns int) *sql.DB {
	t.Helper()
	known, err := sql.Open(testDriverName(), "")
	if err != nil {
		t.Fatal(err)
	}
	of := known.Driver()
	if err = known.Close(); err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(&connector{open: func() (driver.Conn, error) { return of.Open(dsn) }, of: of, w: w, pg: onServer()})
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(conns)
	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Errorf("close a pool: %v", closeErr)
		}
	})
	return db
}

// locked reports whether somebody holds the write lock of the SQLite file at this moment.
func (w *world) locked() bool {
	w.t.Helper()
	dsn := strings.Replace(w.shared.dsn, fmt.Sprintf("busy_timeout(%d)", overlapLimit.Milliseconds()), "busy_timeout(0)", 1)
	db := openPool(w.t, &wrapper{}, dsn, 1)
	tx, err := db.BeginTx(w.t.Context(), nil)
	if err != nil {
		if !strings.Contains(err.Error(), "SQLITE_BUSY") {
			w.t.Fatalf("ask for the write lock: %v", err)
		}
		return true
	}
	if err = tx.Rollback(); err != nil {
		w.t.Fatal(err)
	}
	return false
}

// blocks asks PostgreSQL whether one of waiters waits for a lock that holder has.
func (w *world) blocks(holder int64, waiters []int64) bool {
	w.t.Helper()
	admin := w.shared.administration(w.t)
	for _, pid := range waiters {
		var yes bool
		if err := admin.QueryRowContext(w.t.Context(), `SELECT $2::int = ANY (pg_blocking_pids($1::int))`, pid, holder).Scan(&yes); err != nil {
			w.t.Fatalf("ask who blocks: %v", err)
		}
		if yes {
			return true
		}
	}
	return false
}

// --- mail and log

type mail struct{ To, Title, Text string }

// link returns the token of the link in the message and the action beside it.
func (m *mail) link(t testing.TB, name string) (value, action string) {
	t.Helper()
	_, fragment, ok := strings.Cut(m.Text, testOrigin+"/#")
	q, err := url.ParseQuery(fragment)
	if !ok || err != nil || q.Get(name) == "" {
		t.Fatalf("no link %q in the message %q", name, m.Title)
	}
	return q.Get(name), q.Get("action")
}

type outbox struct {
	mu   sync.Mutex
	sent []mail
	err  error
}

func (o *outbox) Send(_ context.Context, to, title, text string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return o.err
	}
	o.sent = append(o.sent, mail{to, title, text})
	return nil
}

func (o *outbox) take() []mail {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.sent
	o.sent = nil
	return out
}

// mails runs one round of the worker and returns what was sent since the last time.
func (w *world) mails() []mail {
	w.t.Helper()
	if err := w.app.work(w.t.Context()); err != nil {
		w.t.Fatalf("work: %v", err)
	}
	return w.shared.out.take()
}

// mailed returns the one message with a link of that name.
func (w *world) mailed(name string) (value, action string) {
	w.t.Helper()
	var found []mail
	for _, m := range w.mails() {
		if strings.Contains(m.Text, "/#") && strings.Contains(m.Text, name+"=") {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		w.t.Fatalf("%d messages with the link %q, want 1", len(found), name)
	}
	return found[0].link(w.t, name)
}

func titles(ms []mail) []string {
	out := make([]string, len(ms))
	for i := range ms {
		out[i] = ms[i].Title
	}
	return out
}

type logLines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// events counts the audit events of a kind.
func (w *world) events(kind audit.Kind) int {
	return strings.Count(w.shared.log.String(), " event="+string(kind)+" ") + strings.Count(w.shared.log.String(), " event="+string(kind)+"\n")
}

// wantLog asserts an event of a kind, and somewhere in the log a text.
func (w *world) wantLog(t testing.TB, kind audit.Kind, text string) {
	t.Helper()
	if w.events(kind) == 0 {
		t.Errorf("no event %s", kind)
	}
	if !strings.Contains(w.shared.log.String(), text) {
		t.Errorf("%q is not in the log", text)
	}
}

// --- a browser

type browser struct {
	w      *world
	jar    map[string]string
	client string
	origin string
	dead   context.Context // the context of its requests, nil for one that lives
}

func (w *world) browser() *browser {
	return &browser{w: w, jar: map[string]string{}, client: "192.0.2.10:40000", origin: testOrigin}
}

// copied is another browser with the same cookies: a captured cookie, or a second tab.
func (b *browser) copied() *browser {
	c := *b
	c.jar = map[string]string{}
	for k, v := range b.jar {
		c.jar[k] = v
	}
	return &c
}

// on is the same browser talking to another instance.
func (b *browser) on(w *world) *browser { b2 := *b; b2.w = w; return &b2 }

type answer struct {
	t       testing.TB
	status  int
	body    []byte
	header  http.Header
	cookies []*http.Cookie
}

func (b *browser) request(method, path string, body []byte) *http.Request {
	r := httptest.NewRequest(method, testOrigin+path, bytes.NewReader(body))
	r.Host = "localhost:8080"
	r.RemoteAddr = b.client
	if b.dead != nil {
		r = r.WithContext(b.dead)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
		if b.origin != "" {
			r.Header.Set("Origin", b.origin)
		}
	}
	for k, v := range b.jar {
		r.AddCookie(&http.Cookie{Name: k, Value: v}) //nolint:gosec // a request carries no attributes
	}
	return r
}

func (b *browser) send(r *http.Request) answer {
	rec := httptest.NewRecorder()
	b.w.handler.ServeHTTP(rec, r)
	res := rec.Result()
	defer res.Body.Close() //nolint:errcheck // it is a buffer
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c.Value
		}
	}
	return answer{t: b.w.t, status: rec.Code, body: rec.Body.Bytes(), header: rec.Header(), cookies: res.Cookies()}
}

func (b *browser) post(path string, in any) answer {
	raw, err := json.Marshal(in)
	if err != nil {
		b.w.t.Fatal(err)
	}
	return b.send(b.request(http.MethodPost, path, raw))
}

func (b *browser) get(path string) answer { return b.send(b.request(http.MethodGet, path, nil)) }

// me is what the settings page shows, and fails the test for a browser that is signed out.
func (b *browser) me() accountView {
	b.w.t.Helper()
	return into[accountView](b.get("/me").want(http.StatusOK))
}

func (b *browser) signedIn() bool {
	b.w.t.Helper()
	switch got := b.get("/me"); got.status {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		return false
	default:
		b.w.t.Fatalf("/me answered %d", got.status)
		return false
	}
}

// want fails the test when the answer has another status.
func (a answer) want(status int) answer {
	a.t.Helper()
	if a.status != status {
		a.t.Fatalf("status %d, want %d: %s", a.status, status, a.body)
	}
	return a
}

// refused asserts a refusal with that code, and that no session came with it.
func (a answer) refused(status int, code string) answer {
	a.t.Helper()
	a.want(status)
	if got := into[refusalBody](a); got.Code != code {
		a.t.Fatalf("refused with %q, want %q: %s", got.Code, code, a.body)
	}
	if a.session() != "" {
		a.t.Fatal("a refusal carries a session")
	}
	return a
}

// session is the value of a session cookie the answer sets, "" for none.
func (a answer) session() string {
	for _, c := range a.cookies {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

const (
	sessionCookie = "complete_session"
	browserCookie = "complete_browser"
)

func into[T any](a answer) T {
	a.t.Helper()
	var v T
	if err := json.Unmarshal(a.body, &v); err != nil {
		a.t.Fatalf("read %s: %v", a.body, err)
	}
	return v
}

// --- an account

// account is one account and everything its owner knows and holds.
type account struct {
	w       *world
	id      string
	address string
	typed   string // the password
	secret  string // of the authenticator, base32
	codes   []string
	keys    []*key
}

type key struct {
	id   string // as the pages name it
	auth *webauthntest.Authenticator
}

// credential gives an account something. The rows are written through the managers and not
// through the routes, so a test of one route rests on no other.
type credential func(a *account)

func (w *world) account(has ...credential) *account {
	w.t.Helper()
	a := &account{w: w, id: rand.Text(), address: strings.ToLower(rand.Text()) + "@example.test", typed: rand.Text()}
	encoded, err := quickPolicy{}.Hash(w.t.Context(), hash.NewPassword{Password: []byte(a.typed), MinRunes: 8})
	if w.opts.hashing != nil {
		encoded, err = w.opts.hashing.Hash(w.t.Context(), hash.NewPassword{Password: []byte(a.typed), MinRunes: 8})
	}
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err = addUser(w.t.Context(), w.app.db, &user{ID: a.id, Address: a.address, Verified: true, Encoded: encoded, Version: 1}); err != nil {
		w.t.Fatal(err)
	}
	for _, give := range has {
		give(a)
	}
	return a
}

func (a *account) set(column string, value any) {
	a.w.t.Helper()
	if _, err := a.w.app.db.ExecContext(a.w.t.Context(), `UPDATE users SET `+column+` = $1 WHERE id = $2`, value, a.id); err != nil { //nolint:gosec // G202: a column of the test
		a.w.t.Fatalf("set %s: %v", column, err)
	}
}

func unverified(a *account) { a.set("verified", 0) }
func disabled(a *account)   { a.set("disabled", blocked) }
func noPassword(a *account) { a.set("password", ""); a.typed = "" }

// carriedFactor is a second factor another system left.
func carriedFactor(a *account) {
	a.w.t.Helper()
	a.secret = newTOTPSecret()
	if err := a.w.app.carry(a.w.t.Context(), a.id, a.secret, true); err != nil {
		a.w.t.Fatal(err)
	}
}

func newTOTPSecret() string { return rand.Text() + "234567" }

func withCode(a *account) {
	a.w.t.Helper()
	a.secret = newTOTPSecret()
	st := a.w.app.unbound.totp
	if _, err := a.w.app.totps.Import(a.w.t.Context(), st, a.id, keyring.NewSecret(a.secret), 0, a.w.now()); err != nil {
		a.w.t.Fatal(err)
	}
}

func withSheet(a *account) {
	a.w.t.Helper()
	made, err := a.w.app.codes.Generate(a.w.t.Context(), a.w.app.unbound.recovery, a.id, a.w.now())
	if err != nil {
		a.w.t.Fatal(err)
	}
	a.codes = nil
	for _, c := range made.Codes {
		a.codes = append(a.codes, c.Reveal())
	}
}

// The passkeys of a test. A device-bound one counts its signatures.
var (
	passkeyConfig  = webauthntest.AuthenticatorConfig{UserVerified: true, SignCount: 1, CounterStep: 1, Discoverable: true}
	securityConfig = webauthntest.AuthenticatorConfig{SignCount: 1, CounterStep: 1, Discoverable: true}
)

func withPasskey(a *account)     { a.addKey(passkeyConfig, false) }
func withSecurityKey(a *account) { a.addKey(securityConfig, false) }

// withSavedKey is a passkey the browser saved by itself, which its owner has not confirmed.
func withSavedKey(a *account) { a.addKey(passkeyConfig, true) }

func withMarkedKey(a *account) {
	a.w.t.Helper()
	k := a.addKey(passkeyConfig, false)
	if err := a.w.app.unbound.passkeys.MarkCloneSuspected(a.w.t.Context(), a.id, k.auth.CredentialID(), a.w.now()); err != nil {
		a.w.t.Fatal(err)
	}
}

func newKey(t testing.TB, cfg webauthntest.AuthenticatorConfig) *key {
	t.Helper()
	auth, err := webauthntest.NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &key{id: base64.RawURLEncoding.EncodeToString(auth.CredentialID()), auth: auth}
}

func (a *account) addKey(cfg webauthntest.AuthenticatorConfig, saved bool) *key {
	a.w.t.Helper()
	ctx, st, rp := a.w.t.Context(), &a.w.app.unbound, a.w.app.rp
	k := newKey(a.w.t, cfg)
	kind := webauthn.Passkey
	if !cfg.UserVerified {
		kind = webauthn.SecurityKey
	}
	b, err := rp.BeginRegistration(ctx, st.flows, st.passkeys, st.handles, webauthn.Subject{ID: a.id, Name: a.address},
		webauthn.RegistrationOptions{Kind: kind, Purpose: "test", Conditional: saved})
	if err != nil {
		a.w.t.Fatal(err)
	}
	if _, err = rp.FinishRegistration(ctx, st.flows, st.passkeys, webauthn.Expect{FlowID: b.FlowID, Purpose: "test", Subject: a.id}, k.create(a.w.t, b.Options)); err != nil {
		a.w.t.Fatal(err)
	}
	a.keys = append(a.keys, k)
	return k
}

func (k *key) create(t testing.TB, options []byte) json.RawMessage {
	t.Helper()
	raw, err := k.auth.Register(options, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (k *key) assert(t testing.TB, options []byte) json.RawMessage {
	t.Helper()
	raw, err := k.auth.Assert(options, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (w *world) now() time.Time { return w.shared.clock.now() }

func (w *world) user(id string) user {
	w.t.Helper()
	u, err := userByID(w.t.Context(), w.app.db, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return u
}

func (a *account) user() user { a.w.t.Helper(); return a.w.user(a.id) }

func (a *account) holdings() *holdings {
	a.w.t.Helper()
	h, err := a.w.app.holdingsOf(a.w.t.Context(), a.id)
	if err != nil {
		a.w.t.Fatal(err)
	}
	return &h
}

// sessionsLeft counts the live sessions of the account.
func (a *account) sessionsLeft() int {
	a.w.t.Helper()
	l, err := a.w.app.sessions.List(a.w.t.Context(), a.w.app.sessionStore, a.id, a.w.now())
	if err != nil {
		a.w.t.Fatal(err)
	}
	return len(l)
}

// code is what the authenticator app shows now. A code is good once, so the clock moves to
// the next one first.
func (a *account) code() string {
	a.w.t.Helper()
	a.w.shared.clock.advance(30 * time.Second)
	return codeAt(a.w.t, a.secret, a.w.now())
}

func codeAt(t testing.TB, secret string, at time.Time) string {
	t.Helper()
	c, err := totptest.Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wrongCode is six digits that no step near now accepts.
func (a *account) wrongCode() string {
	a.w.t.Helper()
	var near []string
	for d := -2; d <= 2; d++ {
		near = append(near, codeAt(a.w.t, a.secret, a.w.now().Add(time.Duration(d)*30*time.Second)))
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !slices.Contains(near, c) {
			return c
		}
	}
}

func (a *account) recoveryCode() string {
	a.w.t.Helper()
	if len(a.codes) == 0 {
		a.w.t.Fatal("no recovery code is left")
	}
	c := a.codes[0]
	a.codes = a.codes[1:]
	return c
}

func (a *account) password(b *browser) answer {
	return b.post("/signin", signInBody{Address: a.address, Typed: a.typed})
}

// signedIn is a browser in which the owner has signed in, with everything the account asks.
func (a *account) signedIn() *browser {
	a.w.t.Helper()
	b := a.w.browser()
	a.signIn(b)
	return b
}

func (a *account) signIn(b *browser) {
	a.w.t.Helper()
	var first signedIn
	if a.typed != "" {
		first = into[signedIn](a.password(b).want(http.StatusOK))
	}
	switch {
	case first.SignedIn:
	case a.typed == "":
		a.signInWithKey(b, a.keys[0]).want(http.StatusOK)
	case a.secret != "":
		b.post("/signin/totp", codeBody{Challenge: first.Challenge, Code: a.code()}).want(http.StatusOK)
	case len(a.keys) > 0:
		a.keyAfterPassword(b, first.Challenge, a.keys[0]).want(http.StatusOK)
	default:
		a.w.t.Fatal("this account cannot sign in")
	}
	if b.jar[sessionCookie] == "" {
		a.w.t.Fatal("a sign-in set no cookie")
	}
}

func (a *account) signInWithKey(b *browser, k *key) answer {
	a.w.t.Helper()
	g := into[begun](b.post("/signin/passkey/begin", keyBeginBody{}).want(http.StatusOK))
	return b.post("/signin/passkey/finish", keyFinishBody{FlowID: g.FlowID, Response: k.assert(a.w.t, g.Options)})
}

func (a *account) keyAfterPassword(b *browser, challenge string, k *key) answer {
	a.w.t.Helper()
	g := into[begun](b.post("/signin/factor/begin", factorBeginBody{Challenge: challenge}).want(http.StatusOK))
	return b.post("/signin/factor/finish", factorFinishBody{Challenge: challenge, FlowID: g.FlowID, Response: k.assert(a.w.t, g.Options)})
}

// prove is what the owner brings to a step-up for an action: the password, and the second
// factor when the account has one.
func (a *account) prove(b *browser, action, about string) proofs {
	a.w.t.Helper()
	p := proofs{Typed: a.typed}
	h := a.holdings()
	switch {
	case h.enabledCode():
		p.Code = a.code()
	case h.usableKey():
		p = a.keyProof(b, action, about, a.keys[0])
		p.Typed = a.typed
	case h.provable():
		p.Recovery = a.recoveryCode()
	}
	return p
}

func (a *account) keyProof(b *browser, action, about string, k *key) proofs {
	a.w.t.Helper()
	g := into[begun](b.post("/step-up/passkey/begin", stepUpKeyBody{Action: action, Key: about}).want(http.StatusOK))
	return proofs{FlowID: g.FlowID, Passkey: k.assert(a.w.t, g.Options)}
}

// move changes the address of the account, as an application does that has such a route: the
// row, and every link that is out. It leaves the version, the epoch and the flags.
func (a *account) move(w *world) {
	w.t.Helper()
	next := strings.ToLower(rand.Text()) + "@example.test"
	err := w.app.inTx(w.t.Context(), func(tx *sql.Tx, st stores) error {
		if err := one(changed(w.t.Context(), tx, `UPDATE users SET address = $1 WHERE id = $2`, next, a.id)); err != nil {
			return err
		}
		return w.app.invalidateLinks(w.t.Context(), st.tokens, a.id, w.now())
	})
	if err != nil {
		w.t.Fatalf("change the address: %v", err)
	}
}

// bump is a credential change by somebody else: it raises the epoch and nothing else that a
// request could trip over.
func (a *account) bump(w *world) {
	w.t.Helper()
	if err := raiseEpoch(w.t.Context(), w.app.db, a.id); err != nil {
		w.t.Fatal(err)
	}
}

// --- a password policy that costs nothing

// quickPolicy answers as the real one does, over SHA-256. TestQuickPolicy_AnswersAsTheRealOne
// holds it to that. The tests of a password rule use the real one.
type quickPolicy struct{}

const (
	quickPrefix = "quick$"
	olderPrefix = "older$" // a string that wants a rehash
)

func quickEncode(prefix string, input []byte) string {
	salt := rand.Text()
	sum := sha256.Sum256(append([]byte(salt), input...))
	return prefix + salt + "$" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (quickPolicy) Verify(_ context.Context, input []byte, encoded string) (hash.Result, error) {
	prefix, rest, _ := strings.Cut(encoded, "$")
	salt, want, ok := strings.Cut(rest, "$")
	sum := sha256.Sum256(append([]byte(salt), input...))
	if !ok || base64.RawStdEncoding.EncodeToString(sum[:]) != want {
		return hash.Result{}, hash.ErrMismatch
	}
	if prefix+"$" == olderPrefix {
		return hash.Result{NeedsRehash: true, NewEncoded: quickEncode(quickPrefix, input)}, nil
	}
	return hash.Result{}, nil
}

func (quickPolicy) Equalise(context.Context, []byte) error { return hash.ErrMismatch } //nolint:misspell // its name in package hash

func (quickPolicy) Check(_ context.Context, np hash.NewPassword) error {
	if n := len([]rune(string(np.Password))); n < np.MinRunes {
		return &hash.RejectedError{Reason: hash.TooShort, MinRunes: np.MinRunes, MaxBytes: 1024}
	}
	if string(np.Password) == commonInput {
		return &hash.RejectedError{Reason: hash.Blocklisted, MinRunes: np.MinRunes, MaxBytes: 1024}
	}
	return nil
}

func (q quickPolicy) Hash(ctx context.Context, np hash.NewPassword) (string, error) {
	if err := q.Check(ctx, np); err != nil {
		return "", err
	}
	return quickEncode(quickPrefix, np.Password), nil
}

// commonInput is on the blocklist of the tests.
const commonInput = "correct horse battery staple"

type blocklist struct {
	mu    sync.Mutex
	asked []hash.NewPassword // Password is left out
}

func (b *blocklist) Blocked(_ context.Context, input []byte, words []string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.asked = append(b.asked, hash.NewPassword{Words: slices.Clone(words)})
	return string(input) == commonInput, nil
}

func (b *blocklist) count() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.asked) }

// recorded is the real policy and what was asked of it.
type recorded struct {
	hashing
	list *blocklist
	mu   sync.Mutex
	ran  []string
	sets []hash.NewPassword // Password is left out
}

// slots bounds the key derivations of the whole run: each takes 19 MiB, and with the race
// detector most of a second.
var slots = make(chan struct{}, 4)

func realHashing(t testing.TB) *recorded {
	t.Helper()
	list := &blocklist{}
	p, err := newPolicy(list, 4)
	if err != nil {
		t.Fatal(err)
	}
	return &recorded{hashing: p, list: list}
}

func (r *recorded) note(what string) func() {
	r.mu.Lock()
	r.ran = append(r.ran, what)
	r.mu.Unlock()
	slots <- struct{}{}
	return func() { <-slots }
}

func (r *recorded) Verify(ctx context.Context, input []byte, encoded string) (hash.Result, error) {
	defer r.note("verify")()
	return r.hashing.Verify(ctx, input, encoded)
}

func (r *recorded) Equalise(ctx context.Context, input []byte) error { //nolint:misspell // its name in package hash
	defer r.note("equalize")()
	return r.hashing.Equalise(ctx, input) //nolint:misspell // its name in package hash
}

func (r *recorded) Hash(ctx context.Context, np hash.NewPassword) (string, error) {
	defer r.note("hash")()
	r.mu.Lock()
	r.sets = append(r.sets, hash.NewPassword{MinRunes: np.MinRunes, Words: slices.Clone(np.Words)})
	r.mu.Unlock()
	return r.hashing.Hash(ctx, np)
}

// take returns what ran since the last time.
func (r *recorded) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.ran
	r.ran = nil
	return out
}

func stdin(line string) io.Reader { return strings.NewReader(line + "\n") }

func sessionWith(methods []amr.Method, proven []amr.Proof) session.Session {
	return session.Session{Methods: methods, Proofs: proven}
}

var clients atomic.Uint32

// someClient is an address no other call returns.
func someClient(t testing.TB) netip.Addr {
	t.Helper()
	n := clients.Add(1)
	return netip.AddrFrom4([4]byte{198, 51, byte(n >> 8), byte(n)})
}

// lossy is a log that cannot take one kind of event.
type lossy struct {
	audit.Logger
	kind audit.Kind
}

func (l lossy) Log(ctx context.Context, e audit.Event) error {
	if e.Kind() == l.kind {
		return errInjected
	}
	return l.Logger.Log(ctx, e)
}

func nothing(context.Context, *unit) error { return nil }

func (n noted) Hash(ctx context.Context, np hash.NewPassword) (string, error) {
	if err := n.w.emit(&step{text: "-- hash"}); err != nil {
		return "", err
	}
	return n.hashing.Hash(ctx, np)
}
