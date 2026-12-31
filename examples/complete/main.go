// Command complete is a runnable application on the packages of this module: sign-up,
// password sign-in, a mailed step-up, an authenticator app, recovery codes, passkeys, a sign-in
// through an identity provider, step-ups before changes of the account, resets, and the order
// that each of them asks of its caller.
//
//	cd examples/complete && go run .   # then open http://localhost:8080
//
// It keeps everything in a SQLite file beside it and prints its mail. It is a
// demonstration and not production code: it speaks plain HTTP on this machine alone. The
// provider is a stand-in that it serves itself, with a certificate that no browser knows.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite" // the driver "sqlite"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/hash"
	"github.com/meysam81/go-auth/v2/httpmw"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// The environment.
const (
	envListen   = "COMPLETE_LISTEN"
	envOrigin   = "COMPLETE_ORIGIN"
	envDriver   = "COMPLETE_DRIVER"       // "sqlite", or a PostgreSQL driver that the build adds
	envDSN      = "COMPLETE_DSN"          // for sqlite a file: address
	envSessions = "COMPLETE_SESSIONS_DSN" // set: sessions live in a database of their own
	envKey      = "COMPLETE_KEY"          // 32 random bytes in base64
	envIDP      = "COMPLETE_IDP_LISTEN"   // where the stand-in for a provider listens; part of its issuer, so of every link
)

const (
	driverSQLite = "sqlite"
	rpID         = "localhost"

	ttlStepUp   = 10 * time.Minute // of the mailed step-up, and of the cookie beside it
	ttlCeremony = 5 * time.Minute  // of a WebAuthn ceremony
)

// policy is the one classification of every method. A recovery code counts as something the
// owner has, and backs a session only while its sheet is held.
var policy = amr.Standard().With(methodRecovery, amr.Factor{Class: amr.Possession, Input: amr.RecoveryInput})

const methodRecovery amr.Method = "rc"

type config struct {
	Listen, Origin   string
	IDP              string
	Driver           string
	DSN, SessionsDSN string
	Key              keyring.Secret // zero: one is made at the start, and the log says so
	Limits           limits
}

// limits are every budget and window of the application, by name.
type limits struct {
	Request       time.Duration // the longest one request may take
	UpgradeWindow time.Duration // how recent a sign-in with two factors must be for the browser to save a passkey

	Pair         attempt.Limit      // password: one address from one network
	Identifier   attempt.Thresholds // password: one address
	SourceNarrow attempt.Limit      // password: failures of one network
	SourceWide   attempt.Limit

	SignUps       attempt.Limit // one network
	LinkSource    attempt.Limit // mailed links asked for from one network
	LinkRecipient attempt.Limit // mail to one address that anybody can cause
	StepUpMail    attempt.Limit // the mailed step-up of one account, apart from every other mail
	StepUpFirst   attempt.Limit // passwords in a step-up of one account
	StepUpSecond  attempt.Limit // second proofs in a step-up of one account
	Begins        attempt.Limit // passkey ceremonies begun from one network, or in one session
	Federations   attempt.Limit // sign-ins through a provider begun from one network

	Challenge       challenge.Budget // the second step after a password
	Federated       challenge.Budget // the second step after a provider
	Recovery        challenge.Budget
	StepUps         challenge.Budget
	CodeFailures    int // wrong codes in a row that turn an authenticator off
	KDFs            int // key derivations at once; each takes 19 MiB
	Deadline        time.Duration
	SessionIdle     time.Duration
	SessionLifetime time.Duration

	SendDeadline time.Duration // the longest one message may take to be sent
	SendLease    time.Duration // how long a claimed message is its worker's; above SendDeadline and clockSkew together
	SendRetry    time.Duration // the wait after a first failure; each one after it is four times as long
	SendAttempts int           // after so many a message is given up
}

func defaultLimits() limits {
	return limits{
		Request:       30 * time.Second,
		UpgradeWindow: 5 * time.Minute,
		Pair:          attempt.Limit{Max: 10, Window: 15 * time.Minute},
		Identifier:    attempt.Thresholds{Friction: 5, Ceiling: 20, Stop: 200, Window: 24 * time.Hour},
		SourceNarrow:  attempt.Limit{Max: 50, Window: time.Hour},
		SourceWide:    attempt.Limit{Max: 500, Window: time.Hour},
		SignUps:       attempt.Limit{Max: 20, Window: time.Hour},
		LinkSource:    attempt.Limit{Max: 30, Window: time.Hour},
		LinkRecipient: attempt.Limit{Max: 5, Window: time.Hour},
		StepUpMail:    attempt.Limit{Max: 5, Window: time.Hour},
		StepUpFirst:   attempt.Limit{Max: 10, Window: 15 * time.Minute},
		// Below CodeFailures: with the password known, one window of step-ups does not turn an
		// authenticator off.
		StepUpSecond: attempt.Limit{Max: 8, Window: 15 * time.Minute},
		Begins:       attempt.Limit{Max: 60, Window: time.Minute},
		Federations:  attempt.Limit{Max: 30, Window: time.Minute},

		// Together below CodeFailures: one window of second steps, after the password and after
		// the provider, does not turn an authenticator off.
		Challenge:       challenge.Budget{PerChallenge: 5, PerSubject: 10, Window: 15 * time.Minute},
		Federated:       challenge.Budget{PerChallenge: 5, PerSubject: 9, Window: 15 * time.Minute},
		Recovery:        challenge.Budget{PerChallenge: 5, PerSubject: 10, Window: 15 * time.Minute},
		StepUps:         challenge.Budget{PerChallenge: 5, PerSession: 15, PerSubject: 30, Window: 15 * time.Minute},
		CodeFailures:    20,
		KDFs:            4,
		Deadline:        10 * time.Second,
		SessionIdle:     2 * time.Hour,
		SessionLifetime: 12 * time.Hour,

		SendDeadline: 10 * time.Second,
		SendLease:    2 * time.Minute,
		SendRetry:    30 * time.Second,
		SendAttempts: 5,
	}
}

// loadConfig names the variable that is wrong and never its value.
func loadConfig(lookup func(string) (string, bool)) (config, error) {
	get := func(name, otherwise string) string {
		if v, ok := lookup(name); ok {
			return v
		}
		return otherwise
	}
	cfg := config{
		Listen: get(envListen, "localhost:8080"),
		IDP:    get(envIDP, "127.0.0.1:8443"),
		Origin: get(envOrigin, "http://localhost:8080"),
		Driver: get(envDriver, driverSQLite),
		DSN:    get(envDSN, "file:complete.db"),
		Limits: defaultLimits(),
	}
	if _, set := lookup(envDSN); !set && cfg.Driver != driverSQLite {
		cfg.DSN = "" // the default is a file for SQLite
	}
	if !loopback(cfg.Listen) {
		return config{}, fmt.Errorf("%s: this program listens on this machine alone: give localhost, 127.0.0.1 or [::1] and a port", envListen)
	}
	if !loopback(cfg.IDP) {
		return config{}, fmt.Errorf("%s: the stand-in signs anybody in: give an address of this machine alone, and a port", envIDP)
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != rpID || u.Scheme+"://"+u.Host != cfg.Origin {
		return config{}, fmt.Errorf("%s: this program is for http://localhost and a port", envOrigin)
	}
	if !slices.Contains(sql.Drivers(), cfg.Driver) {
		return config{}, fmt.Errorf("%s: this build has no such driver", envDriver)
	}
	if cfg.DSN == "" {
		return config{}, fmt.Errorf("%s: name a database", envDSN)
	}
	if v, set := lookup(envSessions); set {
		if v == "" {
			return config{}, fmt.Errorf("%s: name a database, or leave it out", envSessions)
		}
		cfg.SessionsDSN = v
	}
	if v, set := lookup(envKey); set {
		raw, decodeErr := base64.StdEncoding.DecodeString(v)
		if decodeErr != nil || len(raw) != keyBytes {
			return config{}, fmt.Errorf("%s: give %d random bytes in base64", envKey, keyBytes)
		}
		cfg.Key = keyring.NewSecret(string(raw))
	}
	return cfg, nil
}

const keyBytes = 32

func loopback(address string) bool {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	return err == nil && port != "" && (host == rpID || ip != nil && ip.IsLoopback())
}

// ring makes the key ring. An application takes its key from a secret store, and gives a
// second key to every instance as verify-only before it makes it the active one.
func (c *config) ring(log *slog.Logger) (*keyring.Ring, error) {
	key := c.Key
	if key.IsZero() {
		raw := make([]byte, keyBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		key = keyring.NewSecret(string(raw))
		log.Warn("no key was given, so one was made: sessions, links and authenticator apps end when this program stops")
	}
	return keyring.New(keyring.Key{ID: "k1", Secret: key, State: keyring.Active})
}

// hashing is the password policy: a *hash.Policy.
type hashing interface {
	Verify(ctx context.Context, password []byte, encoded string) (hash.Result, error)
	Equalise(ctx context.Context, password []byte) error //nolint:misspell // its name in package hash
	Check(ctx context.Context, np hash.NewPassword) error
	Hash(ctx context.Context, np hash.NewPassword) (string, error)
}

func newPolicy(blocked hash.Blocklist, kdfs int) (*hash.Policy, error) {
	params := hash.RecommendedArgon2id()
	return hash.New(hash.Config{
		Params:             params,
		MaxStoredMemoryKiB: params.MemoryKiB,
		Bcrypt:             hash.ImportBcrypt(bcryptCost), // the seed has rows of an older system
		Other:              hash.NoOtherParams(),
		Blocklist:          blocked,
		MaxBytes:           1024,
		Concurrency:        kdfs,
	})
}

// deps is what the application is built from. Everything else it makes itself.
type deps struct {
	db         *sql.DB
	sessionsDB *sql.DB // the same as db when there is one database
	dialect    sqlstore.Dialect
	ring       *keyring.Ring
	log        *slog.Logger
	events     audit.Logger
	mail       mailer
	hashing    hashing
	now        func() time.Time
	outbound   *httpx.Client // reaches the providers
	offered    []oidcrp.Provider
}

type app struct {
	deps
	cfg     config
	unbound stores // each call commits by itself
	// sessionStore is always outside the application's transactions, but for the revoke that
	// rides a change.
	sessionStore *sqlstore.SessionStore

	sessions   *session.Manager
	challenges *challenge.Manager
	totps      *totp.Manager
	codes      *recovery.Manager
	resets     *token.Manager
	stepUps    *token.Manager
	factors    *token.Manager
	verifies   *token.Manager
	guard      *attempt.PasswordGuard
	rp         *webauthn.RP
	federation *oidcrp.Client
	providers  oidcrp.ProviderResolver

	signUps, linkSource, linkRecipient, stepUpMail, stepUpFirst, stepUpSecond, begins, federations *attempt.Limiter

	cookie        *httpmw.Cookie // the session
	browserCookie *httpmw.Cookie // the browser that typed a password past the ceiling
	addresses     *httpmw.ClientAddr
	own           *idp // the stand-in for a provider that serve runs
	guardOrigin   func(http.Handler) http.Handler
	authenticate  func(http.Handler) http.Handler
}

// newApp builds every manager once, at the start. Each constructor refuses a value that is
// missing or out of range, so a mistake here stops the program and not a sign-in.
func newApp(cfg config, d deps) (*app, error) {
	a := &app{deps: d, cfg: cfg}
	l := &cfg.Limits
	var errs []error
	check := func(err error) { errs = append(errs, err) }

	h, err := sqlstore.New(d.db, d.dialect)
	check(err)
	a.unbound, err = newStores(h)
	check(err)
	sh, err := sqlstore.New(d.sessionsDB, d.dialect)
	check(err)
	a.sessionStore, err = sqlstore.NewSessionStore(sh)
	check(err)

	a.sessions, err = session.New(session.Config{
		Ring: d.ring, Audit: d.events, Policy: policy,
		Lifetime: l.SessionLifetime, Idle: l.SessionIdle, Deadline: l.Deadline, TouchEvery: 5 * time.Minute,
		Revocation: session.LiveSessions(0), Rotation: session.NoRotation(), Reads: session.ReadYourWrites,
	})
	check(err)
	a.challenges, err = challenge.New(challenge.Config{
		Ring: d.ring, Audit: d.events, Policy: policy, TTL: 5 * time.Minute, StageTTL: 5 * time.Minute, HardTTL: 15 * time.Minute,
		SignIn: l.Challenge, FederatedSignIn: l.Federated, StepUp: l.StepUps, Recovery: l.Recovery,
	})
	check(err)
	a.totps, err = totp.New(totp.Config{Ring: d.ring, Audit: d.events, Issuer: "complete example", PendingTTL: 10 * time.Minute, MaxFailures: l.CodeFailures})
	check(err)
	a.codes, err = recovery.New(recovery.Config{Ring: d.ring, Audit: d.events, Count: 10, Method: methodRecovery})
	check(err)
	a.rp, err = webauthn.New(webauthn.Config{RPID: rpID, RPName: "complete example", Origins: []string{cfg.Origin}, Audit: d.events, Timeout: ttlCeremony, Now: d.now})
	check(err)
	a.federation, err = oidcrp.New(oidcrp.Config{
		HTTP: d.outbound, Audit: d.events, Cookie: oidcrp.LoopbackCookie(), FlowTTL: ttlFederation, HandoffTTL: ttlHandoff,
		MetadataTTL: time.Hour, ClockSkew: time.Minute,
	})
	check(err)
	a.providers, err = oidcrp.Static(d.offered...)
	check(err)

	for _, m := range []struct {
		into    **token.Manager
		purpose token.Purpose
		ttl     time.Duration
	}{
		{&a.resets, purposeReset, time.Hour},
		{&a.stepUps, purposeStepUp, ttlStepUp},
		{&a.factors, purposeFactor, 30 * time.Minute},
		{&a.verifies, purposeVerify, 24 * time.Hour},
	} {
		*m.into, err = token.New(token.Config{Ring: d.ring, Audit: d.events, Purpose: m.purpose, TTL: m.ttl, Older: token.RevokeOlder})
		check(err)
	}

	a.guard, err = attempt.NewPasswordGuard(attempt.PasswordConfig{
		Ring: d.ring, Audit: d.events, Name: "password", Pair: l.Pair, Identifier: l.Identifier, SourceNarrow: l.SourceNarrow, SourceWide: l.SourceWide,
	})
	check(err)
	for _, b := range []struct {
		into  **attempt.Limiter
		name  string
		limit attempt.Limit
	}{
		{&a.signUps, "sign-up", l.SignUps},
		{&a.linkSource, "link-source", l.LinkSource},
		{&a.linkRecipient, "link-recipient", l.LinkRecipient},
		{&a.stepUpMail, "step-up-mail", l.StepUpMail},
		{&a.stepUpFirst, "step-up-first", l.StepUpFirst},
		{&a.stepUpSecond, "step-up-second", l.StepUpSecond},
		{&a.begins, "passkey-begin", l.Begins},
		{&a.federations, "federated-begin", l.Federations},
	} {
		*b.into, err = attempt.New(attempt.Config{Ring: d.ring, Audit: d.events, Name: b.name, Limit: b.limit})
		check(err)
	}

	// Lax, so that a mailed link opens the page signed in, and a provider's answer to a link comes
	// with the session that asked for it.
	a.cookie, err = httpmw.NewLoopbackCookie(httpmw.CookieConfig{Name: "complete_session", SameSite: httpmw.Lax})
	check(err)
	a.browserCookie, err = httpmw.NewLoopbackCookie(httpmw.CookieConfig{Name: "complete_browser", SameSite: httpmw.Strict})
	check(err)
	a.addresses, err = httpmw.NewClientAddr(httpmw.Direct())
	check(err)
	a.guardOrigin, err = httpmw.NewStrictOriginGuard(httpmw.GuardConfig{
		Trusted: []string{cfg.Origin}, Audit: d.events,
		Refuse: func(w http.ResponseWriter, r *http.Request, _ audit.Reason, _ error) {
			a.answer(w, r, http.StatusForbidden, refusalBody{Error: "This request came from another site.", Code: "origin"})
		},
	})
	check(err)
	a.authenticate, err = httpmw.NewSessionMiddleware(httpmw.SessionConfig{
		Extractors: []httpmw.Extractor{httpmw.FromCookie(a.cookie)},
		Manager:    a.sessions,
		Stores: func(*http.Request) (session.Store, session.CredentialReader, error) {
			return a.sessionStore, a, nil
		},
		Unauthorized: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			a.answer(w, r, http.StatusUnauthorized, refusalBody{Error: "Sign in first.", Code: "signed_out"})
		}),
		Unavailable: func(w http.ResponseWriter, r *http.Request, err error) { a.fail(w, r, err) },
		Now:         d.now,
	})
	check(err)
	err = errors.Join(errs...)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// endpoint is one line of the route table.
type endpoint struct {
	path    string
	session bool // behind the session middleware
	handler http.HandlerFunc
}

// posts is every route that can change something. All of them are POST, and all stand
// behind the origin guard: a flow and a mailed link are bound to no browser, so another
// site could otherwise finish its own sign-in in a visitor's. The callback of a provider is
// the one route beside them that takes something. Its flow is bound to the browser, and it
// grants nothing.
func (a *app) posts() []endpoint {
	return []endpoint{
		{"/signup", false, post(a, a.signUp)},
		{"/verify-address/request", false, post(a, a.requestLink(mailVerify))},
		{"/verify-address", false, post(a, a.verifyAddress)},
		{"/signin", false, post(a, a.signInWithPassword)},
		{"/signin/step-up", false, post(a, a.signInWithLink)},
		{"/signin/totp", false, post(a, a.secondStepCode)},
		{"/signin/recovery", false, post(a, a.secondStepRecovery)},
		{"/signin/factor/begin", false, post(a, a.secondStepKeyBegin)},
		{"/signin/factor/finish", false, post(a, a.secondStepKeyFinish)},
		{"/signin/passkey/begin", false, post(a, a.signInKeyBegin)},
		{"/signin/passkey/finish", false, post(a, a.signInKeyFinish)},
		{"/federated/begin", false, post(a, a.federatedBegin)},
		{"/federated/redeem", false, post(a, a.redeem)},
		{"/signout", false, post(a, a.signOut)},
		{"/signout/everywhere", true, post(a, a.signOutEverywhere)},
		{"/reset/request", false, post(a, a.requestLink(mailReset))},
		{"/reset", false, post(a, a.reset)},
		{"/step-up/passkey/begin", true, post(a, a.stepUpKeyBegin)},
		{"/account/mailbox", true, post(a, a.redeemMailboxProof)},
		{"/account/review", true, post(a, a.reviewed)},
		{"/account/totp/begin", true, post(a, a.enrolCode)},
		{"/account/totp/confirm", true, post(a, a.confirmCode)},
		{"/account/totp/remove", true, post(a, a.removeCode)},
		{"/account/passkeys/begin", true, post(a, a.addKeyBegin)},
		{"/account/passkeys/finish", true, post(a, a.addKeyFinish)},
		{"/account/passkeys/confirm", false, post(a, a.confirmKey)},
		{"/account/passkeys/remove", true, post(a, a.removeKey)},
		{"/account/passkeys/clear-mark", true, post(a, a.clearMark)},
		{"/account/passkeys/conditional/begin", true, post(a, a.saveKeyBegin)},
		{"/account/passkeys/conditional/finish", true, post(a, a.addKeyFinish)},
		{"/account/passkeys/conditional/confirm/begin", true, post(a, a.confirmSavedBegin)},
		{"/account/passkeys/conditional/confirm", true, post(a, a.confirmSaved)},
		{"/account/identities/begin", true, post(a, a.linkBegin)},
		{"/account/identities/remove", true, post(a, a.unlink)},
		{"/account/recovery/generate", true, post(a, a.generateSheet)},
		{"/account/recovery/remove", true, post(a, a.removeSheet)},
		{"/account/password", true, post(a, a.setPassword)},
		{"/account/password/remove", true, post(a, a.removePassword)},
		{"/account/delete", true, post(a, a.deleteAccount)},
	}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", page)
	mux.Handle("GET /me", a.authenticate(http.HandlerFunc(a.me)))
	mux.HandleFunc("GET "+callbackPath+"{provider}", a.callback)
	for _, e := range a.posts() {
		var h http.Handler = e.handler
		if e.session {
			h = a.authenticate(h)
		}
		mux.Handle("POST "+e.path, a.guardOrigin(h))
	}
	return mux
}

//go:embed index.html
var indexHTML []byte

// pagePolicy lets the page run its own script and style and nothing else, and nobody frame
// it.
var pagePolicy = fmt.Sprintf("default-src 'none'; connect-src 'self'; script-src 'sha256-%s'; style-src 'sha256-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	inlineHash("script"), inlineHash("style"))

func inlineHash(tag string) string {
	_, after, _ := strings.Cut(string(indexHTML), "<"+tag+">")
	text, _, _ := strings.Cut(after, "</"+tag+">")
	return base64.StdEncoding.EncodeToString(digestOf(text))
}

func page(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pagePolicy)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(indexHTML) //nolint:errcheck,gosec // a client that left
}

//go:embed app.sql
var appSQL string

// migrate makes the tables of the library and of the application.
func migrate(ctx context.Context, db *sql.DB, d sqlstore.Dialect) error {
	if err := sqlstore.Migrate(ctx, db, d); err != nil {
		return err
	}
	for statement := range strings.SplitSeq(appSQL, ";\n") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("make the tables of the application: %w", err)
		}
	}
	return nil
}

func dialectOf(driver string) sqlstore.Dialect {
	if driver == driverSQLite {
		return sqlstore.SQLite
	}
	return sqlstore.Postgres
}

// address adds what package sqlstore asks of a SQLite connection. It is part of the address
// because a pragma that is run through the pool reaches one connection of it.
func address(driver, dsn string) string {
	if driver != driverSQLite || strings.Contains(dsn, "_txlock=") {
		return dsn
	}
	q := url.Values{
		"_pragma": {"busy_timeout(60000)", "journal_mode(WAL)", "synchronous(FULL)"},
		"_txlock": {"immediate"}, // a transaction that writes takes the write lock when it begins
	}
	if strings.Contains(dsn, "?") {
		return dsn + "&" + q.Encode()
	}
	return dsn + "?" + q.Encode()
}

func open(ctx context.Context, driver, dsn string) (*sql.DB, error) {
	db, err := sql.Open(driver, address(driver, dsn))
	if err != nil {
		return nil, errors.New("the address of the database cannot be read") // the error may repeat it
	}
	db.SetMaxOpenConns(16)
	if driver == driverSQLite {
		db.SetMaxOpenConns(1) // one writer at a time: the calls stand in line here and not in SQLite
	}
	err = migrate(ctx, db, dialectOf(driver))
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

// bcryptCost is that of the rows an older system left.
const bcryptCost = 10

// seedRow is an account as an older system left it: a bcrypt password, and with carried an
// authenticator that nothing here has converted.
func seedRow(address string, typed []byte, carried string) (*user, error) {
	encoded, err := bcrypt.GenerateFromPassword(typed, bcryptCost)
	if err != nil {
		return nil, err
	}
	u := &user{ID: rand.Text(), Address: address, Verified: true, Encoded: string(encoded), Version: 1}
	u.Carried.Value, u.Carried.Enabled = carried, carried != ""
	return u, nil
}

// seed fills an empty database with two such accounts and prints what signs in to them.
func (a *app) seed(ctx context.Context, out io.Writer) error {
	var n int
	if err := a.db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil || n > 0 {
		return err
	}
	for _, s := range []struct {
		address string
		carried bool
	}{{"bcrypt@example.test", false}, {"carried@example.test", true}} {
		typed, carried := rand.Text(), ""
		if s.carried {
			carried = rand.Text() + "234567" // 32 characters of base32
		}
		u, err := seedRow(s.address, []byte(typed), carried)
		if err != nil {
			return err
		}
		if _, err = addUser(ctx, a.db, u); err != nil {
			return err
		}
		if _, err = fmt.Fprintf(out, "seeded %s with the password %s\n", s.address, typed); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.LookupEnv, os.Stdin, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "complete:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, lookup func(string) (string, bool), in io.Reader, out io.Writer) (err error) {
	cfg, err := loadConfig(lookup)
	if err != nil {
		return err
	}
	if len(args) > 0 && (args[0] != "operator" || cfg.Key.IsZero()) {
		// Under a key of its own the command would seal an authenticator, and mail links, that
		// the running program cannot open.
		return fmt.Errorf("%s\n\n%s must be the key of the running program", operatorUsage, envKey)
	}
	var provider net.Listener
	if len(args) == 0 {
		// Before anything else, since its address is part of what the application is built from. An
		// operator's command serves nothing: the running program has the address.
		if provider, err = new(net.ListenConfig).Listen(ctx, "tcp", cfg.IDP); err != nil {
			return fmt.Errorf("%s: %w", envIDP, err)
		}
		defer provider.Close() //nolint:errcheck // the server has closed it
		cfg.IDP = provider.Addr().String()
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	a, closeAll, err := start(ctx, &cfg, log, out)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeAll()) }()
	if len(args) > 0 {
		err = a.operate(ctx, args[1:], in)
		if err != nil {
			return err
		}
		return a.sendNotices(ctx)
	}
	err = a.seed(ctx, out)
	if err != nil {
		return err
	}
	return a.serve(ctx, provider)
}

// start opens the databases and builds the application.
func start(ctx context.Context, cfg *config, log *slog.Logger, out io.Writer) (*app, func() error, error) {
	events, err := audit.NewSlog(log) //nolint:contextcheck // it asks the handler once, at the start
	if err != nil {
		return nil, nil, err
	}
	ring, err := cfg.ring(log)
	if err != nil {
		return nil, nil, err
	}
	pol, err := newPolicy(hash.NoBlocklist(), cfg.Limits.KDFs)
	if err != nil {
		return nil, nil, err
	}
	own, err := newIDP(cfg.IDP, cfg.Origin, time.Now)
	if err != nil {
		return nil, nil, err
	}
	outbound, err := own.outbound()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", envIDP, err)
	}
	db, err := open(ctx, cfg.Driver, cfg.DSN)
	if err != nil {
		return nil, nil, err
	}
	closeAll := db.Close
	sessionsDB := db
	if cfg.SessionsDSN != "" {
		if sessionsDB, err = open(ctx, cfg.Driver, cfg.SessionsDSN); err != nil {
			return nil, nil, errors.Join(err, db.Close())
		}
		closeAll = func() error { return errors.Join(db.Close(), sessionsDB.Close()) }
	}
	a, err := newApp(*cfg, deps{
		db: db, sessionsDB: sessionsDB, dialect: dialectOf(cfg.Driver), ring: ring, log: log, events: events,
		mail: console{out}, hashing: pol, now: time.Now, outbound: outbound, offered: []oidcrp.Provider{own.provider()},
	})
	if err != nil {
		return nil, nil, errors.Join(err, closeAll())
	}
	a.own = own
	return a, closeAll, nil
}

func (a *app) serve(ctx context.Context, provider net.Listener) error {
	srv := &http.Server{
		Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: a.cfg.Limits.Request + 15*time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	a.log.Info("open " + a.cfg.Origin)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	worked := make(chan struct{})
	go func() {
		defer close(worked)
		a.keepHouse(ctx)
	}()
	standIn := a.own.server()
	failed := make(chan error, 2)
	go func() { failed <- srv.Serve(ln) }()
	go func() { failed <- standIn.ServeTLS(provider, "", "") }()
	select {
	case err = <-failed:
	case <-ctx.Done():
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = errors.Join(srv.Shutdown(grace), standIn.Shutdown(grace))
	}
	stop()
	<-worked
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// keepHouse runs what no request does: the queue once a second, and once a minute the
// removal of what has expired.
func (a *app) keepHouse(ctx context.Context) {
	queue, expired := time.NewTicker(time.Second), time.NewTicker(time.Minute)
	defer queue.Stop()
	defer expired.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-queue.C:
			err = a.work(ctx)
		case <-expired.C:
			err = a.sweep(ctx)
		}
		if err != nil && ctx.Err() == nil {
			a.log.Error("housekeeping failed and is repeated", "error", err)
		}
	}
}

// clockSkew is what the clocks of two instances may differ by. A sweep stays this far behind
// its own, or it would delete what another instance still accepts.
const clockSkew = time.Minute

const sweepLimit = 500

// sweep deletes what has expired, in small steps, until there is nothing more. Without it a
// budget, a flow and a link each leave a row for good.
func (a *app) sweep(ctx context.Context) error {
	before := a.now().Add(-clockSkew)
	dbs := []*sql.DB{a.db}
	if a.split() {
		dbs = append(dbs, a.sessionsDB)
	}
	for _, db := range dbs {
		h, err := sqlstore.New(db, a.dialect)
		if err != nil {
			return err
		}
		for {
			swept, sweepErr := sqlstore.Sweep(ctx, h, before, sweepLimit)
			if sweepErr != nil {
				return sweepErr
			}
			if swept == (sqlstore.Swept{}) {
				break
			}
		}
	}
	_, err := changed(ctx, a.db, `DELETE FROM opened WHERE expires_at <= $1`, before.UnixMicro())
	return err
}
