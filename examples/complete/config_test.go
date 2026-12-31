package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func environment(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) { v, ok := vars[name]; return v, ok }
}

func TestConfig_Refusals(t *testing.T) {
	t.Parallel()
	if _, err := loadConfig(environment(nil)); err != nil {
		t.Fatalf("the defaults: %v", err)
	}
	if _, err := loadConfig(environment(map[string]string{envKey: base64.StdEncoding.EncodeToString(make([]byte, keyBytes))})); err != nil {
		t.Fatalf("a key of the right length: %v", err)
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, keyBytes-1))
	long := base64.StdEncoding.EncodeToString(make([]byte, keyBytes+1))
	for _, tc := range []struct{ name, variable, value string }{
		{"a short key", envKey, short},
		{"a long key", envKey, long},
		{"a key that is no base64", envKey, "%%%-not-base64"},
		{"an empty key", envKey, ""},
		{"an origin elsewhere", envOrigin, "http://example.test:8080"},
		{"an origin with TLS", envOrigin, "https://localhost:8080"},
		{"an origin with a path", envOrigin, "http://localhost:8080/app"},
		{"an origin that hides its host", envOrigin, "http://localhost@example.test"},
		{"a listener for everybody", envListen, "0.0.0.0:8080"},
		{"a listener without a host", envListen, ":8080"},
		{"a provider for everybody", envIDP, "0.0.0.0:8443"},
		{"a provider without a port", envIDP, "127.0.0.1"},
		{"an unknown driver", envDriver, "no-such-driver"},
		{"no database", envDSN, ""},
		{"no database for sessions", envSessions, ""},
	} {
		_, err := loadConfig(environment(map[string]string{tc.variable: tc.value}))
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.variable) {
			t.Errorf("%s: the error does not name %s: %v", tc.name, tc.variable, err)
		}
		if tc.value != "" && strings.Contains(err.Error(), tc.value) {
			t.Errorf("%s: the error repeats the value", tc.name)
		}
	}
}

const generatedKeyLine = "no key was given, so one was made: sessions, links and authenticator apps end when this program stops"

func TestConfig_GeneratedKeyIsLogged(t *testing.T) {
	t.Parallel()
	dsn := "file:" + filepath.Join(databaseDir(t), "complete.db")
	if onServer() {
		dsn = newDatabase(t)
	}
	boot := func(vars map[string]string) (*world, string) {
		t.Helper()
		vars[envDriver], vars[envDSN] = testDriverName(), dsn
		cfg, err := loadConfig(environment(vars))
		if err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		s := &shared{}
		a, closeAll, err := start(context.Background(), &cfg, slog.New(slog.NewTextHandler(&log, nil)), &s.log)
		if err != nil {
			t.Fatal(err)
		}
		a.hashing = quickPolicy{}
		t.Cleanup(func() {
			if closeErr := closeAll(); closeErr != nil {
				t.Error(closeErr)
			}
		})
		s.dsn = dsn
		return &world{t: t, app: a, w: &wrapper{}, shared: s, handler: a.routes()}, log.String()
	}
	lines := func(log string) int { return strings.Count(log, generatedKeyLine) }

	first, log := boot(map[string]string{})
	if lines(log) != 1 {
		t.Fatalf("%d lines about the key, want 1: %s", lines(log), log)
	}
	for line := range strings.Lines(log) {
		// A line with an attribute could carry the key.
		if strings.Contains(line, generatedKeyLine) && !strings.HasSuffix(strings.TrimSpace(line), `msg="`+generatedKeyLine+`"`) {
			t.Fatalf("the line has attributes: %s", line)
		}
	}
	a := first.account()
	b := a.signedIn()
	if !b.signedIn() {
		t.Fatal("the session does not verify in the start that minted it")
	}
	second, log := boot(map[string]string{})
	if lines(log) != 1 {
		t.Fatal("the second start says nothing")
	}
	if b.on(second).signedIn() {
		t.Fatal("a session outlived the key it was made under: the generated key is a fixed one")
	}

	given := map[string]string{envKey: base64.StdEncoding.EncodeToString([]byte(randomKey().Reveal()))}
	third, log := boot(given)
	if lines(log) != 0 {
		t.Fatal("the line is there although a key was given")
	}
	a.w = third
	c := a.signedIn()
	fourth, _ := boot(given)
	if !c.on(fourth).signedIn() {
		t.Fatal("a session ended with a restart under the same key")
	}
}

func TestRun_ServesUntilItIsStopped(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &logLines{}
	vars := map[string]string{envListen: "127.0.0.1:0", envIDP: "127.0.0.1:0", envDSN: "file:" + filepath.Join(databaseDir(t), "complete.db")}
	ended := make(chan error, 1)
	go func() { ended <- run(ctx, nil, environment(vars), http.NoBody, out) }()
	for deadline := time.Now().Add(overlapLimit); !strings.Contains(out.String(), "open "+testOrigin); {
		select {
		case err := <-ended:
			t.Fatalf("the program ended: %v: %s", err, out.String())
		case <-time.After(time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("the program did not start: %s", out.String())
		}
	}
	cancel()
	if err := <-ended; err != nil {
		t.Fatalf("run: %v", err)
	}
	if n := strings.Count(out.String(), "seeded "); n != 2 {
		t.Fatalf("%d accounts were seeded, want 2", n)
	}
	// Without the key of the running program a command would seal what that one cannot open.
	if err := run(t.Context(), []string{"operator", "invalidate-password", "bcrypt@example.test"}, environment(vars), http.NoBody, out); err == nil || !strings.Contains(err.Error(), envKey) {
		t.Fatalf("a command without the key answers %v", err)
	}
	vars[envKey] = base64.StdEncoding.EncodeToString([]byte(randomKey().Reveal()))
	delete(vars, envIDP) // a command needs to know the port, and listens nowhere
	// Somebody else has asked for a link, and no program is running to send it.
	cfg, err := loadConfig(environment(vars))
	if err != nil {
		t.Fatal(err)
	}
	a, closeAll, err := start(t.Context(), &cfg, slog.New(slog.NewTextHandler(out, nil)), out)
	if err != nil {
		t.Fatal(err)
	}
	err = a.enqueue(t.Context(), a.db, letter{Kind: mailReset, Address: "carried@example.test", Send: true}, facts{})
	if err = errors.Join(err, closeAll()); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"operator", "invalidate-password", "bcrypt@example.test"}, environment(vars), http.NoBody, out); err != nil {
		t.Fatalf("an operator's command: %v", err)
	}
	if !strings.Contains(out.String(), "mail to bcrypt@example.test: "+noticeInvalidated.Title) {
		t.Fatal("the owner was not told")
	}
	if strings.Contains(out.String(), "#reset=") {
		t.Fatal("the command printed the link of another account")
	}
	for _, args := range [][]string{{"serve"}, {"operator"}, {"operator", "invalidate-password"}, {"operator", "unknown", "bcrypt@example.test"}} {
		if err := run(t.Context(), args, environment(vars), http.NoBody, out); err == nil {
			t.Errorf("%q ran", args)
		}
	}
}

// A sweep deletes what has expired on every instance, and nothing that another instance
// whose clock is behind still accepts.
func TestSweep_StaysBehindItsOwnClock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	now := w.now()
	for id, expires := range map[string]time.Duration{"live": clockSkew / 2, "just": -clockSkew / 2, "long": -2 * clockSkew} {
		if err := putOpening(t.Context(), w.app.db, &opening{ID: id, Subject: "s", Family: "f", Action: actionAddKey, Epoch: 1, ExpiresAt: now.Add(expires)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.app.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	left, err := texts(t.Context(), w.app.db, `SELECT id FROM opened ORDER BY id`)
	if err != nil || !slices.Equal(left, []string{"just", "live"}) {
		t.Fatalf("after a sweep %q are left, %v", left, err)
	}
}

// What package sqlstore asks of a SQLite connection is on the connection that open returns.
func TestOpen_SQLiteAsTheStoreAsks(t *testing.T) {
	t.Parallel()
	if testDriverName() != driverSQLite {
		return
	}
	dsn := "file:" + databaseDir(t) + "/pragmas.db"
	db, err := open(t.Context(), driverSQLite, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // a test
	for pragma, want := range map[string]string{"busy_timeout": "60000", "journal_mode": "wal", "synchronous": "2"} {
		var got string
		if err := db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got); err != nil || got != want {
			t.Errorf("PRAGMA %s is %q, want %q (%v)", pragma, got, want, err)
		}
	}
	if !strings.Contains(address(driverSQLite, dsn), "_txlock=immediate") || db.Stats().MaxOpenConnections != 1 {
		t.Error("a writing transaction does not take the write lock at its start on one connection")
	}
}

// The seeded account of another system keeps its second factor.
func TestSeed_CarriedAccountKeepsItsSecondFactor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := w.app.seed(t.Context(), &logLines{}); err != nil {
		t.Fatal(err)
	}
	for address, held := range map[string]bool{"bcrypt@example.test": false, "carried@example.test": true} {
		u, err := userByAddress(t.Context(), w.app.db, address)
		if err != nil || (u.unconverted() != nil) != held {
			t.Errorf("%s: carried factor in force %t, want %t, %v", address, u.unconverted() != nil, held, err)
		}
	}
}

// With a second address the sessions live there, and one that cannot be opened stops the
// program: sessions in the other database would not be the ones the operator asked for.
func TestStart_SessionsInADatabaseOfTheirOwn(t *testing.T) {
	t.Parallel()
	vars := map[string]string{envDriver: testDriverName(), envDSN: newDatabase(t), envSessions: newDatabase(t)}
	boot := func() (*app, func() error, error) {
		cfg, err := loadConfig(environment(vars))
		if err != nil {
			t.Fatal(err)
		}
		return start(context.Background(), &cfg, slog.New(slog.NewTextHandler(&logLines{}, nil)), io.Discard)
	}
	a, closeAll, err := boot()
	if err != nil {
		t.Fatal(err)
	}
	if !a.split() {
		t.Error("the sessions are in the database of the accounts")
	}
	if err = closeAll(); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*sql.DB{a.db, a.sessionsDB} {
		if db.PingContext(t.Context()) == nil {
			t.Error("a database stays open after the program has closed them")
		}
	}
	vars[envSessions] = "file:/no/such/directory/sessions.db"
	if _, _, err = boot(); err == nil {
		t.Fatal("the program starts without the database of its sessions")
	}
}
