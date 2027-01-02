package sqltest

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

const (
	killedAt   = "SQLTEST_KILL_AT"
	killedRing = "SQLTEST_KILL_RING"
)

type ordersKit struct {
	h        sqlstore.Handle
	sessions *sqlstore.SessionStore
	tokens   *sqlstore.TokenStore
	m        *session.Manager
	tm       *token.Manager
}

func ordersKitOf(t *testing.T, h sqlstore.Handle, material string) ordersKit {
	t.Helper()
	ring, err := keyring.New(keyring.Key{ID: "kill", Secret: keyring.NewSecret(material), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	k := ordersKit{h: h}
	k.sessions, err = sqlstore.NewSessionStore(h)
	if err != nil {
		t.Fatal(err)
	}
	k.tokens, err = sqlstore.NewTokenStore(h)
	if err != nil {
		t.Fatal(err)
	}
	k.m, err = session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 24 * time.Hour, Idle: 12 * time.Hour, Deadline: 5 * time.Second,
		TouchEvery: session.NoTouch, Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	k.tm, err = token.New(token.Config{Ring: ring, Audit: audit.Discard(), Purpose: "reset", TTL: time.Hour, Older: token.KeepOlder})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (k ordersKit) request(cookie string, now, expires time.Time) session.AdoptRequest {
	since, err := k.m.Fingerprint(context.Background(), newSessionAccount(), "sub-"+cookie)
	if err != nil {
		panic(err)
	}
	return session.AdoptRequest{
		Token: keyring.NewSecret(cookie), Subject: "sub-" + cookie, Methods: []amr.Method{amr.PWD, amr.OTP},
		Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}, {Kind: amr.TOTPInput, ID: []byte("authenticator")}},
		Since:  since, AuthTime: now, CreatedAt: now, ExpiresAt: expires,
	}
}

func ordersInstant(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return time.UnixMicro(n)
}

// ordersWork runs until it is killed. A line "B ..." is a call that begins, "E ..." one
// that answered.
func ordersWork(t *testing.T, address, material string) {
	name, where, _ := strings.Cut(address, "|")
	d, dsn, driver := onSQLite, "file:"+where+"?_pragma=busy_timeout(60000)&_txlock=immediate", "sqlite"
	if name == onPostgres.name {
		base := postgresAddress(t)
		d, driver = onPostgres, "pgx"
		dsn = base + map[bool]string{true: "&", false: "?"}[strings.Contains(base, "?")] + "search_path=" + where + "&application_name=" + where
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(2)
	h, err := sqlstore.New(db, d.dialect)
	if err != nil {
		t.Fatal(err)
	}
	k := ordersKitOf(t, h, material)
	ctx := context.Background()
	account := newSessionAccount()
	heads := map[string]string{} // cookie to its token
	var secrets []string
	fmt.Println("ready")
	die := func(what string, err error) {
		fmt.Println("X", what, strings.ReplaceAll(fmt.Sprint(err), "\n", " "))
		os.Exit(3)
	}
	anyHead := func() string {
		for c := range heads {
			return c
		}
		return ""
	}
	for {
		now := time.Now().Truncate(time.Microsecond)
		at := strconv.FormatInt(now.UnixMicro(), 10)
		switch mrand.IntN(8) {
		case 0, 1:
			cookie, life := rand.Text(), time.Hour
			if mrand.IntN(3) == 0 {
				life = time.Second // for the sweep
			}
			exp := strconv.FormatInt(now.Add(life).UnixMicro(), 10)
			fmt.Println("B adopt", cookie, at, exp)
			ok, err := k.m.Adopt(ctx, k.sessions, k.request(cookie, now, now.Add(life)), now)
			if err != nil || !ok {
				die("adopt", err)
			}
			fmt.Println("E adopt", cookie)
			if life == time.Hour {
				heads[cookie] = cookie
			}
		case 2, 3:
			c := anyHead()
			if c == "" {
				continue
			}
			fmt.Println("B refresh", c, heads[c], at)
			got, err := k.m.Refresh(ctx, k.sessions, account, session.AdmitAll(), keyring.NewSecret(heads[c]), now)
			if err != nil {
				die("refresh", err)
			}
			heads[c] = got.Token.Reveal()
			fmt.Println("E refresh", c, heads[c])
		case 4:
			c := anyHead()
			if c == "" {
				continue
			}
			sum := ordersFamily(c)
			fmt.Println("B revoke", c)
			if err := k.m.Revoke(ctx, k.sessions, "sub-"+c, sum, now); err != nil {
				die("revoke", err)
			}
			delete(heads, c)
			fmt.Println("E revoke", c)
		case 5:
			s := rand.Text()
			fmt.Println("B import", s, at)
			if err := k.tm.Import(ctx, k.tokens, token.ImportRequest{Token: keyring.NewSecret(s), Subject: "sub-" + s, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}, now); err != nil {
				die("import", err)
			}
			secrets = append(secrets, s)
			fmt.Println("E import", s)
		case 6:
			if len(secrets) == 0 {
				continue
			}
			s := secrets[0]
			secrets = secrets[1:]
			fmt.Println("B consume", s)
			if _, err := k.tm.Consume(ctx, k.tokens, keyring.NewSecret(s), now); err != nil {
				die("consume", err)
			}
			fmt.Println("E consume", s)
		case 7:
			if _, err := sqlstore.Sweep(ctx, h, now.Add(2*time.Second), 20); err != nil {
				die("sweep", err)
			}
		}
	}
}

// Calls are killed at random points. What the database holds afterwards is whole
// decisions only.
func TestKilled_LeavesWholeDecisions(t *testing.T) { //nolint:paralleltest // it starts 600 processes, which would starve the tests beside it
	if address := os.Getenv(killedAt); address != "" {
		ordersWork(t, address, os.Getenv(killedRing))
		return
	}
	if testing.Short() {
		t.Skip("a run at volume is left to the tests without -short")
	}
	each(t, func(t *testing.T, d db) {
		const kills = 300
		pools := d.migratedAll(t, options{conns: 2}, options{conns: 2})
		p := pools[0]
		if err := pools[1].Close(); err != nil { // its share of the connections is for the child
			t.Fatal(err)
		}
		raw := make([]byte, 48)
		_, _ = rand.Read(raw)
		material := base64.RawURLEncoding.EncodeToString(raw)
		k := ordersKitOf(t, p.handle(t), material)
		ctx := t.Context()
		account := newSessionAccount()
		address := p.address(t)
		count := func(q string) int {
			var n int
			if err := p.QueryRowContext(ctx, q).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		tally := map[string]int{}
		cut := map[string]int{}
		for round := range kills {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKilled_LeavesWholeDecisions$", "-test.count=1") //nolint:gosec // G204: this test binary
			cmd.Env = append(os.Environ(), killedAt+"="+address, killedRing+"="+material)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(out)
			var seen []string
			for lines.Scan() && lines.Text() != "ready" {
				seen = append(seen, lines.Text())
			}
			timer := time.AfterFunc(time.Duration(mrand.IntN(60_000))*time.Microsecond, func() {
				_ = cmd.Process.Kill() //nolint:errcheck // how the child ended is asked below
			})
			var got [][]string
			for lines.Scan() {
				got = append(got, strings.Fields(lines.Text()))
			}
			timer.Stop()
			err = cmd.Wait()
			if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != -1 {
				t.Fatalf("round %d: the child ended by itself: %v %v %v", round, err, seen, got)
			}
			// A server ends what a killed client had under way in its own time, and a
			// statement that is still running there would be judged as half done: nothing
			// is read before the server holds no connection of the child.
			if d.dialect == sqlstore.Postgres {
				_, schema, _ := strings.Cut(address, "|")
				for deadline := time.Now().Add(time.Minute); count(`SELECT count(*) FROM pg_stat_activity WHERE application_name = '`+schema+`'`) != 0; {
					if time.Now().After(deadline) {
						t.Fatalf("round %d: the server still serves the killed process", round)
					}
					time.Sleep(time.Millisecond)
				}
			}
			// Whole decisions only.
			for what, q := range map[string]string{
				"a row without a family":                      `SELECT count(*) FROM goauth_session_tokens t WHERE NOT EXISTS (SELECT 1 FROM goauth_families f WHERE f.family = t.family)`,
				"a family without a row":                      `SELECT count(*) FROM goauth_families f WHERE NOT EXISTS (SELECT 1 FROM goauth_session_tokens t WHERE t.family = f.family)`,
				"an active family without exactly one head":   `SELECT count(*) FROM goauth_families f WHERE f.state = 2 AND (SELECT count(*) FROM goauth_session_tokens t WHERE t.family = f.family AND t.state = 1) <> 1`,
				"two pending rows":                            `SELECT count(*) FROM (SELECT family FROM goauth_session_tokens WHERE state = 2 GROUP BY family HAVING count(*) > 1) x`,
				"a head whose generation is not the family's": `SELECT count(*) FROM goauth_families f JOIN goauth_session_tokens t ON t.family = f.family AND t.state = 1 WHERE f.state = 2 AND t.generation <> f.generation`,
				"a successor on an ended family":              `SELECT count(*) FROM goauth_families f JOIN goauth_session_tokens t ON t.family = f.family WHERE f.state = 3 AND t.successor IS NOT NULL`,
			} {
				if n := count(q); n != 0 {
					t.Fatalf("round %d: %s: %d", round, what, n)
				}
			}
			// What the killed process had begun.
			done := map[string]bool{}
			refreshed := map[string]string{}
			revoked := map[string]bool{}
			consumed := map[string]bool{}
			for _, f := range got {
				if f[0] == "X" {
					t.Fatalf("round %d: %v", round, f)
				}
				if f[0] == "E" {
					done[f[1]+" "+f[2]] = true
					switch f[1] {
					case "refresh":
						refreshed[f[2]] = f[3]
					case "revoke":
						revoked[f[2]] = true
					case "consume":
						consumed[f[2]] = true
					}
				}
			}
			if n := len(got); n > 0 && got[n-1][0] == "B" {
				cut[got[n-1][1]]++
			}
			lastRefresh := map[string][]string{}
			for i, f := range got {
				if f[0] != "B" {
					continue
				}
				tally[f[1]]++
				answered := i+1 < len(got) && got[i+1][0] == "E"
				switch f[1] {
				case "refresh":
					lastRefresh[f[2]] = append(f[:5:5], strconv.FormatBool(answered))
				case "revoke":
					delete(lastRefresh, f[2])
					if !answered {
						revoked[f[2]] = false // not known
					}
				}
			}
			for _, f := range got {
				if f[0] != "B" {
					continue
				}
				switch f[1] {
				case "adopt":
					cookie, at, exp := f[2], ordersInstant(f[3]), ordersInstant(f[4])
					had := count(`SELECT count(*) FROM goauth_families WHERE family = '` + ordersFamily(cookie) + `'`)
					if done["adopt "+cookie] && had == 0 && exp.Sub(at) >= time.Hour {
						t.Fatalf("round %d: an answered move is gone", round)
					}
					swept := exp.Sub(at) < time.Hour
					moved, err := k.m.Adopt(ctx, k.sessions, k.request(cookie, at, exp), at)
					if err != nil || (!swept && moved != (had == 0)) {
						t.Fatalf("round %d: adopt again: %t %v, family rows %d", round, moved, err, had)
					}
					if again, err := k.m.Adopt(ctx, k.sessions, k.request(cookie, at, exp), at); err != nil || again {
						t.Fatalf("round %d: adopt a third time: %t %v", round, again, err)
					}
				case "import":
					s, at := f[2], ordersInstant(f[3])
					err := k.tm.Import(ctx, k.tokens, token.ImportRequest{Token: keyring.NewSecret(s), Subject: "sub-" + s, IssuedAt: at, ExpiresAt: at.Add(time.Hour)}, at)
					if done["import "+s] && !errors.Is(err, store.ErrDuplicate) {
						t.Fatalf("round %d: an answered import is gone: %v", round, err)
					}
					if err != nil && !errors.Is(err, store.ErrDuplicate) {
						t.Fatalf("round %d: import again: %v", round, err)
					}
				}
			}
			for _, f := range got {
				if f[0] == "B" && f[1] == "consume" {
					s := f[2]
					_, err := k.tm.Consume(ctx, k.tokens, keyring.NewSecret(s), time.Now())
					if consumed[s] && err == nil {
						t.Fatalf("round %d: a spent secret is granted again", round)
					}
					if _, err := k.tm.Consume(ctx, k.tokens, keyring.NewSecret(s), time.Now()); err == nil {
						t.Fatalf("round %d: granted twice", round)
					}
				}
			}
			for cookie, ended := range revoked {
				if !ended {
					continue
				}
				if _, err := k.m.Verify(ctx, k.sessions, account, keyring.NewSecret(cookie), time.Now()); err == nil {
					t.Fatalf("round %d: a revoked session verifies", round)
				}
			}
			for cookie, f := range lastRefresh {
				if _, maybe := revoked[cookie]; maybe {
					continue
				}
				presented, at := f[3], ordersInstant(f[4])
				if f[5] == "true" {
					presented = refreshed[cookie]
				}
				_, err := k.m.Refresh(ctx, k.sessions, account, session.AdmitAll(), keyring.NewSecret(presented), at.Add(time.Second))
				if errors.Is(err, session.ErrRetry) {
					cut["pending successor"]++
					_, err = k.m.Refresh(ctx, k.sessions, account, session.AdmitAll(), keyring.NewSecret(presented), at.Add(6*time.Second))
				}
				if err != nil {
					t.Fatalf("round %d: the client lost its session in a crash (answered=%s): %v", round, f[5], err)
				}
			}
		}
		t.Logf("%s: %d kills; calls begun %v; cut inside %v; families %d, revoked %d", d.name, kills, tally, cut,
			count(`SELECT count(*) FROM goauth_families`), count(`SELECT count(*) FROM goauth_families WHERE state = 3`))
		if others := tally["refresh"] + tally["revoke"] + tally["import"] + tally["consume"]; tally["adopt"] == 0 || others == 0 || len(cut) == 0 {
			t.Errorf("%s: the kills prove nothing: calls begun %v, cut inside %v", d.name, tally, cut)
		}
	})
}
