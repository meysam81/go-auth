package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/totp"
)

// sweepUntilNone sweeps until nothing is due, and returns what went.
func sweepUntilNone(ctx context.Context, h sqlstore.Handle, limit int) (sqlstore.Swept, error) {
	var all sqlstore.Swept
	for {
		swept, err := sqlstore.Sweep(ctx, h, t0, limit)
		all = added(all, swept, 1)
		if err != nil || swept == (sqlstore.Swept{}) {
			return all, err
		}
	}
}

// sweepAddress names, in the environment of a second process, the database it sweeps.
const sweepAddress = "SQLTEST_SWEEP"

// address is how another process finds the database of a pool: the file, or the schema.
func (p *pool) address(t *testing.T) string {
	t.Helper()
	text := `SELECT file FROM pragma_database_list WHERE name = 'main'`
	if p.d.dialect == sqlstore.Postgres {
		text = `SELECT current_schema()`
	}
	var where string
	if err := p.QueryRowContext(t.Context(), text).Scan(&where); err != nil {
		t.Fatal(err)
	}
	return p.d.name + "|" + where
}

// sweepThere is what the second process does: two sweeps at once, each on a connection of
// its own.
func sweepThere(t *testing.T, address string) {
	t.Helper()
	name, where, _ := strings.Cut(address, "|")
	d, connector := onSQLite, func() (*sql.DB, error) {
		return sql.Open("sqlite", "file:"+where+"?_pragma=busy_timeout(60000)&_pragma=synchronous(OFF)")
	}
	if name == onPostgres.name {
		d, connector = onPostgres, func() (*sql.DB, error) {
			dsn := postgresAddress(t)
			return sql.Open("pgx", dsn+map[bool]string{true: "&", false: "?"}[strings.Contains(dsn, "?")]+"search_path="+where)
		}
	}
	var swept [2]sqlstore.Swept
	if err := together(len(swept), func(i int) error {
		pool, err := connector()
		if err != nil {
			return err
		}
		pool.SetMaxOpenConns(1)
		h, err := sqlstore.New(pool, d.dialect)
		if err == nil {
			swept[i], err = sweepUntilNone(t.Context(), h, 50)
		}
		return errors.Join(err, pool.Close())
	}); err != nil {
		t.Fatal(err)
	}
	sum := added(swept[0], swept[1], 1)
	fmt.Printf("swept %d %d %d %d %d %d %d\n", sum.Flows, sum.Sessions, sum.Tokens, sum.Challenges, sum.ChallengeCounters, sum.Attempts, sum.PendingTOTP)
}

// Every instance of an application runs the sweep on a schedule, and all of them at the
// same minute.
func TestSweep_SeveralAtOnce(t *testing.T) {
	t.Parallel()
	if address := os.Getenv(sweepAddress); address != "" {
		sweepThere(t, address)
		return
	}
	each(t, func(t *testing.T, d db) {
		const here = 6
		records := 500
		if d.dialect == sqlstore.SQLite {
			records = 60 // eight writers wait for each other at every one of them
		}
		pools := d.migratedAll(t, make([]options, here+1)...)
		admin := pools[here]
		tx, _ := newBound(t, admin, t.Context()) // one commit, not thousands
		for n := range records {
			putInto(t, d, tx, expiring(fmt.Sprintf("due %d", n), t0.Add(-time.Duration(n)*time.Second))...)
			if n%10 == 0 {
				putInto(t, d, tx, expiring(fmt.Sprintf("live %d", n), t0.Add(time.Hour))...)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		had := admin.countsOf(t)
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSweep_SeveralAtOnce$", "-test.count=1") //nolint:gosec // G204: this test binary
		cmd.Env = append(os.Environ(), sweepAddress+"="+admin.address(t))
		var there sqlstore.Swept
		var swept [here]sqlstore.Swept
		if err := together(here+1, func(i int) (err error) {
			if i < here {
				swept[i], err = sweepUntilNone(t.Context(), pools[i].handle(t), 50)
				return err
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				return fmt.Errorf("the second process: %w: %s", err, out)
			}
			_, err = fmt.Sscanf(string(out), "swept %d %d %d %d %d %d %d",
				&there.Flows, &there.Sessions, &there.Tokens, &there.Challenges, &there.ChallengeCounters, &there.Attempts, &there.PendingTOTP)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		sum := there
		for _, s := range swept {
			sum = added(sum, s, 1)
		}
		requireSame(t, "what eight sweeps count", sum, added(sqlstore.Swept{}, oneOfEach, records), nil)
		requireSame(t, "what is left", admin.countsOf(t), added(had, oneOfEach, -records), nil)
		admin.familyWhole(t, "after eight sweeps")
	})
}

// settled returns when a call has ended, or waits for what the held unit holds, whichever
// comes first, and says whether it has ended.
func settled(t *testing.T, admin, waiter *pool, call *running, h *held) bool {
	t.Helper()
	for deadline := time.Now().Add(overlapLimit); ; {
		select {
		case err := <-call.done:
			call.done <- err // for who waits for the call
			return true
		default:
		}
		if waiter.d.dialect == sqlstore.SQLite {
			if _, busy := waiter.w.unfinished(); busy {
				return false
			}
		} else if lockHeldBy(t, admin, waiter.w, h) != "" {
			return false
		}
		pause(t, deadline, "the call neither ended nor waited")
	}
}

// A family that a rotation holds. The sweep waits for one that ends at its instant, and
// leaves one that does not.
func TestSweep_RacesRotate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, ends := range map[string]bool{"it ends at the instant": true, "it ends later": false} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				sweepAfterRotate(t, d, ends)
			})
		}
	})
}

func sweepAfterRotate(t *testing.T, d db, ends bool, rules ...*rule) {
	t.Helper()
	pools := d.migratedAll(t, options{}, options{}, options{rules: rules, conns: 2})
	admin, holding, sweeping := pools[0], pools[1], pools[2]
	seed(t, newStores(t, admin.handle(t)), 1)
	instant, left := t0.Add(time.Hour), 0 // when both families of seed end
	if !ends {
		instant, left = instant.Add(-time.Microsecond), 2
	}
	rotating, sweeper := newStores(t, holding.handle(t)), sweeping.handle(t)
	h := holding.w.hold(t)
	rotation := started(func() error { return rotateTo(session.RotateRotated)(t.Context(), sqlstore.Handle{}, rotating) })
	h.wait(t)
	sweep := started(func() error { _, err := sqlstore.Sweep(t.Context(), sweeper, instant, 10); return err })
	if returned := settled(t, admin, sweeping, sweep, h); returned == ends && d.dialect == sqlstore.Postgres {
		t.Errorf("the family ends at the instant: %v, and the sweep went past it: %v", ends, returned)
	}
	h.release()
	if err := errors.Join(rotation.wait(t), sweep.wait(t)); err != nil {
		t.Fatal(err)
	}
	admin.requireRows(t, "after the sweep", map[string]int{orphans: 0, "goauth_families": left})
}

// dueCounters are counters of one subject whose window ends at t0.
func dueCounters(sessions ...string) []plainRow {
	rows := make([]plainRow, len(sessions))
	for i, session := range sessions {
		rows[i] = plainRow{"goauth_challenge_counters", map[string]any{
			"subject": "s", "class": int(challenge.StepUp), "session": session, "used": 9, "window_ends": t0.UnixMicro(),
		}}
	}
	return rows
}

func chargeOf(sessions ...string) []challenge.Charge {
	charges := make([]challenge.Charge, len(sessions))
	for i, session := range sessions {
		charges[i] = challenge.Charge{Counter: challenge.Counter{Subject: "s", Class: challenge.StepUp, Session: session}, Limit: 9, Window: time.Hour}
	}
	return charges
}

// reopenedWindow lets a sweep meet a counter whose window an attempt is opening again. The
// attack: whoever guesses times the attempts to the sweep, and gets a counter that starts
// at none (CWE-307).
func reopenedWindow(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, holding, sweeping := pools[0], pools[1], pools[2]
	admin.put(t, dueCounters("a")...)
	s, sweeper := newStores(t, holding.handle(t)), sweeping.handle(t)
	h := holding.w.hold(t)
	charge := started(func() error {
		got, err := s.challenges.Charge(t.Context(), chargeOf("a"), t0)
		return applied(got.Outcome == challenge.OutcomeSpent, err)
	})
	h.wait(t)
	sweep := started(func() error { _, err := sqlstore.Sweep(t.Context(), sweeper, t0, 10); return err })
	settled(t, admin, sweeping, sweep, h)
	h.release()
	if err := errors.Join(charge.wait(t), sweep.wait(t)); err != nil {
		t.Fatal(err)
	}
	admin.requireRows(t, "a counter that was opened again", map[string]int{"goauth_challenge_counters WHERE used = 1": 1})
}

func TestSweep_ReopenedWindowSurvives(t *testing.T) {
	t.Parallel()
	reopenedWindow(t)
}

// renewedEnrolment lets a sweep meet an enrolment that expired and that its owner is
// starting again. The attack: whoever has the session but not the authenticator times a
// sweep to it, and the owner scans a secret that is gone when the code comes (CWE-362).
func renewedEnrolment(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, holding, sweeping := pools[0], pools[1], pools[2]
	again := holder(1).pending()
	admin.put(t, totpRow(again.Subject, 1, totp.Pending, t0.UnixMicro()))
	s, sweeper := newStores(t, holding.handle(t)), sweeping.handle(t)
	h := holding.w.hold(t)
	enrolment := started(func() error { return s.totps.PutPending(t.Context(), again, t0) })
	h.wait(t)
	var swept sqlstore.Swept
	sweep := started(func() (err error) { swept, err = sqlstore.Sweep(t.Context(), sweeper, t0, 10); return err })
	settled(t, admin, sweeping, sweep, h)
	h.release()
	if err := errors.Join(enrolment.wait(t), sweep.wait(t)); err != nil {
		t.Fatal(err)
	}
	requireSame(t, "a sweep beside an enrolment that starts again", swept, sqlstore.Swept{}, nil)
	got, err := s.totps.Pending(t.Context(), again.Subject, t0)
	requireSame(t, "the enrolment", got, again, err)
}

func TestSweep_RenewedEnrolmentSurvives(t *testing.T) {
	t.Parallel()
	renewedEnrolment(t)
}

// skipsTheHeld holds one due row of each table but that of the families, and sweeps
// beside it.
func skipsTheHeld(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, holding, sweeping := pools[0], pools[1], pools[2]
	for n := range 4 {
		for _, r := range expiring(fmt.Sprintf("%d", n), t0) {
			if !strings.HasPrefix(r.table, "goauth_famil") && r.table != "goauth_session_tokens" {
				admin.put(t, r)
			}
		}
	}
	tx, _, h := openTx(t, holding)
	for _, text := range []string{
		`UPDATE goauth_flows SET kind = kind WHERE id = 'unused 0'`,
		`UPDATE goauth_tokens SET purpose = purpose WHERE digest = 'unused 0'`,
		`UPDATE goauth_challenges SET stage = stage WHERE id = '0'`,
		`UPDATE goauth_challenge_counters SET used = used WHERE session = '0'`,
		`UPDATE goauth_attempts SET n = n WHERE k = '0'`,
		`UPDATE goauth_totp SET failures = failures WHERE subject = 'enrolling 0'`,
	} {
		mustExec(t, tx, text)
	}
	sweeper := sweeping.handle(t)
	var swept sqlstore.Swept
	sweep := started(func() (err error) { swept, err = sqlstore.Sweep(t.Context(), sweeper, t0, 100); return err })
	if !settled(t, admin, sweeping, sweep, h) {
		t.Error("the sweep waits for a row that a request holds")
		h.released.Store(eventSeq.Add(1))
		if err := errors.Join(tx.Rollback(), sweep.wait(t)); err != nil {
			t.Error(err)
		}
		return
	}
	requireSame(t, "a sweep beside held rows", swept, sqlstore.Swept{Flows: 7, Tokens: 7, Challenges: 3, ChallengeCounters: 3, Attempts: 3, PendingTOTP: 3}, sweep.wait(t))
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	swept, err := sqlstore.Sweep(t.Context(), sweeper, t0, 100)
	requireSame(t, "the sweep after it", swept, sqlstore.Swept{Flows: 1, Tokens: 1, Challenges: 1, ChallengeCounters: 1, Attempts: 1, PendingTOTP: 1}, err)
}

func TestSweep_WaitsForNobody(t *testing.T) {
	t.Parallel()
	skipsTheHeld(t)
}

// While it waits for a family it holds nothing: whoever has that family can take any other
// row, and no circle closes.
func TestSweep_WaitsForAFamilyWithNoOtherLock(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{conns: 2})
	admin, holding, sweeping := pools[0], pools[1], pools[2]
	seed(t, newStores(t, admin.handle(t)), 1)
	admin.put(t, expiring("due", t0)...)
	admin.put(t, familyRow("another", 2, 1, t0.UnixMicro())...)
	h, unit := heldFamily(t, holding, "state 2 due")
	sweeper := sweeping.handle(t)
	sweep := started(func() error { _, err := sqlstore.Sweep(t.Context(), sweeper, t0, 100); return err })
	blockedBy(t, admin, sweeping, sweep, h)
	tx, err := admin.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range storeTables {
		where := ""
		switch table {
		case "goauth_families":
			where = ` WHERE family <> 'state 2 due'`
		case "goauth_session_tokens":
			where = ` WHERE family <> 'state 2 due'`
		}
		mustExec(t, tx, `SELECT 1 FROM `+table+where+` FOR UPDATE NOWAIT`)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	h.release()
	if err = errors.Join(unit.wait(t), sweep.wait(t)); err != nil {
		t.Fatal(err)
	}
	admin.requireRows(t, "after the sweep", map[string]int{orphans: 0, "goauth_families WHERE subject = 's'": 0})
}

// A family goes in a unit of its own, which asks again whether it is due before it deletes
// anything. On PostgreSQL alone: SQLite has one writer, so nothing changes the row once the
// unit has begun.
func TestSweep_AsksAgainWhetherAFamilyIsDue(t *testing.T) {
	t.Parallel()
	pools := onPostgres.migratedAll(t, options{}, options{})
	admin, sweeping := pools[0], pools[1]
	admin.put(t, familyRow("renewed", 2, 1, t0.UnixMicro())...)
	asked := 0
	sweeping.w.on(func(_ context.Context, e event) error {
		if e.phase == before && squeeze(e.text) == onPostgres.marks(lockDueFamily.asked()) {
			asked++
			//nolint:contextcheck // the context of the other call is that of the test
			mustExec(t, admin, `UPDATE goauth_families SET expires_at = $1 WHERE family = 'renewed'`, t0.UnixMicro()+1)
		}
		return nil
	})
	swept, err := sqlstore.Sweep(t.Context(), sweeping.handle(t), t0, 10)
	requireSame(t, "Sweep of a family that ends later by now", swept, sqlstore.Swept{}, err)
	if asked != 1 {
		t.Errorf("the family was renewed %d times during the sweep, want once", asked)
	}
	admin.requireRows(t, "after the sweep", map[string]int{"goauth_families": 1, orphans: 0})
	admin.familyWhole(t, "after the sweep")
}

// besideTwoCounters lets a sweep run while a unit holds one due counter and is about to
// take a second one. code is the failure that a broken sweep is allowed to end in: any
// other one is no proof.
func besideTwoCounters(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, charging, sweeping := pools[0], pools[1], pools[2]
	// The sweep meets them in the order of the table, and the unit in the other one.
	admin.put(t, dueCounters("a", "b")...)
	s, sweeper := newStores(t, charging.handle(t)), sweeping.handle(t)
	var sweep *running
	seen, holder := 0, &held{}
	charging.w.on(func(_ context.Context, e event) error {
		if e.phase == before && squeeze(e.text) == onPostgres.marks(takeOne.asked()) {
			seen++
			if seen == 2 {
				holder.pid = e.pid
				//nolint:contextcheck // the context of the other call is that of the test
				sweep = started(func() error { _, err := sqlstore.Sweep(t.Context(), sweeper, t0, 10); return err })
				settled(t, admin, sweeping, sweep, holder) //nolint:contextcheck // see above
			}
		}
		return nil
	})
	got, chargeErr := s.challenges.Charge(t.Context(), chargeOf("b", "a"), t0)
	requireOnlyDeadlocks(t, chargeErr, sweep.wait(t))
	if got.Outcome != challenge.OutcomeSpent {
		t.Errorf("Charge beside a sweep = %+v, want spent", got)
	}
	admin.requireRows(t, "the counters of a unit that a sweep ran beside", map[string]int{"goauth_challenge_counters WHERE used = 1": 2})
}

// requireOnlyDeadlocks fails for every error. One that is no deadlock ends the process: a
// broken sweep that fails for another reason proves nothing.
func requireOnlyDeadlocks(t *testing.T, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err == nil {
			continue
		}
		if sqlState(err) != deadlockDetected {
			panic(fmt.Sprintf("a failure that is no deadlock: %v", err))
		}
		t.Errorf("a deadlock: %v", err)
	}
}

func TestSweep_BesideATwoCounterCharge(t *testing.T) {
	t.Parallel()
	besideTwoCounters(t)
}

// dueTable is what two sweeps at once meet in one table: how n due rows are made, in the
// order of the table from the last to the first, how a transaction holds the one in the
// middle, and the plans that take the rows in two orders.
type dueTable struct {
	fill, hold string
	n          int
	plans      [2][]string // what is switched off for each sweep
	count      func(swept sqlstore.Swept) int
	waits      bool // for the row that is held, and takes it in the end
}

var dueTables = map[string]dueTable{
	"goauth_challenge_counters": {
		fill: `INSERT INTO goauth_challenge_counters (subject, class, session, used, window_ends)
SELECT 's', 3, to_char(i, 'FM0000'), 1, $1 FROM generate_series($2::int, 1, -1) i`,
		hold: `UPDATE goauth_challenge_counters SET used = used WHERE session = to_char($1::int, 'FM0000')`,
		n:    3000, plans: [2][]string{{"hashjoin", "nestloop"}, {"mergejoin", "nestloop"}},
		count: func(swept sqlstore.Swept) int { return swept.ChallengeCounters },
	},
	"goauth_challenges": {
		fill: `INSERT INTO goauth_challenges
  (id, token, subject, class, action, session, stage, methods, proofs, since, attempts, created_at, expires_at, hard_expires_at)
SELECT to_char(i, 'FM0000'), decode(to_char(i, 'FM0000'), 'hex'), 's', 3, '', to_char(i, 'FM0000'), '', '[]', '[]', '', 0, 1, 1, $1
FROM generate_series($2::int, 1, -1) i`,
		hold: `UPDATE goauth_challenges SET stage = stage WHERE id = to_char($1::int, 'FM0000')`,
		n:    3000, plans: [2][]string{{"hashjoin", "nestloop"}, {"mergejoin", "nestloop"}},
		count: func(swept sqlstore.Swept) int { return swept.Challenges },
	},
	"goauth_totp": {
		fill: `INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at, expires_at)
SELECT to_char(i, 'FM0000'), 1, 'a', 'a', 1, 0, 0, 1, $1 FROM generate_series($2::int, 1, -1) i`,
		hold: `UPDATE goauth_totp SET failures = failures WHERE subject = to_char($1::int, 'FM0000')`,
		n:    3000, plans: [2][]string{{"hashjoin", "nestloop"}, {"mergejoin", "nestloop"}},
		count: func(swept sqlstore.Swept) int { return swept.PendingTOTP },
	},
	// Each family goes in a unit of its own, so a few are enough. One sweep finds them as they
	// lie in the table and the other by the index, the earliest end first.
	"goauth_families": {
		fill: `INSERT INTO goauth_families
  (family, subject, state, generation, methods, proofs, fingerprint, stand_in, auth_time, created_at, last_seen_at, expires_at, attrs_version, attrs_rev)
SELECT to_char(i, 'FM0000'), 's', 2, 1, '[]', '[]', '', 0, 1, 1, 1, $1::bigint - $2::int + i, 0, 0 FROM generate_series($2::int, 1, -1) i`,
		hold: `UPDATE goauth_families SET generation = generation WHERE family = to_char($1::int, 'FM0000')`,
		n:    20, plans: [2][]string{{"indexscan", "bitmapscan"}, {"seqscan", "bitmapscan"}},
		count: func(swept sqlstore.Swept) int { return swept.Sessions }, waits: true,
	},
}

// twoOrders runs two sweeps whose plans take the rows of a table in different orders, while
// a third connection holds the one in the middle.
func twoOrders(t *testing.T, table string, rules ...*rule) {
	t.Helper()
	due := dueTables[table]
	plan := func(off []string) options {
		params := map[string]string{}
		for _, name := range off {
			params["enable_"+name] = "off"
		}
		return options{params: params, rules: rules}
	}
	pools := onPostgres.migratedAll(t, options{}, options{}, plan(due.plans[0]), plan(due.plans[1]))
	admin, holding := pools[0], pools[1]
	mustExec(t, admin, due.fill, t0.UnixMicro(), due.n)
	mustExec(t, admin, `ANALYZE `+table)
	tx, _, _ := openTx(t, holding)
	mustExec(t, tx, due.hold, due.n/2)
	var swept [2]sqlstore.Swept
	calls := make([]*running, len(swept))
	for i, p := range pools[2:] {
		sweeper := p.handle(t)
		calls[i] = started(func() (err error) { swept[i], err = sqlstore.Sweep(t.Context(), sweeper, t0, 2*due.n); return err })
	}
	for i, p := range pools[2:] {
		waitsOrEnds(t, admin, p, calls[i])
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	requireOnlyDeadlocks(t, calls[0].wait(t), calls[1].wait(t))
	left := 1 // the row that was held
	if due.waits {
		left = 0
	}
	if first, second := due.count(swept[0]), due.count(swept[1]); first+second != due.n-left {
		t.Errorf("the two sweeps count %d and %d of %s, want %d together", first, second, table, due.n-left)
	}
	admin.requireRows(t, "the rows that are left", map[string]int{table: left})
}

// waitsOrEnds returns when a call has ended or waits for a lock, whoever holds it.
func waitsOrEnds(t *testing.T, admin, waiter *pool, call *running) {
	t.Helper()
	for deadline := time.Now().Add(overlapLimit); ; {
		select {
		case err := <-call.done:
			call.done <- err
			return
		default:
		}
		for _, pid := range waiter.w.pids() {
			if n := admin.count(t, "pg_stat_activity WHERE pid = ? AND wait_event_type = 'Lock'", int64(pid)); n > 0 {
				return
			}
		}
		pause(t, deadline, "the sweep neither ended nor waited")
	}
}

func TestSweep_TwoOrdersAtOnce(t *testing.T) {
	t.Parallel()
	for table := range dueTables {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			twoOrders(t, table)
		})
	}
}

// besideTwoOf lets a sweep run between the two calls of a transaction, each of which takes
// one of two due rows, the later one of the table first. The instance that runs it has a
// clock an hour behind the sweep, and for it both still live. It returns what the second
// call answered.
func besideTwoOf(t *testing.T, rows []plainRow, take func(ctx context.Context, s stores, id string, at time.Time) (bool, error), rules ...*rule) bool {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, taking, sweeping := pools[0], pools[1], pools[2]
	admin.put(t, rows...)
	tx, s, h := openTx(t, taking)
	ctx, at := t.Context(), t0.Add(-time.Hour)
	if err := applied(take(ctx, s, "b", at)); err != nil {
		t.Fatal(err)
	}
	sweeper := sweeping.handle(t)
	sweep := started(func() error { _, err := sqlstore.Sweep(ctx, sweeper, t0, 10); return err })
	settled(t, admin, sweeping, sweep, h)
	took, takeErr := take(ctx, s, "a", at)
	// When the server ended the transaction, its commit reports that again.
	if err := tx.Commit(); takeErr == nil && err != nil {
		t.Fatal(err)
	}
	requireOnlyDeadlocks(t, takeErr, sweep.wait(t))
	admin.requireRows(t, "after a sweep beside a transaction", map[string]int{"goauth_challenges": 0, "goauth_families": 0, orphans: 0})
	return took
}

// twoChallenges are due at t0, and no longer usable then.
func twoChallenges() []plainRow {
	rows := make([]plainRow, 0, 2)
	for _, id := range []string{"a", "b"} {
		rows = append(rows, plainRow{"goauth_challenges", map[string]any{
			"id": id, "token": []byte(id), "subject": "s", "class": 3, "action": "", "session": id, "stage": "", "methods": "[]", "proofs": "[]",
			"since": "", "attempts": 0, "created_at": 1, "expires_at": t0.UnixMicro(), "hard_expires_at": t0.UnixMicro(),
		}})
	}
	return rows
}

func consumeNamed(ctx context.Context, s stores, id string, at time.Time) (bool, error) {
	return s.challenges.Consume(ctx, id, keyring.Digest(id), nil, at)
}

func twoFamilies() []plainRow {
	return append(familyRow("a", 2, 1, t0.UnixMicro()), familyRow("b", 2, 1, t0.UnixMicro())...)
}

func revokeNamed(ctx context.Context, s stores, id string, at time.Time) (bool, error) {
	return s.sessions.Revoke(ctx, "s", id, at)
}

// The sweep passes over the challenge that is held and deletes the other one at once.
func TestSweep_BesideATransactionWithTwoChallenges(t *testing.T) {
	t.Parallel()
	if besideTwoOf(t, twoChallenges(), consumeNamed) {
		t.Error("the challenge that the sweep deleted was consumed after it")
	}
}

// It waits for the family that is held, and has committed the other one before.
func TestSweep_BesideATransactionWithTwoFamilies(t *testing.T) {
	t.Parallel()
	if besideTwoOf(t, twoFamilies(), revokeNamed) {
		t.Error("the family that the sweep deleted was revoked after it")
	}
}
