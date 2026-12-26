package sqltest

import (
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
)

var atomicAttempts = []string{"Hit", "Sweep"}

// attemptSuite runs the attempt suite. A variant that makes two statements of one leaves
// its method out of atomic, and is given a seam then.
func attemptSuite(d db, atomic []string, rules ...*rule) func(t *testing.T) {
	return attemptSuiteOpened(d, atomic, func(string) {}, rules...)
}

// attemptSuiteOpened tells opened the name of each subtest that gets a store.
func attemptSuiteOpened(d db, atomic []string, opened func(subtest string), rules ...*rule) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()
		// The suite looks at two stores before its first subtest.
		outer := t.Name()
		plain, seamed := opener(d, rules...)
		h := attempttest.Harness{
			New: func(t *testing.T) attempt.Counter {
				if t.Name() == outer {
					return credentialIdleStores(t, d).attempts
				}
				opened(strings.TrimPrefix(t.Name(), outer+"/"))
				return plain(t).attempts
			},
			Capabilities: attempttest.Capabilities{Peek: true, Sweep: true, Marks: true},
			Atomic:       atomic,
		}
		if len(atomic) < len(atomicAttempts) {
			h.Seam = func(t *testing.T, between func()) attempt.Counter {
				if t.Name() == outer {
					return credentialIdleStores(t, d).attempts
				}
				return seamed(t, between).attempts
			}
		}
		attempttest.Suite(h)(t)
	}
}

func TestCounter_PassesSuite(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) { attemptSuite(d, atomicAttempts)(t) })
}

// sweepBesideAHit lets a Sweep meet a closed window that a Hit has opened again and not
// committed. The attack: the window goes, and its budget is full again (CWE-307).
func sweepBesideAHit(t *testing.T, rules ...*rule) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, hitting, sweeping := pools[0], pools[1], pools[2]
	s, sweeper, ctx := newStores(t, admin.handle(t)), newStores(t, sweeping.handle(t)), t.Context()
	key := holder(1).key()
	if _, err := s.attempts.Hit(ctx, key, time.Hour, t0.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A Counter refuses a transaction, so the statement of Hit runs in this one itself.
	tx := credentialBegin(t, hitting, sql.LevelDefault)
	mustExec(t, tx, onPostgres.marks(hitAttempt), key, t0.Add(time.Hour).UnixMicro(), t0.UnixMicro(), t0.UnixMicro())
	swept := 0
	call := started(func() (err error) { swept, err = sweeper.attempts.Sweep(ctx, t0, 10); return err })
	credentialSettled(t, admin, sweeping, call, tx.held)
	if err := errors.Join(tx.end(tx.Commit), call.wait(t)); err != nil {
		t.Fatal(err)
	}
	if swept != 0 {
		t.Errorf("Sweep took %d windows, want none: the only one is open again", swept)
	}
	got, err := s.attempts.Peek(ctx, key, t0)
	requireSame(t, "the window that was opened again", got, attempt.Count{N: 1, ResetAt: t0.Add(time.Hour)}, err)
}

func TestSweep_ReopenedAttemptWindowSurvives(t *testing.T) {
	t.Parallel()
	sweepBesideAHit(t)
}

// closedAndTaken stores two closed windows, and takes the second in a transaction of an
// application, which it returns open.
func closedAndTaken(t *testing.T, admin, taking *pool, take takeCounter) *credentialTx {
	t.Helper()
	s := newStores(t, admin.handle(t))
	for n := range byte(2) {
		if _, err := s.attempts.Hit(t.Context(), holder(n).key(), time.Hour, t0.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	tx := credentialBegin(t, taking, sql.LevelDefault)
	if err := take(t, tx, holder(1).key()); err != nil {
		t.Fatal(err)
	}
	return tx
}

// sweepBesideATaken starts a Sweep of two closed windows while a transaction of an
// application has taken the second and not committed. It returns that transaction, the
// call, and whether the call has ended rather than waits for the transaction.
func sweepBesideATaken(t *testing.T, take takeCounter, rules []*rule) (sweeper stores, tx *credentialTx, call *running, swept *int, ended bool) {
	t.Helper()
	pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules})
	admin, taking, sweeping := pools[0], pools[1], pools[2]
	tx, ctx := closedAndTaken(t, admin, taking, take), t.Context()
	sweeper, swept = newStores(t, sweeping.handle(t)), new(int)
	call = started(func() (err error) { *swept, err = sweeper.attempts.Sweep(ctx, t0, 10); return err })
	return sweeper, tx, call, swept, credentialSettled(t, admin, sweeping, call, tx.held)
}

// sweepPassesOver requires that a Sweep leaves a window that somebody holds for the next
// run.
func sweepPassesOver(t *testing.T, rules ...*rule) {
	t.Helper()
	sweeper, tx, call, swept, ended := sweepBesideATaken(t, resetCounter, rules)
	if !ended {
		t.Error("Sweep waits for a window that a transaction holds")
	}
	if err := errors.Join(tx.end(tx.Rollback), call.wait(t)); err != nil {
		t.Fatal(err)
	}
	if ended && *swept != 1 {
		t.Errorf("Sweep took %d windows, want the 1 that nobody held", *swept)
	}
	if n, err := sweeper.attempts.Sweep(t.Context(), t0, 10); ended && n != 1 || err != nil {
		t.Errorf("the next Sweep = (%d, %v), want the 1 that was held", n, err)
	}
}

func TestSweep_PassesOverAHeldWindow(t *testing.T) {
	t.Parallel()
	sweepPassesOver(t)
}

// takeCounter takes the row of one closed window in a transaction of an application.
type takeCounter func(t *testing.T, tx *credentialTx, key string) error

func resetCounter(t *testing.T, tx *credentialTx, key string) error {
	t.Helper()
	return tx.attempts.Reset(t.Context(), key)
}

// countAgain runs the statement of Hit: a Counter refuses a transaction, and an
// application that writes the statement itself does not.
func countAgain(t *testing.T, tx *credentialTx, key string) error {
	t.Helper()
	_, err := tx.ExecContext(t.Context(), onPostgres.marks(hitAttempt), key, t0.Add(time.Hour).UnixMicro(), t0.UnixMicro(), t0.UnixMicro())
	return err
}

// requireNoDeadlock fails for an error, and ends the process for one that is no deadlock:
// a broken sweep that fails for another reason proves nothing.
func requireNoDeadlock(t *testing.T, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err == nil {
			continue
		}
		if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != deadlockCode {
			panic(fmt.Sprintf("a failure that is no deadlock: %v", err))
		}
		t.Errorf("a deadlock: %v", err)
	}
}

// sweepBesideTwo lets the transaction that holds the second window take the first one too.
func sweepBesideTwo(t *testing.T, take takeCounter, rules ...*rule) {
	t.Helper()
	_, tx, call, _, _ := sweepBesideATaken(t, take, rules)
	// When the server ended the transaction, its commit reports that again.
	taken, ended := take(t, tx, holder(0).key()), tx.end(tx.Commit)
	if taken == nil && ended != nil {
		t.Fatal(ended)
	}
	requireNoDeadlock(t, taken, call.wait(t))
}

// A sign-in that succeeds resets two keys.
func TestSweep_NeverDeadlocksWithTwoResets(t *testing.T) {
	t.Parallel()
	sweepBesideTwo(t, resetCounter)
}

// So does a unit that counts on two windows that have both closed.
func TestCounterSweep_NeverDeadlocksWithTwoCounts(t *testing.T) {
	t.Parallel()
	sweepBesideTwo(t, countAgain)
}

// closedWindows is how many windows sweepsInTwoOrders makes.
const closedWindows = 3000

// sweepsInTwoOrders runs two sweeps whose plans take the rows in different orders, over
// many closed windows of which a third connection holds the one in the middle: when both
// wait for it, each holds what the other comes to next. It fails for a deadlock alone, and
// returns how many windows the two took together and how many are left.
func sweepsInTwoOrders(t *testing.T, rules func() []*rule) (taken, left int) {
	t.Helper()
	without := func(names ...string) options {
		params := map[string]string{}
		for _, name := range names {
			params["enable_"+name] = "off"
		}
		return options{params: params, rules: rules()}
	}
	pools := onPostgres.migratedAll(t, options{}, options{}, without("hashjoin", "nestloop"), without("mergejoin", "nestloop"))
	admin, holding, sweeping := pools[0], pools[1], pools[2:]
	mustExec(t, admin, `INSERT INTO goauth_attempts (k, n, reset_at) SELECT to_char(i, 'FM0000'), 1, $1 FROM generate_series($2::int, 1, -1) i`, t0.UnixMicro(), closedWindows)
	mustExec(t, admin, `ANALYZE goauth_attempts`)
	tx := credentialBegin(t, holding, sql.LevelDefault)
	mustExec(t, tx, `UPDATE goauth_attempts SET n = n WHERE k = to_char($1::int, 'FM0000')`, closedWindows/2)
	var swept [2]int
	var calls [2]*running
	for i, p := range sweeping {
		counter := newStores(t, p.handle(t)).attempts
		calls[i] = started(func() (err error) { swept[i], err = counter.Sweep(t.Context(), t0, 2*closedWindows); return err })
	}
	for i, p := range sweeping {
		waitsOrEnded(t, admin, p, calls[i])
	}
	if err := tx.end(tx.Commit); err != nil {
		t.Fatal(err)
	}
	requireNoDeadlock(t, calls[0].wait(t), calls[1].wait(t))
	return swept[0] + swept[1], admin.count(t, "goauth_attempts")
}

// waitsOrEnded returns when a call has ended or waits for a lock, whoever holds it.
func waitsOrEnded(t *testing.T, admin, waiter *pool, call *running) {
	t.Helper()
	for deadline := time.Now().Add(overlapLimit); ; pause(t, deadline, "the call neither ended nor waited") {
		select {
		case err := <-call.done:
			call.done <- err // for who waits for the call
			return
		default:
		}
		for _, pid := range waiter.w.pids() {
			if admin.count(t, fmt.Sprintf("pg_stat_activity WHERE pid = %d AND wait_event_type = 'Lock'", pid)) > 0 {
				return
			}
		}
	}
}

func TestCounterSweep_NeverDeadlocksInTwoOrders(t *testing.T) {
	t.Parallel()
	if taken, left := sweepsInTwoOrders(t, func() []*rule { return nil }); taken != closedWindows-1 || left != 1 {
		t.Errorf("the two sweeps took %d windows and left %d, want %d, and the 1 that was held", taken, left, closedWindows-1)
	}
}

// sweepInOrder is the statement of Sweep without SKIP LOCKED. The order is there so that
// it holds the first key when it comes to the second.
func sweepInOrder(t *testing.T) *rule {
	t.Helper()
	return newRule(t, onSweep, credentialText(onPostgres, sweepArgs, `WITH due AS MATERIALIZED (SELECT k FROM goauth_attempts WHERE reset_at <= :before ORDER BY k LIMIT :limit FOR UPDATE) `+
		`DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM due) AND reset_at <= :again`))
}

// Why Sweep passes over what somebody holds. One that waits keeps the windows it has taken,
// and every Hit on their keys waits for the sweep, and with it for whoever the sweep waits
// for: one slow request of a stranger stops the sign-ins that those keys count (CWE-400).
func TestCounterSweep_OneThatWaitsHoldsUpHit(t *testing.T) {
	t.Parallel()
	for name, waits := range map[string]bool{"shipped": false, "waiting": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var rules []*rule
			if waits {
				rules = append(rules, sweepInOrder(t))
			}
			pools := onPostgres.migratedAll(t, options{}, options{}, options{rules: rules}, options{})
			admin, resetting, sweeping, hitting := pools[0], pools[1], pools[2], pools[3]
			first, second := holder(0).key(), holder(1).key()
			tx := closedAndTaken(t, admin, resetting, resetCounter)
			counter, ctx := newStores(t, sweeping.handle(t)).attempts, t.Context()
			swept := 0
			sweep := started(func() (err error) { swept, err = counter.Sweep(ctx, t0, 10); return err })
			if ended := credentialSettled(t, admin, sweeping, sweep, tx.held); ended == waits {
				t.Fatalf("Sweep has ended: %v, want %v", ended, !waits)
			}
			var count attempt.Count
			hits := newStores(t, hitting.handle(t)).attempts
			hit := started(func() (err error) { count, err = hits.Hit(ctx, first, time.Hour, t0); return err })
			if waits {
				blockedBy(t, admin, hitting, hit, &held{pid: sweeping.w.pids()[0]})
			} else if err := hit.wait(t); err != nil { // while the transaction still holds the second
				t.Fatal(err)
			}
			err := tx.end(tx.Rollback)
			if waits {
				err = errors.Join(err, hit.wait(t))
			}
			if err = errors.Join(err, sweep.wait(t)); err != nil {
				t.Fatal(err)
			}
			if count.N != 1 {
				t.Errorf("Hit counts %d on a window that had closed, want 1", count.N)
			}
			if want := map[bool]int{false: 1, true: 2}[waits]; swept != want {
				t.Errorf("Sweep took %d windows, want %d", swept, want)
			}
			if left := admin.count(t, "goauth_attempts WHERE k = '"+second+"'"); (left == 1) == waits {
				t.Errorf("%d rows of the window that was held are left", left)
			}
		})
	}
}

// A sweep by a clock that runs ahead of the other instances takes what is due at its own
// instant and nothing else. For the others some of that is still open: its failures are
// forgotten early, and the key has its whole budget again.
func TestCounterSweep_ClockAheadTakesExactlyWhatIsDue(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		w := seed(t, newStores(t, p.handle(t)), 1)
		s, ctx, ahead := newStores(t, p.handle(t)), t.Context(), t0.Add(10*time.Minute)
		mustExec(t, p, `DELETE FROM goauth_attempts`)
		closes := []time.Time{t0, ahead.Add(-time.Microsecond), ahead, ahead.Add(time.Microsecond), t0.Add(time.Hour)}
		for n, at := range closes {
			for range 3 {
				if _, err := s.attempts.Hit(ctx, holder(byte(10+n)).key(), at.Sub(t0.Add(-time.Hour)), t0.Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
		}
		others := func() map[string]int {
			rows := map[string]int{}
			for _, table := range storeTables {
				if table != "goauth_attempts" {
					rows[table] = p.count(t, table)
				}
			}
			return rows
		}
		was := others()
		if n, err := s.attempts.Sweep(ctx, ahead, 100); n != 3 || err != nil {
			t.Errorf("Sweep ten minutes ahead = (%d, %v), want the 3 that are due then", n, err)
		}
		if left := others(); !maps.Equal(left, was) || was["goauth_attempt_marks"] == 0 {
			t.Errorf("the other tables hold %v, want %v as before", left, was)
		}
		if marked, err := s.attempts.Marked(ctx, []string{w.held.key()}); !marked || err != nil {
			t.Errorf("Marked after the sweep = (%v, %v), want the mark kept", marked, err)
		}
		for n, want := range []int{1, 1, 1, 4, 4} { // by a clock that is right
			if count, err := s.attempts.Hit(ctx, holder(byte(10+n)).key(), time.Hour, t0); count.N != want || err != nil {
				t.Errorf("a Hit on the window that closes at %v = (%d, %v), want %d", closes[n].Sub(t0), count.N, err, want)
			}
		}
	})
}

// bareHit is the statement of Hit with the columns in its CASE expressions left bare.
var bareHit = strings.NewReplacer("WHEN goauth_attempts.", "WHEN ", "ELSE goauth_attempts.", "ELSE ").Replace(hitAttempt)

// hitThrice counts twice in one window and once at its close, and returns the counts.
func hitThrice(t *testing.T, p *pool, statement, key string) (string, error) {
	t.Helper()
	var counts string
	for _, at := range []time.Time{t0, t0.Add(time.Second), t0.Add(time.Hour)} {
		var n, resetAt int64
		err := p.QueryRowContext(t.Context(), p.d.marks(statement), key, at.Add(time.Hour).UnixMicro(), at.UnixMicro(), at.UnixMicro()).Scan(&n, &resetAt)
		if err != nil {
			return counts, err
		}
		counts += fmt.Sprintf("%d until %v; ", n, time.UnixMicro(resetAt).Sub(t0))
	}
	return counts, nil
}

const thrice = "1 until 1h0m0s; 2 until 1h0m0s; 1 until 2h0m0s; "

func TestHit_BareColumnsRefusedOnPostgreSQL(t *testing.T) {
	t.Parallel()
	p := onPostgres.migrated(t, options{})
	if strings.Count(bareHit, "goauth_attempts") != 1 {
		t.Fatalf("the columns are not bare: %s", bareHit)
	}
	_, err := hitThrice(t, p, bareHit, "bare")
	if refused, ok := errors.AsType[*pgconn.PgError](err); !ok || refused.Code != "42702" { // ambiguous_column
		t.Errorf("bare columns = %v, want them refused as ambiguous", err)
	}
	if counts, err := hitThrice(t, p, hitAttempt, "named"); err != nil || counts != thrice {
		t.Errorf("named columns count %q, %v, want %q", counts, err, thrice)
	}
}

func TestHit_BareColumnsAcceptedOnSQLite(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{})
	for key, statement := range map[string]string{"bare": bareHit, "named": hitAttempt} {
		if counts, err := hitThrice(t, p, statement, key); err != nil || counts != thrice {
			t.Errorf("%s columns count %q, %v, want %q", key, counts, err, thrice)
		}
	}
}

func TestSweep_NegativeLimitIsNoneOnSQLite(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{})
	s, ctx := newStores(t, p.handle(t)), t.Context()
	closed := func() {
		t.Helper()
		for n := range byte(3) {
			if _, err := s.attempts.Hit(ctx, holder(n).key(), time.Second, t0.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	closed()
	for _, limit := range []int{0, -1} {
		if n, err := s.attempts.Sweep(ctx, t0, limit); err == nil || n != 0 {
			t.Errorf("Sweep with the limit %d = (%d, %v), want a refusal", limit, n, err)
		}
	}
	if n := p.count(t, "goauth_attempts"); n != 3 {
		t.Fatalf("%d windows are left, want the 3", n)
	}
	mustExec(t, p, sweepAttempts, t0.UnixMicro(), -1, t0.UnixMicro())
	if n := p.count(t, "goauth_attempts"); n != 0 {
		t.Errorf("the statement with LIMIT -1 left %d windows: a negative limit is no longer none", n)
	}
}

// A key that one database cuts, or takes for another, shares a budget with a stranger or
// has none (CWE-20).
func TestCounter_KeysOutsideTheRuleRefused(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		calls := func(given string) map[string]error {
			_, hit := s.attempts.Hit(ctx, given, time.Hour, t0)
			_, peek := s.attempts.Peek(ctx, given, t0)
			errs := map[string]error{
				"Hit": hit, "Peek": peek, "Mark": s.attempts.Mark(ctx, given, t0), "Reset": s.attempts.Reset(ctx, given),
			}
			for name, list := range map[string][]string{"alone": {given}, "first": {given, "k"}, "between": {"k", given, "l"}, "last": {"k", given}} {
				marked, err := s.attempts.Marked(ctx, list)
				if err != nil && marked {
					t.Error("Marked beside an error")
				}
				errs["Marked, "+name], errs["Unmark, "+name] = err, s.attempts.Unmark(ctx, list)
			}
			return errs
		}
		p.w.forget()
		for what, given := range map[string]string{"empty": "", "257 bytes": strings.Repeat("a", 257), "not UTF-8": "a\xff", "with a NUL": "a\x00b"} {
			for name, err := range calls(given) {
				requireFault(t, name+" of a key that is "+what, nil, err)
			}
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("a refused key ran %q", ran)
		}
		for name, err := range calls(strings.Repeat("\u00e9", 128)) {
			if err != nil {
				t.Errorf("%s of a key of 256 bytes: %v", name, err)
			}
		}
	})
}
