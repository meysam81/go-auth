package sqltest

import (
	"context"
	"database/sql/driver"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
)

// The broken stores that the suites cannot see: what goes wrong is a row that is written
// and not committed yet, or how many rows a statement writes. Each must fail the body of
// the test that holds such a row.

// body is a mutant whose suite is one test of this module, with its rules.
func body(name, fails string, d db, run func(t *testing.T, rules []*rule), breaks ...breakage) mutant.Mutant {
	return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
		rules := make([]*rule, len(breaks))
		for i, b := range breaks {
			rules[i] = b.rule(t, d, nil)
		}
		t.Run(fails, func(t *testing.T) { run(t, rules) }) //nolint:paralleltest // alone in its process
	}}
}

// unlockedCreate leaves out the lock of a session's Create, which is another statement
// than that of every other unit, and unlockedPurge that of Purge, which still says that it
// marked the subject.
var (
	unlockedCreate = lockUnpurged.answers([]string{"rev"}, int64(1))
	unlockedPurge  = purgeSubject.skipped(1)
)

// answers gives back one row, and does not run the statement.
func (s stated) answers(columns []string, row ...driver.Value) breakage {
	return breakage{of: s, run: func(db) replacement {
		return func(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) {
			return answer{affected: 1, columns: columns, rows: [][]driver.Value{row}}, nil
		}
	}}
}

// unlockedMethod is a method without its subject's lock, which no longer waits for a unit
// that holds the subject.
func unlockedMethod(name, method string, lock breakage) mutant.Mutant {
	return body(name, "Waits", onPostgres, func(t *testing.T, rules []*rule) { waitsForTheSubject(t, methodNamed(t, method), rules...) }, lock)
}

func racedSessionVariants() []mutant.Mutant {
	pg := func(run func(t *testing.T, d db, rules ...*rule)) func(t *testing.T, rules []*rule) {
		return func(t *testing.T, rules []*rule) { run(t, onPostgres, rules...) }
	}
	byNotExists := putFamily.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		found, err := run(`SELECT 1 FROM goauth_subjects WHERE subject = :subject AND purged_at IS NOT NULL`)
		if err != nil || len(found.rows) > 0 {
			return answer{}, err
		}
		return run(putFamily)
	})
	wrongOrder := []breakage{
		lockFamilies.says(purgeTokens), purgeTokens.skipped(0),
	}
	return []mutant.Mutant{
		unlockedMethod("CreateWithoutTheSubjectLock", "SessionStore.Create", unlockedCreate),
		unlockedMethod("RevokeSubjectWithoutTheSubjectLock", "SessionStore.RevokeSubject", withoutLock),
		unlockedMethod("PurgeWithoutTheSubjectLock", "SessionStore.Purge", unlockedPurge),
		body("RevokeSubjectMissesAFamily", "CreateFirst", onPostgres, pg(revokeAfterCreate), unlockedCreate, withoutLock),
		body("PurgeMissesAFamily", "CreateFirst", onPostgres, pg(purgeAfterCreate), unlockedCreate),
		body("TombstoneByNotExists", "CreateFirst", onPostgres, pg(purgeAfterCreate), unlockedCreate, byNotExists),
		body("PurgeTokensBeforeFamilies", "RotationFirst", onPostgres, pg(purgeAfterRotate), wrongOrder...),
		body("PurgeTokensBeforeFamilies_Rekey", "RekeyFirst", onPostgres, pg(purgeAfterRekey), wrongOrder...),
	}
}

// sumInTheUnit holds a cap against a sum over the challenges of the subject, where each
// attempt sees what is committed and its own. Four at a time have read it before one of
// them goes on: as many as a child process has connections.
func sumInTheUnit() breakage {
	gate := newGate(childPool)
	return takeOne.custom(func(_ context.Context, _ *wrappedConn, args []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		found, err := run(`SELECT CAST(coalesce(sum(attempts), 0) AS BIGINT) FROM goauth_challenges WHERE subject = :subject AND class = :class`)
		if err != nil {
			return answer{}, err
		}
		gate.pass()
		columns := []string{"window_ends"}
		if found.rows[0][0].(int64) > args[len(args)-1].Value.(int64) { //nolint:errcheck // the sum and the limit are integers
			return answer{columns: columns}, nil
		}
		return answer{columns: columns, rows: [][]driver.Value{{args[3].Value}}}, nil
	})
}

// gate lets callers through in groups of n.
type gate struct {
	mu   sync.Mutex
	n    int
	here int
	open chan struct{}
}

func newGate(n int) *gate { return &gate{n: n, open: make(chan struct{})} }

func (g *gate) pass() {
	g.mu.Lock()
	open := g.open
	g.here++
	if g.here == g.n {
		g.here, g.open = 0, make(chan struct{})
		close(open)
	}
	g.mu.Unlock()
	(&meeting{limit: overlapLimit, die: die}).wait(open)
}

func racedChallengeVariants() []mutant.Mutant {
	return []mutant.Mutant{
		unlockedMethod("ChallengeCreateWithoutTheSubjectLock", "ChallengeStore.Create", withoutLock),
		unlockedMethod("AdvanceWithoutTheSubjectLock", "ChallengeStore.Advance", withoutLock),
		unlockedMethod("DiscardWithoutTheSubjectLock", "ChallengeStore.Discard", withoutLock),
		body("DiscardMissesARecord", "CreateFirst", onPostgres, func(t *testing.T, rules []*rule) { discardAfterCreate(t, onPostgres, rules...) }, withoutLock),
		body("CapAsASumOverChallenges", "OneCounter", onPostgres, func(t *testing.T, rules []*rule) { spendOneCounter(t, rules...) }, sumInTheUnit()),
	}
}

// sweeping is the statement that sweeps a table on PostgreSQL. at is the column of the
// instant, with what else the statement asks before it.
func sweeping(table, key, at string) stated {
	of := key
	if strings.Contains(key, ",") {
		of = "(" + key + ")"
	}
	return stated(`WITH due AS MATERIALIZED (SELECT ` + key + ` FROM ` + table + ` WHERE ` + at + ` <= :before LIMIT :limit FOR UPDATE SKIP LOCKED) ` +
		`DELETE FROM ` + table + ` WHERE ` + of + ` IN (SELECT ` + key + ` FROM due) AND ` + at + ` <= :again`)
}

// sweepingPlainly is the statement on SQLite. On PostgreSQL it waits for each row while it
// holds others.
func sweepingPlainly(table, key, at string) stated {
	of := key
	if strings.Contains(key, ",") {
		of = "(" + key + ")"
	}
	return stated(`DELETE FROM ` + table + ` WHERE ` + of + ` IN (SELECT ` + key + ` FROM ` + table + ` WHERE ` + at + ` <= :before LIMIT :limit) AND ` + at + ` <= :again`)
}

func waiting(table, key, at string) breakage {
	return sweeping(table, key, at).says(sweepingPlainly(table, key, at))
}

// dueEnrolments are what sweeping and sweepingPlainly are given for the pending authenticators.
func dueEnrolments() (table, key, at string) {
	return "goauth_totp", "subject, slot", "slot = 1 AND expires_at"
}

const (
	lockDueFamily stated = `UPDATE goauth_families SET generation = generation WHERE family = :family AND expires_at <= :before`
	dropTokens    stated = `DELETE FROM goauth_session_tokens WHERE family = :family`
)

func racedEraseVariants() []mutant.Mutant {
	counters := func() (table, key, at string) {
		return "goauth_challenge_counters", "subject, class, session", "window_ends"
	}
	challenges := func() (table, key, at string) { return "goauth_challenges", "id", "hard_expires_at" }
	inTwoOrders := func(table string) func(t *testing.T, rules []*rule) {
		return func(t *testing.T, rules []*rule) { t.Helper(); twoOrders(t, table, rules...) }
	}
	// The unit of one family takes all that are due, so it waits for one while it holds others.
	everyFamily := lockDueFamily.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		_, err := run(`UPDATE goauth_families SET generation = generation WHERE expires_at <= :before`)
		return answer{affected: 1}, err
	})
	plain := []breakage{
		waiting("goauth_flows", "id", "expires_at"), waiting("goauth_tokens", "digest", "expires_at"), waiting(challenges()),
		waiting(counters()), waiting("goauth_attempts", "k", "reset_at"), waiting(dueEnrolments()),
	}
	bare := sweeping(counters()).says(`DELETE FROM goauth_challenge_counters WHERE (subject, class, session) IN ` +
		`(SELECT subject, class, session FROM goauth_challenge_counters WHERE window_ends <= :before LIMIT :limit)`)
	bareEnrolments := sweeping(dueEnrolments()).says(`DELETE FROM goauth_totp WHERE (subject, slot) IN ` +
		`(SELECT subject, slot FROM goauth_totp WHERE slot = 1 AND expires_at <= :before LIMIT :limit)`)
	return []mutant.Mutant{
		unlockedMethod("DeleteSubjectWithoutTheSubjectLock", "DeleteSubject", withoutLock),
		body("DeleteSubjectMissesAnEnrolment", "Insert", onPostgres, func(t *testing.T, rules []*rule) { eraseAfter(t, onPostgres, "insert", rules...) }, withoutLock),
		body("SweepWithoutTheOuterPredicate", "ReopenedWindow", onPostgres, func(t *testing.T, rules []*rule) { reopenedWindow(t, rules...) }, bare),
		body("SweepEnrolmentsWithoutTheOuterPredicate", "RenewedEnrolment", onPostgres, func(t *testing.T, rules []*rule) { renewedEnrolment(t, rules...) }, bareEnrolments),
		body("SweepWaitsForRows", "WaitsForNobody", onPostgres, func(t *testing.T, rules []*rule) { skipsTheHeld(t, rules...) }, plain...),
		body("SweepWaitsForRows_BesideATwoCounterCharge", "TwoCounters", onPostgres, func(t *testing.T, rules []*rule) { besideTwoCounters(t, rules...) }, waiting(counters())),
		body("SweepWaitsForRows_TwoOrdersAtOnce", "TwoOrders", onPostgres, inTwoOrders("goauth_challenge_counters"), waiting(counters())),
		body("SweepWaitsForRows_TwoChallenges", "TwoRows", onPostgres, func(t *testing.T, rules []*rule) { besideTwoOf(t, twoChallenges(), consumeNamed, rules...) }, waiting(challenges())),
		body("SweepWaitsForRows_ChallengesInTwoOrders", "TwoOrders", onPostgres, inTwoOrders("goauth_challenges"), waiting(challenges())),
		body("SweepWaitsForRows_EnrolmentsInTwoOrders", "TwoOrders", onPostgres, inTwoOrders("goauth_totp"), waiting(dueEnrolments())),
		body("SweepLocksEveryFamily_TwoFamilies", "TwoRows", onPostgres, func(t *testing.T, rules []*rule) { besideTwoOf(t, twoFamilies(), revokeNamed, rules...) }, everyFamily),
		body("SweepLocksEveryFamily_InTwoOrders", "TwoOrders", onPostgres, inTwoOrders("goauth_families"), everyFamily),
		body("SweepTokensBeforeTheFamily", "RotationFirst", onPostgres, func(t *testing.T, rules []*rule) { sweepAfterRotate(t, onPostgres, true, rules...) },
			lockDueFamily.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
				_, err := run(dropTokens)
				return answer{affected: 1}, err
			}), dropTokens.skipped(0)),
	}
}

// eraseVariants show on both databases.
func eraseVariants(d db) []mutant.Mutant {
	pending := sweepingPlainly(dueEnrolments())
	if d.dialect == sqlstore.Postgres {
		pending = sweeping(dueEnrolments())
	}
	sweepsEnrolments := func(t *testing.T, rules []*rule) { t.Helper(); sweepsEnrolments(t, d, rules...) }
	return []mutant.Mutant{
		body("SweepTakesConfirmedAuthenticators", "PendingAlone", d, sweepsEnrolments, pending.says(pending.every("slot = 1 AND ", ""))),
		body("SweepTakesLiveEnrolments", "PendingAlone", d, sweepsEnrolments,
			pending.says(pending.with(" AND expires_at <= :before", "").with(" AND expires_at <= :again", ""))),
		body("SweepTakesTheEnrolmentsOfTheNextInstant", "PendingAlone", d, sweepsEnrolments, pending.says(pending.every("expires_at <= ", "expires_at - 1 <= "))),
		body("SweepLeavesTheEnrolmentsOfTheInstant", "PendingAlone", d, sweepsEnrolments, pending.says(pending.every("expires_at <= ", "expires_at < "))),
		body("AdvanceCommitsAFalse", "FalseAdvance", d, func(t *testing.T, _ []*rule) { falseAdvance(t, d, false, true) }),
		body("RevokeWritesEveryRow", "ManyRotations", d, func(t *testing.T, rules []*rule) { revokesAlike(t, d, rules...) },
			clearFamily.without(" AND successor IS NOT NULL"), clearFamilies.without("successor IS NOT NULL AND ")),
		body("SweepFamilyWithoutItsTokens", "EveryEvent", d, func(t *testing.T, rules []*rule) { sweepBroken(t, d, rules...) }, dropTokens.skipped(0)),
	}
}

func TestVariants_SessionsRaced(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	onPostgresOnly(t, racedSessionVariants())
}

func TestVariants_ChallengesRaced(t *testing.T) { //nolint:paralleltest // see above
	onPostgresOnly(t, racedChallengeVariants())
}

func TestVariants_ErasureRaced(t *testing.T) { //nolint:paralleltest // see above
	onPostgresOnly(t, racedEraseVariants())
}

func TestVariants_ErasureOnSQLite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, eraseVariants(onSQLite)...)
}

func TestVariants_ErasureOnPostgres(t *testing.T) { //nolint:paralleltest // see above
	onPostgresOnly(t, eraseVariants(onPostgres))
}

// aloneVar names, in the environment of a child, the one suite that it runs.
const aloneVar = "SQLTEST_ALONE"

// alone runs one suite in a process of its own, narrowed to some of its subtests: whole
// suites take minutes. It returns the output and how the process ended. It holds the
// connections of the child.
func alone(t *testing.T, name string, subtests []string) (string, error) {
	t.Helper()
	top, _, _ := strings.Cut(t.Name(), "/")
	var levels [2]map[string]bool
	for i := range levels {
		levels[i] = map[string]bool{}
	}
	for _, fails := range subtests {
		for i, part := range strings.SplitN(fails, "/", 2) {
			levels[i][part] = true
		}
	}
	pattern := "^" + top + "$/^" + name + "$/^(" + strings.Join(slices.Sorted(maps.Keys(levels[0])), "|") + ")$"
	if len(levels[1]) > 0 {
		pattern += "/^(" + strings.Join(slices.Sorted(maps.Keys(levels[1])), "|") + ")$"
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run="+pattern, "-test.v", "-test.count=1") //nolint:gosec // G204: this test binary
	// The name of a mutant tells the child to open small pools.
	cmd.Env = append(os.Environ(), aloneVar+"="+name, "GOAUTH_MUTANT="+name)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ranAlone reports whether this process is a child of alone, and runs its suite.
func ranAlone(t *testing.T, suites map[string]func(t *testing.T)) bool {
	t.Helper()
	name := os.Getenv(aloneVar)
	if name == "" {
		return false
	}
	t.Run(name, suites[name]) //nolint:paralleltest // alone in its process
	return true
}

// requireAlone fails unless a suite passes in a process of its own, and ran each of the
// subtests.
func requireAlone(t *testing.T, name string, subtests []string) {
	t.Helper()
	out, err := alone(t, name, subtests)
	if err != nil {
		t.Errorf("%s: %v:\n%s", name, err, out)
	}
	top, _, _ := strings.Cut(t.Name(), "/")
	for _, sub := range subtests {
		if !strings.Contains(out, "--- PASS: "+top+"/"+name+"/"+sub+" ") {
			t.Errorf("%s: the subtest %s did not pass", name, sub)
		}
	}
}

// failsOf returns the subtests that broken stores name, without a word twice.
func failsOf(variants []variant, which func(v *variant) bool) []string {
	var out []string
	for i := range variants {
		if which(&variants[i]) {
			out = append(out, variants[i].fails)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// repeats is a statement that runs as it is shipped, through the same way as a broken one,
// with every argument picked by its name.
func (s stated) repeats() breakage { return s.says(s) }

// Each way in which a store is broken is right as long as it breaks nothing, so a broken
// store fails for its fault alone.
func TestVariants_WithoutAFaultPass(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	// The subtests in which calls wait for each other are those of the splits.
	calls := func(v *variant) bool { return v.method == "" && v.wrong == "" }
	seams := func(v *variant) bool { return v.method != "" && v.wrong == "" }
	texts := []breakage{
		lockUnpurged.repeats(), putFamily.repeats(), putTokenRow.repeats(), lockFamily.repeats(), activateMint.repeats(), promotePending.repeats(), retireCurrent.repeats(),
		clearOlder.repeats(), raise.repeats(), familyByID.repeats(), rekeyFamily.repeats(), dropForRekey.repeats(), revokeFamily.repeats(), clearFamily.repeats(),
		revokeFamilies.repeats(), clearFamilies.repeats(), tokensToDecide.repeats(), dropPending.repeats(), setSuccessor.repeats(), familiesToErase.repeats(),
		eraseFamily.repeats(), touchFamily.repeats(), liveFamilies.repeats(), purgeSubject.repeats(), lockFamilies.repeats(), purgeTokens.repeats(), purgeFamilies.repeats(),
		writeAttrs.repeats(), lookupBy("JOIN", 99, byDigest),
	}
	spendTexts := []breakage{
		putChallenge.repeats(), spendAttempt.repeats(), takeOne.repeats(), attemptsOf.repeats(), fullCounter.repeats(), clearSlot.repeats(), step.repeats(), giveOne.repeats(),
		endChallenge.repeats(), discardAll.repeats(), findBy(func(_ db, marks string) string { return `token IN (` + marks + `) AND expires_at > ?` },
			func(digests []int, now int) []int { return append(digests, now) }),
	}
	// A look and a write that keeps the whole condition of the shipped statement.
	whole := func(s stated) breakage {
		table := regexp.MustCompile(`^(?:UPDATE|DELETE FROM) (\S+)`).FindStringSubmatch(string(s))[1]
		_, where, _ := strings.Cut(string(s), " WHERE ")
		where, _, _ = strings.Cut(where, " RETURNING ")
		return s.split(stated("SELECT 1 FROM "+table+" WHERE "+where), s)
	}
	split := []breakage{whole(rekeyFamily), whole(revokeFamily), whole(touchFamily), whole(writeAttrs), whole(promotePending)}
	splitSpend := []breakage{whole(spendAttempt), whole(endChallenge), whole(giveOne)}
	around := &sessionFault{sessions: func(s *sqlstore.SessionStore, p *pool) session.Store {
		return &brokenSessions{
			SessionStore: s, p: p, instant: func(_ string, now time.Time) time.Time { return now }, stores: func(*session.Record, *session.TokenRow) {},
			asks:    func(*session.Rotation, *time.Time, *session.Record, *session.TokenRow) {},
			rotated: func(*session.Rotation, time.Time, *session.Record, *session.TokenRow, *session.RotateResult) {},
		}
	}}
	aroundChallenges := &sessionFault{schema: []string{
		dropSlotIndex, `CREATE UNIQUE INDEX ` + openSlotIndex + ` ON goauth_challenges (subject, class, session)`,
	}, challenges: func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{
			ChallengeStore: s, p: p, instant: func(_ string, now time.Time) time.Time { return now }, subject: func(_, subject string) string { return subject },
			creates: func(b *brokenChallenges, r *challenge.Record) { b.holder(r) }, refunds: func(receipts []challenge.Receipt) []challenge.Receipt { return receipts },
			steps:   func(b *brokenChallenges, a *challenge.Advance) bool { b.record(a.ID); return false },
			stepped: func(*brokenChallenges, *challenge.Advance, *challenge.Record, bool) {},
			finds: func(b *brokenChallenges, tokens []keyring.Digest, now time.Time) (challenge.Record, error) {
				return b.ChallengeStore.Find(context.Background(), tokens, now)
			},
		}
	}}
	calm := func(v variant) *sessionFault { return v.fault() }
	sessions, challenges := allSessionVariants(), allChallengeVariants()
	type way struct {
		suite    func(t *testing.T)
		subtests []string
	}
	ways := map[string]way{}
	of := func(name string, suite suiteOf, atomic []string, f *sessionFault, subtests []string) {
		for _, d := range []db{onSQLite, onPostgres} {
			ways[name+"_"+d.name] = way{suite(d, atomic, f), subtests}
		}
	}
	of("SessionTexts", sessionSuite, atomicSession, calm(variant{breaks: texts}), failsOf(sessions, calls))
	of("ChallengeTexts", challengeSuite, atomicChallenge, calm(variant{breaks: spendTexts}), failsOf(challenges, calls))
	of("SessionsAround", sessionSuite, atomicSession, around, failsOf(sessions, func(v *variant) bool { return v.sessions != nil }))
	of("ChallengesAround", challengeSuite, atomicChallenge, aroundChallenges, failsOf(challenges, calls))
	// What is split in a loose unit takes back nothing, so the subtests are those of one
	// writer whose rival is refused by the write itself.
	without := func(list []string, names ...string) []string {
		return slices.DeleteFunc(list, func(s string) bool { return slices.Contains(names, s) })
	}
	of("SessionSplits", sessionSuite, []string{"Lookup"}, calm(variant{breaks: split, sessionFault: sessionFault{loose: true, inside: true}}),
		slices.DeleteFunc(failsOf(sessions, seams), func(s string) bool {
			return !slices.ContainsFunc([]string{"InterleavedRekey/", "InterleavedRevoke/", "InterleavedTouch/", "InterleavedSetAttrs/"}, func(p string) bool { return strings.HasPrefix(s, p) })
		}))
	of("ChallengeSplits", challengeSuite, []string{"Charge"}, calm(variant{breaks: splitSpend, sessionFault: sessionFault{loose: true, inside: true}}),
		without(slices.DeleteFunc(failsOf(challenges, seams), func(s string) bool {
			return !slices.ContainsFunc([]string{"InterleavedSpend/", "InterleavedRefund/", "InterleavedConsume/"}, func(p string) bool { return strings.HasPrefix(s, p) })
		}), "InterleavedSpend/LastPlace"))
	// Two calls that meet before the statement that decides.
	for _, m := range []struct {
		name, wrong, rival string
		suite              suiteOf
		atomic             []string
		at                 stated
		subtest            string
	}{
		{"RekeysMeet", "Rekey", "Rekey", sessionSuite, atomicSession, rekeyFamily, "ConcurrentRekey_OneWinner"},
		{"RevokesMeet", "Revoke", "Revoke", sessionSuite, atomicSession, revokeFamily, "ConcurrentRevoke_OneWinner"},
		{"WritesMeet", "SetAttrs", "SetAttrs", sessionSuite, atomicSession, writeAttrs, "ConcurrentSetAttrs_OneWinner"},
		{"ConsumesMeet", "Consume", "Consume", challengeSuite, atomicChallenge, endChallenge, "ConcurrentConsume_OneWinner"},
		{"SpendMeetsConsume", "Spend", "Consume", challengeSuite, atomicChallenge, spendAttempt, "ConcurrentConsumeAndSpend"},
		{"ChargesMeet", "Charge", "Charge", challengeSuite, atomicChallenge, takeOne, "ConcurrentCharge_NeverOverTheLimit"},
	} {
		v := variant{wrong: m.wrong, rival: m.rival, sessionFault: sessionFault{loose: true}}
		v.breaks = []breakage{m.at.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			comeBetween(ctx, c)
			return run(m.at)
		})}
		if strings.Contains(string(m.at), "goauth_challenge") {
			v.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
				return &brokenChallenges{ChallengeStore: s, p: p}
			}
		}
		of(m.name, m.suite, v.atomic(m.atomic), v.fault(), []string{m.subtest})
	}

	suites := map[string]func(t *testing.T){}
	for name, w := range ways {
		suites[name] = w.suite
	}
	if ranAlone(t, suites) {
		return
	}
	postgresAddress(t)
	connections.takeForChildren(t, isChild, len(ways), parallelFlag(t))
	for name, w := range ways {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireAlone(t, name, w.subtests)
		})
	}
}

// What one writer at a time hides on SQLite is said by the store that is broken: it passes
// there. So the reason why it runs on PostgreSQL alone is seen, and not only said.
func TestVariants_WhatSQLiteHides(t *testing.T) {
	t.Parallel()
	suites, hidden := map[string]func(t *testing.T){}, map[string]string{}
	add := func(suite suiteOf, atomic []string, variants []variant) {
		for i := range variants {
			if v := &variants[i]; v.hidden {
				suites[v.name], hidden[v.name] = func(t *testing.T) { suite(onSQLite, v.atomic(atomic), v.fault())(t) }, v.fails
			}
		}
	}
	add(sessionSuite, atomicSession, allSessionVariants())
	add(challengeSuite, atomicChallenge, allChallengeVariants())
	if ranAlone(t, suites) {
		return
	}
	want := []string{"CreateWithoutTheLock", "CreateWithoutTheLockUndeclared", "PurgeDeletesTokensFirst", "RevokeSubjectWithoutSubjectLock"}
	if got := slices.Sorted(maps.Keys(hidden)); !slices.Equal(got, want) {
		t.Errorf("SQLite is said to hide %v, want %v", got, want)
	}
	for name, fails := range hidden {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireAlone(t, name, []string{fails})
		})
	}
}

// A broken store whose text the database refuses proves nothing, and neither does one that
// is given a wrong number of arguments.
func TestVariants_ADatabaseErrorIsNoCatch(t *testing.T) {
	t.Parallel()
	suites := map[string]func(t *testing.T){}
	for name, b := range map[string]breakage{
		"NoSuchColumn":    revokeFamily.instead("revoked_at = :now", "nowhere = :now"),
		"TooFewArguments": {of: revokeFamily, run: func(d db) replacement { return raw(d.marks(revokeFamily.asked()), 0) }},
		"UniqueViolation": putTokenRow.without(" ON CONFLICT (digest) DO NOTHING"),
	} {
		v := text(name, "Revoke", b)
		if name == "UniqueViolation" {
			v.fails = "CreateDuplicateLeavesNothing"
		}
		suites[name] = sessionSuite(onSQLite, atomicSession, v.fault())
	}
	if ranAlone(t, suites) {
		return
	}
	for name := range suites {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fails := map[bool]string{true: "CreateDuplicateLeavesNothing", false: "Revoke"}[name == "UniqueViolation"]
			out, err := alone(t, name, []string{fails})
			// These are the words by which mutant.Run knows another death.
			if err == nil || !regexp.MustCompile(`(?m)^panic: .*a failure of the database that is not its fault`).MatchString(out) {
				t.Errorf("the child ended with %v, want it to die of the database:\n%s", err, out)
			}
		})
	}
}

// brokenStore is a store that a suite breaks: its name and the subtest it fails, each a
// pattern when a loop makes it.
type brokenStore struct{ name, fails string }

// brokenStoresOf reads the broken stores of a suite from the source of its tests: those of
// the functions that TestMutants and the tests of what is declared atomic use.
func brokenStoresOf(t *testing.T, dir string) []brokenStore {
	t.Helper()
	var out []brokenStore
	for _, file := range []string{"mutants_test.go", "declared_atomic_test.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, file), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			literal, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			var b brokenStore
			for _, element := range literal.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := pair.Key.(*ast.Ident)
				if !ok {
					continue
				}
				switch strings.ToLower(key.Name) {
				case "name":
					b.name = patternOf(pair.Value)
				case "fails":
					b.fails = patternOf(pair.Value)
				}
			}
			if strings.ContainsFunc(b.name, isLetter) && strings.ContainsFunc(b.fails, isLetter) {
				out = append(out, b)
			}
			return true
		})
	}
	if len(out) < 50 {
		t.Fatalf("%s: only %d broken stores were read", dir, len(out))
	}
	return out
}

func isLetter(r rune) bool { return r >= 'A' && r <= 'z' }

// patternOf is a text of the source as a pattern: what is no literal matches a word.
func patternOf(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(e.Value)
		if err != nil {
			return `\w+`
		}
		return regexp.QuoteMeta(text)
	case *ast.BinaryExpr:
		return patternOf(e.X) + patternOf(e.Y)
	}
	return `\w+`
}

// A store that a suite breaks later must not be missing here, on a real database.
func TestVariants_EveryBrokenStoreOfTheSuites(t *testing.T) {
	t.Parallel()
	for dir, variants := range map[string][]variant{"../../authtest/sessiontest": allSessionVariants(), "../../authtest/challengetest": allChallengeVariants()} {
		stores := brokenStoresOf(t, dir)
		matches := func(pattern, text string) bool { return regexp.MustCompile("^" + pattern + "$").MatchString(text) }
		for _, b := range stores {
			if !slices.ContainsFunc(variants, func(v variant) bool { return matches(b.name, v.name) && matches(b.fails, v.fails) }) {
				t.Errorf("%s: no store here is broken as %s, which must fail %s", dir, b.name, b.fails)
			}
		}
		seen := map[string]bool{}
		for i := range variants {
			v := &variants[i]
			if seen[v.name] {
				t.Errorf("%s is listed twice", v.name)
			}
			seen[v.name] = true
			if !slices.ContainsFunc(stores, func(b brokenStore) bool { return matches(b.name, v.name) && matches(b.fails, v.fails) }) {
				t.Errorf("%s fails %s here, and %s has no such store", v.name, v.fails, dir)
			}
		}
		t.Logf("%s: %d broken stores here, for %d in the source", dir, len(variants), len(stores))
	}
	if got := fmt.Sprint(len(allSessionVariants()), len(allChallengeVariants())); got != "131 227" {
		t.Errorf("the suites have %s broken stores here, want 131 and 227", got)
	}
}
