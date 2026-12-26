package sqltest

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/token"
)

// credentialArgs are the arguments of one call of a statement, by name.
type credentialArgs map[string][]driver.Value

// credentialNamed gives the arguments of a statement the names in layout, in their order.
// One of them is "list": it stands for as many as the others leave. "first" and "two" are
// then the head of that list.
func credentialNamed(layout string, args []driver.NamedValue) credentialArgs {
	names, named, at := strings.Fields(layout), credentialArgs{}, 0
	for _, name := range names {
		n := 1
		if name == "list" {
			n = len(args) - len(names) + 1
		}
		for _, arg := range args[at : at+n] {
			named[name] = append(named[name], arg.Value)
		}
		at += n
	}
	if list := named["list"]; list != nil {
		named["first"], named["two"] = list[:1], list[:min(2, len(list))]
	}
	return named
}

var namedArgument = regexp.MustCompile(`:[a-z]+`)

// run runs text on the connection itself. In text, :name is the argument of that name, or
// each of them with commas between.
func (named credentialArgs) run(ctx context.Context, d db, c *wrappedConn, text string) (answer, error) {
	var values []driver.Value
	text = d.marks(namedArgument.ReplaceAllStringFunc(text, func(name string) string {
		found, ok := named[name[1:]]
		if !ok {
			panic("no argument is named " + name)
		}
		values = append(values, found...)
		return strings.TrimSuffix(strings.Repeat("?, ", len(found)), ", ")
	}))
	if strings.HasPrefix(text, "SELECT") || strings.Contains(text, "RETURNING") {
		return c.all(ctx, text, values...)
	}
	n, err := c.exec(ctx, text, values...)
	return answer{affected: n}, err
}

// credentialText runs text in place of a statement whose arguments are layout.
func credentialText(d db, layout, text string) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		return credentialNamed(layout, args).run(ctx, d, c, text)
	}
}

// credentialPair makes two statements of one, with the seam between them. The second runs
// when goesOn says so of the first, and result is what the caller gets.
func credentialPair(d db, layout, first string, goesOn func(found answer) bool, second string, result func(found, written answer) answer) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		named := credentialNamed(layout, args)
		found, err := named.run(ctx, d, c, first)
		if err != nil || !goesOn(found) {
			return result(found, answer{}), err
		}
		c.w.between()
		written, err := named.run(ctx, d, c, second)
		return result(found, written), err
	}
}

func rowsFound(found answer) bool            { return len(found.rows) > 0 }
func answerFound(found, _ answer) answer     { return found }
func answerWritten(_, written answer) answer { return written }

// oneOf keeps the first of several rows.
func oneOf(run replacement) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		a, err := run(ctx, c, args)
		a.rows = a.rows[:min(1, len(a.rows))]
		return a, err
	}
}

const (
	onLockOwners = `(?s)^INSERT INTO goauth_subjects.*SELECT DISTINCT`
	onPutRow     = `^INSERT INTO goauth_tokens`
	onEnd        = `(?s)^UPDATE goauth_tokens.*WHERE purpose.*IS NULL$`
	onEndCounted = `(?s)^UPDATE goauth_tokens.*WHERE purpose.*RETURNING expires_at$`
	onConsume    = `(?s)^UPDATE goauth_tokens.*WHERE digest`
	onFind       = `^SELECT digest`
	onHeld       = `^SELECT 1 FROM goauth_tokens`

	consumeArgs = "at list purpose until"
	findArgs    = "list purpose until"
	endArgs     = "at purpose subject"
	putArgs     = "digest purpose subject binding issued expires used"

	consumeSet = `UPDATE goauth_tokens SET used_at = :at WHERE `
	findSelect = `SELECT ` + linkColumns + ` FROM goauth_tokens WHERE `
	returnsAll = ` RETURNING ` + linkColumns
)

func tokenVariants(d db) []mutant.Mutant {
	broken := func(name, fails, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { tokenSuite(d, newRule(t, pattern, run))(t) }}
	}
	consume := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onConsume, credentialText(d, consumeArgs, consumeSet+where+returnsAll))
	}
	find := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onFind, credentialText(d, findArgs, findSelect+where))
	}
	insert := func(name, fails, values, conflict string) mutant.Mutant {
		return broken(name, fails, onPutRow, credentialText(d, putArgs, `INSERT INTO goauth_tokens (`+linkColumns+`) VALUES (`+values+`) ON CONFLICT (digest) DO `+conflict))
	}
	replace := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onEnd, credentialText(d, endArgs, consumeSet+where))
	}
	invalidate := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onEndCounted, credentialText(d, endArgs, consumeSet+where+` RETURNING expires_at`))
	}
	imports := func(name, fails string, run replacement) mutant.Mutant { return broken(name, fails, onHeld, run) }
	const (
		all     = `:digest, :purpose, :subject, :binding, :issued, :expires, :used`
		live    = `digest IN (:list) AND purpose = :purpose AND used_at IS NULL AND expires_at > :until`
		endable = `purpose = :purpose AND subject = :subject AND used_at IS NULL`
	)
	return []mutant.Mutant{
		consume("ConsumeIgnoresPurpose", "OtherPurposeLeavesTokenUsable", `digest IN (:list) AND used_at IS NULL AND expires_at > :until`),
		consume("ConsumeIgnoresExpiry", "ExpiredIsNotFound", `digest IN (:list) AND purpose = :purpose AND used_at IS NULL`),
		consume("ConsumeAtExpiry", "ExpiryBoundary", `digest IN (:list) AND purpose = :purpose AND used_at IS NULL AND expires_at >= :until`),
		consume("ConsumeIgnoresUse", "SecondConsumeIsNotFound", `digest IN (:list) AND purpose = :purpose AND expires_at > :until`),
		consume("ConsumeRefusesLaterIssued", "InstantsDecideNotTheWallClock", live+` AND issued_at <= :at`),
		consume("ConsumeFirstDigestOnly", "ConsumeMatchesAnyDigest", strings.Replace(live, ":list", ":first", 1)),
		consume("ConsumeTwoDigestsOnly", "ConsumeMatchesAnyDigest", strings.Replace(live, ":list", ":two", 1)),
		broken("ConsumePicksOneOfTwo", "ConsumeTwoLiveMatches_GrantsNeither", onConsume, oneOf(credentialText(d, consumeArgs, consumeSet+live+returnsAll))),
		broken("ConsumeRefusesTwoAndTakesTheMarksBack", "ConsumeTwoLiveMatches_GrantsNeither", onConsume,
			func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				a, err := credentialNamed(consumeArgs, args).run(ctx, d, c, consumeSet+live+returnsAll)
				if len(a.rows) > 1 {
					a.rows = nil // the store then answers not found, and rolls back
				}
				return a, err
			}),
		find("FindIgnoresPurpose", "FindRefusals", `digest IN (:list) AND used_at IS NULL AND expires_at > :until`),
		find("FindAtExpiry", "FindRefusals", `digest IN (:list) AND purpose = :purpose AND used_at IS NULL AND expires_at >= :until`),
		find("FindIgnoresUse", "FindRefusals", `digest IN (:list) AND purpose = :purpose AND expires_at > :until`),
		broken("FindSpends", "FindNeverSpends", onFind, credentialText(d, findArgs, `UPDATE goauth_tokens SET used_at = :until WHERE `+live+returnsAll)),
		find("FindFirstDigestOnly", "FindMatchesAnyDigest", strings.Replace(live, ":list", ":first", 1)),
		broken("FindPicksOneOfTwo", "FindTwoLiveMatches_GrantsNeither", onFind, oneOf(credentialText(d, findArgs, findSelect+live))),
		insert("InsertOverwrites", "InsertHeldDigest_ErrDuplicate", all, `UPDATE SET purpose = excluded.purpose, subject = excluded.subject, binding = excluded.binding, `+
			`issued_at = excluded.issued_at, expires_at = excluded.expires_at, used_at = excluded.used_at`),
		insert("InsertForcesUnused", "UsedRecordStaysUsed", strings.Replace(all, ":used", "NULL", 1), `NOTHING`),
		insert("InsertDropsBinding", "RoundTripsEveryField", strings.Replace(all, ":binding", "NULL", 1), `NOTHING`),
		replace("ReplaceLeavesLaterIssued", "ReplaceLeavesOnlyTheNew", endable+` AND issued_at <= :at`),
		replace("ReplaceLeavesExpired", "ReplaceLeavesOnlyTheNew", endable+` AND expires_at > :at`),
		replace("ReplaceIgnoresSubject", "ReplaceKeepsOthers", `purpose = :purpose AND used_at IS NULL`),
		replace("ReplaceIgnoresPurpose", "ReplaceKeepsOthers", `subject = :subject AND used_at IS NULL`),
		invalidate("InvalidateLeavesLaterIssued", "InvalidateSpendsAndCounts", endable+` AND issued_at <= :at`),
		invalidate("InvalidateLeavesExpired", "InvalidateCountsLiveOnly", endable+` AND expires_at > :at`),
		invalidate("InvalidateCountsUsed", "InvalidateCountsLiveOnly", `purpose = :purpose AND subject = :subject`),
		invalidate("InvalidateIgnoresSubject", "InvalidateKeepsOthers", `purpose = :purpose AND used_at IS NULL`),
		invalidate("InvalidateIgnoresPurpose", "InvalidateKeepsOthers", `subject = :subject AND used_at IS NULL`),
		{Name: "ImportLooksAtItsSubjectOnly", Fails: "ImportHeldDigest_ErrDuplicate", Suite: func(t *testing.T) {
			// The look-up is not told the subject; the lock before it is.
			var locked sync.Map // from a connection to its subject
			lock := newRule(t, onLock, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				if len(args) > 1 {
					return credentialNamed("list purpose", args).run(ctx, d, c, lockOwnersOfList)
				}
				locked.Store(c.number, args[0].Value)
				return c.answer(ctx, d.marks(lockSubject), args, 0)
			})
			look := newRule(t, onHeld, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				named := credentialNamed("list", args)
				subject, _ := locked.Load(c.number)
				named["subject"] = []driver.Value{subject}
				return named.run(ctx, d, c, `SELECT 1 FROM goauth_tokens WHERE digest IN (:list) AND subject = :subject`)
			})
			tokenSuite(d, lock, look)(t)
		}},
		imports("ImportLooksAtTwoDigestsOnly", "ImportHeldDigest_ErrDuplicate", credentialText(d, "list", `SELECT 1 FROM goauth_tokens WHERE digest IN (:two)`)),
		imports("ImportLooksAtUnusedOnly", "ImportHeldDigest_ErrDuplicate", credentialText(d, "list", `SELECT 1 FROM goauth_tokens WHERE digest IN (:list) AND used_at IS NULL`)),
		// The insert that follows still meets the digest of its own record.
		imports("ImportLooksAtItsOwnDigestOnly", "InterleavedImport/TwoKeys", credentialText(d, "list", `SELECT 1 FROM goauth_tokens WHERE digest IN (:list) AND 1 = 0`)),
	}
}

// lockOwnersOfList is lockOwners for a list of any length.
const lockOwnersOfList = `INSERT INTO goauth_subjects (subject, rev) SELECT DISTINCT subject, 1 FROM goauth_tokens WHERE digest IN (:list) AND purpose = :purpose ` +
	`ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1`

const (
	onHit         = `^INSERT INTO goauth_attempts`
	onReset       = `^DELETE FROM goauth_attempts WHERE k = `
	onPeek        = `^SELECT n, reset_at`
	onSweep       = `(?s)^(WITH due AS .*)?DELETE FROM goauth_attempts\s+WHERE k IN`
	onMark        = `^INSERT INTO goauth_attempt_marks`
	onMarked      = `^SELECT 1 FROM goauth_attempt_marks`
	onUnmark      = `^DELETE FROM goauth_attempt_marks`
	hitArgs       = "k closes now again"
	sweepArgs     = "before limit again"
	insertHit     = `INSERT INTO goauth_attempts (k, n, reset_at) VALUES (:k, 1, :closes) ON CONFLICT (k) DO UPDATE SET `
	closedNow     = `goauth_attempts.reset_at <= :now`
	countsHit     = `n = CASE WHEN ` + closedNow + ` THEN 1 ELSE goauth_attempts.n + 1 END`
	keepsClose    = `reset_at = CASE WHEN goauth_attempts.reset_at <= :again THEN excluded.reset_at ELSE goauth_attempts.reset_at END`
	returnsWindow = ` RETURNING n, reset_at`
)

// hitInTwo is Hit as a look and a write. It is wrong in one of the three states that a
// key can be in, and one statement in the other two. In the broken one it writes what it
// made of the look.
func hitInTwo(d db, when func(rows int, open bool) bool, write string) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		named := credentialNamed(hitArgs, args)
		found, err := named.run(ctx, d, c, `SELECT n, reset_at FROM goauth_attempts WHERE k = :k`)
		if err != nil {
			return answer{}, err
		}
		n, resetAt := int64(1), named["closes"][0].(int64) //nolint:errcheck // Hit sends microseconds
		open := false
		if rowsFound(found) {
			was, until := found.rows[0][0].(int64), found.rows[0][1].(int64) //nolint:errcheck // whole numbers in both columns
			if open = until > named["now"][0].(int64); open {                //nolint:errcheck // see above
				n, resetAt = was+1, until
			}
		}
		if !when(len(found.rows), open) {
			return named.run(ctx, d, c, insertHit+countsHit+`, `+keepsClose+returnsWindow)
		}
		c.w.between()
		named["n"], named["until"] = []driver.Value{n}, []driver.Value{resetAt}
		if _, err = named.run(ctx, d, c, write); err != nil {
			return answer{}, err
		}
		return answer{columns: []string{"n", "reset_at"}, rows: [][]driver.Value{{n, resetAt}}}, nil
	}
}

// credentialLatch lets callers go on once two of them have come.
type credentialLatch struct {
	armed   atomic.Bool
	mu      sync.Mutex
	arrived int
	both    chan struct{}
}

func (l *credentialLatch) wait() error {
	if !l.armed.Load() {
		return nil
	}
	l.mu.Lock()
	l.arrived++
	if l.arrived == 2 {
		close(l.both)
	}
	l.mu.Unlock()
	select {
	case <-l.both:
		return nil
	case <-time.After(overlapLimit):
		return errors.New(noOverlap + ": no second call found the key unmarked")
	}
}

func attemptVariants(d db) []mutant.Mutant {
	broken := func(name, fails, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { attemptSuite(d, atomicAttempts, newRule(t, pattern, run))(t) }}
	}
	split := func(name, fails, stillAtomic, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { attemptSuite(d, []string{stillAtomic}, newRule(t, pattern, run))(t) }}
	}
	hit := func(name, fails, set string) mutant.Mutant {
		return broken(name, fails, onHit, credentialText(d, hitArgs, insertHit+set+returnsWindow))
	}
	closed := func(rows int, open bool) bool { return rows > 0 && !open }
	overwrite := insertHit + `n = excluded.n, reset_at = excluded.reset_at`
	peek := func(name, fails, text string) mutant.Mutant {
		return broken(name, fails, onPeek, credentialText(d, "k now", text))
	}
	sweep := func(name, fails, text string) mutant.Mutant {
		return broken(name, fails, onSweep, credentialText(d, sweepArgs, text))
	}
	const pick = `SELECT k FROM goauth_attempts WHERE reset_at <= :before LIMIT :limit`
	return []mutant.Mutant{
		split("HitSelectsThenWritesFresh", "InterleavedHit/FreshKey", "Sweep", onHit, hitInTwo(d, func(rows int, _ bool) bool { return rows == 0 }, overwrite)),
		split("HitSelectsThenWritesOpen", "InterleavedHit/OpenWindow", "Sweep", onHit,
			hitInTwo(d, func(_ int, open bool) bool { return open }, `UPDATE goauth_attempts SET n = :n, reset_at = :until WHERE k = :k`)),
		split("HitSelectsThenWritesClosed", "InterleavedHit/ClosedWindow", "Sweep", onHit, hitInTwo(d, closed, overwrite)),
		split("HitSelectsThenUpdatesClosed", "InterleavedHit/SweepInside", "Sweep", onHit,
			hitInTwo(d, closed, `UPDATE goauth_attempts SET n = :n, reset_at = :until WHERE k = :k`)),
		hit("HitSlidesTheClose", "CloseNeverMoves", countsHit+`, reset_at = excluded.reset_at`),
		hit("HitTakesALongerWindow", "LaterWindowIsIgnored", countsHit+
			`, reset_at = CASE WHEN excluded.reset_at > goauth_attempts.reset_at THEN excluded.reset_at ELSE goauth_attempts.reset_at END`),
		hit("HitNeverReopens", "HitAtTheCloseReopens", `n = goauth_attempts.n + 1`),
		hit("HitReopensEarly", "HitAtTheCloseReopens", strings.NewReplacer("goauth_attempts.reset_at <=", "goauth_attempts.reset_at - 1 <=").Replace(countsHit+`, `+keepsClose)),
		hit("HitReopensLate", "HitAtTheCloseReopens", strings.NewReplacer("<= :now", "< :now", "<= :again", "< :again").Replace(countsHit+`, `+keepsClose)),
		hit("ReopenKeepsTheClose", "HitAtTheCloseReopens", countsHit),
		hit("ReopenKeepsTheCount", "HitAtTheCloseReopens", `n = goauth_attempts.n + 1, `+keepsClose),
		peek("PeekIgnoresTheClose", "PeekReadsAClosedWindowAsNone", `SELECT n, reset_at FROM goauth_attempts WHERE k = :k`),
		peek("PeekAtTheClose", "PeekReadsAClosedWindowAsNone", `SELECT n, reset_at FROM goauth_attempts WHERE k = :k AND reset_at >= :now`),
		peek("PeekSpends", "PeekSpendsNothing", `UPDATE goauth_attempts SET n = n + 1 WHERE k = :k AND reset_at > :now`+returnsWindow),
		broken("ResetByPattern", "ResetForgetsOneKey", onReset, credentialText(d, "k", `DELETE FROM goauth_attempts WHERE k LIKE :k`)),
		broken("ResetFoldsCase", "KeysCompareAsBytes", onReset, credentialText(d, "k", `DELETE FROM goauth_attempts WHERE lower(k) = lower(:k)`)),
		sweep("SweepIgnoresTheLimit", "SweepHonoursTheLimit", `DELETE FROM goauth_attempts WHERE reset_at <= :before`),
		sweep("SweepLeavesTheBoundary", "SweepTakesOnlyClosedWindows",
			`DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at < :before LIMIT :limit) AND reset_at < :again`),
		sweep("SweepTakesOpenWindows", "SweepTakesOnlyClosedWindows", `DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts LIMIT :limit)`),
		split("SweepSelectsThenDeletes", "InterleavedSweep/ReopenedWindowSurvives", "Hit", onSweep, sweepInTwo(d, pick, `DELETE FROM goauth_attempts WHERE k IN (:keys)`, false)),
		split("SweepReportsWhatItSelected", "InterleavedSweep/TwoCountOnce", "Hit", onSweep,
			sweepInTwo(d, pick, `DELETE FROM goauth_attempts WHERE k IN (:keys) AND reset_at <= :again`, true)),
		broken("SweepDeletesMarks", "MarksOutliveASweep", onSweep, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			if _, err := c.exec(ctx, `DELETE FROM goauth_attempt_marks`); err != nil {
				return answer{}, err
			}
			return credentialNamed(sweepArgs, args).run(ctx, d, c, `DELETE FROM goauth_attempts WHERE k IN (`+pick+`) AND reset_at <= :again`)
		}),
		{Name: "MarkSelectsThenInserts", Fails: "ConcurrentMark_AllSucceed", Suite: func(t *testing.T) {
			latch := &credentialLatch{both: make(chan struct{})}
			mark := newRule(t, onMark, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				named := credentialNamed("k at", args)
				found, err := named.run(ctx, d, c, `SELECT 1 FROM goauth_attempt_marks WHERE k = :k`)
				if err != nil || rowsFound(found) {
					return answer{}, err
				}
				if waitErr := latch.wait(); waitErr != nil {
					return answer{}, waitErr
				}
				return named.run(ctx, d, c, `INSERT INTO goauth_attempt_marks (k, marked_at) VALUES (:k, :at)`)
			})
			// The suite does not run a call inside Mark, so the latch makes two of them meet. A
			// lone Mark would wait for nobody.
			attemptSuiteOpened(d, atomicAttempts, func(subtest string) { latch.armed.Store(subtest == "ConcurrentMark_AllSucceed") }, mark)(t)
		}},
		broken("MarkAgainFails", "MarkedAnswersOverAnyKey", onMark, credentialText(d, "k at", `INSERT INTO goauth_attempt_marks (k, marked_at) VALUES (:k, :at)`)),
		broken("MarkedReadsTheFirstKey", "MarkedAnswersOverAnyKey", onMarked, credentialText(d, "list", `SELECT 1 FROM goauth_attempt_marks WHERE k = :first`)),
		broken("MarkedByPattern", "MarksCompareAsBytes", onMarked, credentialText(d, "list", `SELECT 1 FROM goauth_attempt_marks WHERE k LIKE :first`)),
		broken("UnmarkRemovesTheFirst", "UnmarkRemovesAllAndOnlyThem", onUnmark, credentialText(d, "list", `DELETE FROM goauth_attempt_marks WHERE k = :first`)),
		broken("UnmarkRemovesAll", "UnmarkRemovesAllAndOnlyThem", onUnmark, credentialText(d, "list", `DELETE FROM goauth_attempt_marks`)),
	}
}

// sweepInTwo deletes exactly the keys that its look found: a second statement that looked
// again would be right.
func sweepInTwo(d db, look, remove string, reportsLook bool) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		named := credentialNamed(sweepArgs, args)
		found, err := named.run(ctx, d, c, look)
		if err != nil || !rowsFound(found) {
			return answer{}, err
		}
		for _, row := range found.rows {
			named["keys"] = append(named["keys"], row[0])
		}
		c.w.between()
		removed, err := named.run(ctx, d, c, remove)
		if reportsLook {
			removed.affected = int64(len(found.rows))
		}
		return removed, err
	}
}

const (
	onFill          = `(?s)^INSERT INTO goauth_totp .*DO UPDATE`
	onFillEmpty     = `(?s)^INSERT INTO goauth_totp .*DO NOTHING`
	onPending       = `(?s)^SELECT id, secret.*slot = 1`
	onCurrent       = `(?s)^SELECT id, secret.*slot = 2`
	onCount         = `^UPDATE goauth_totp SET failures = failures`
	onAdvance       = `^UPDATE goauth_totp SET last_step`
	onTakePending   = `^DELETE FROM goauth_totp WHERE subject = \S+ AND slot = 1`
	onReseal        = `^UPDATE goauth_totp SET secret`
	onDeletePending = `^DELETE FROM goauth_totp WHERE subject = \S+ AND state = 1$`
	onDeleteTOTP    = `^DELETE FROM goauth_totp WHERE subject = \S+$`

	fillArgs    = "subject slot id secret state step failures created confirmed expires"
	countArgs   = "max subject id again now"
	advanceArgs = "step subject id again"
	takeArgs    = "subject id now"
	resealArgs  = "sealed subject id old"

	fillInto    = `INSERT INTO goauth_totp (` + totpColumns + `) VALUES (:subject, :slot, :id, :secret, :state, :step, :failures, :created, :confirmed, :expires) `
	fillAll     = `ON CONFLICT (subject, slot) DO UPDATE SET id = excluded.id, secret = excluded.secret, state = excluded.state, last_step = excluded.last_step, `
	fillRest    = `created_at = excluded.created_at, confirmed_at = excluded.confirmed_at, expires_at = excluded.expires_at`
	countSet    = `UPDATE goauth_totp SET failures = failures + 1, state = CASE WHEN state = 2 AND failures + 1 >= :max THEN 3 ELSE state END WHERE `
	countWhere  = `subject = :subject AND id = :id AND state IN (1, 2) AND failures < :again AND (state <> 1 OR expires_at > :now)`
	countReturn = ` RETURNING failures`
	advanceSet  = `UPDATE goauth_totp SET last_step = :step, failures = 0, state = 2 WHERE `
)

func totpVariants(d db) []mutant.Mutant {
	broken := func(name, fails, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { totpSuite(d, atomicTOTP, newRule(t, pattern, run))(t) }}
	}
	split := func(name, fails, method, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
			atomic := slices.DeleteFunc(slices.Clone(atomicTOTP), func(m string) bool { return m == method })
			totpSuite(d, atomic, newRule(t, pattern, run))(t)
		}}
	}
	count := func(name, fails, text string) mutant.Mutant {
		return broken(name, fails, onCount, credentialText(d, countArgs, text+countReturn))
	}
	advance := func(name, fails, text string) mutant.Mutant {
		return broken(name, fails, onAdvance, credentialText(d, advanceArgs, text))
	}
	take := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onTakePending, credentialText(d, takeArgs, `DELETE FROM goauth_totp WHERE `+where+` RETURNING created_at`))
	}
	// Enable and PutPending fill a slot with one statement: slot tells them apart.
	fill := func(name, fails string, slot int64, text string) mutant.Mutant {
		return broken(name, fails, onFill, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			named := credentialNamed(fillArgs, args)
			if named["slot"][0] != slot {
				return named.run(ctx, d, c, fillInto+fillAll+`failures = excluded.failures, `+fillRest)
			}
			return named.run(ctx, d, c, text)
		})
	}
	const (
		theRecord  = `subject = :subject AND id = :id`
		advances   = theRecord + ` AND slot = 2 AND state IN (2, 3) AND last_step < :again`
		pendingRow = `subject = :subject AND slot = 1 AND id = :id AND expires_at > :now`
	)
	replaced := func(text, part, by string) string {
		if !strings.Contains(text, part) {
			panic("nothing to replace: " + part)
		}
		return strings.Replace(text, part, by, 1)
	}
	return []mutant.Mutant{
		split("CountSelectsThenUpdates", "InterleavedCountAttempt/TwoCounts", "CountAttempt", onCount, countInTwo(d, func(failures, _ int64) string {
			return fmt.Sprintf(`UPDATE goauth_totp SET failures = %d, state = CASE WHEN state = 2 AND %d >= :max THEN 3 ELSE state END WHERE `, failures+1, failures+1) + theRecord + countReturn
		})),
		split("CountLastPlaceTwice", "InterleavedCountAttempt/LastPlace", "CountAttempt", onCount, countInTwo(d, func(failures, limit int64) string {
			if failures == limit-1 {
				return `UPDATE goauth_totp SET failures = failures + 1, state = CASE WHEN state = 2 THEN 3 ELSE state END WHERE ` + theRecord + countReturn
			}
			return countSet + countWhere + countReturn
		})),
		split("AdvanceSelectsThenUpdates", "InterleavedAdvanceStep/SameStep", "AdvanceStep", onAdvance,
			credentialPair(d, advanceArgs, `SELECT 1 FROM goauth_totp WHERE `+advances, rowsFound, advanceSet+theRecord+` AND slot = 2`, answerWritten)),
		split("ResealSelectsThenUpdates", "InterleavedReseal/TwoReseals", "Reseal", onReseal,
			credentialPair(d, resealArgs, `SELECT 1 FROM goauth_totp WHERE `+theRecord+` AND secret = :old`, rowsFound, `UPDATE goauth_totp SET secret = :sealed WHERE `+theRecord, answerWritten)),
		count("CountIgnoresMax", "CountsUpToMax", countSet+replaced(countWhere, ` AND failures < :again`, ``)),
		count("CountIgnoresALowerMax", "LoweredMaxCountsNothing", countSet+replaced(countWhere, `failures < :again`, `failures <> :again`)),
		count("CountNeverDisables", "LastPlaceDisables", `UPDATE goauth_totp SET failures = failures + 1 WHERE `+countWhere),
		count("CountDisablesEarly", "LastPlaceDisables", replaced(countSet, `failures + 1 >= :max`, `failures + 2 >= :max`)+countWhere),
		count("CountOnDisabled", "LastPlaceDisables", countSet+replaced(replaced(countWhere, `state IN (1, 2)`, `state IN (1, 2, 3)`), ` AND failures < :again`, ` AND (state = 3 OR failures < :again)`)),
		count("CountDisablesPending", "PendingNeverDisables", replaced(countSet, `state = 2 AND `, ``)+countWhere),
		count("CountIgnoresExpiry", "CountExpiryBoundary", countSet+replaced(countWhere, ` AND (state <> 1 OR expires_at > :now)`, ``)),
		count("CountAtExpiry", "CountExpiryBoundary", countSet+replaced(countWhere, `expires_at > :now`, `expires_at >= :now`)),
		count("CountIgnoresID", "CountNeedsTheID", countSet+replaced(countWhere, ` AND id = :id`, ` AND slot = 2`)),
		count("CountIgnoresSubject", "OtherSubjectUntouched", countSet+replaced(countWhere, `subject = :subject AND `, ``)),
		advance("AdvanceAcceptsTheSameStep", "StepIsAcceptedOnce", advanceSet+replaced(advances, `last_step < :again`, `last_step <= :again`)),
		advance("AdvanceIgnoresID", "StepNeedsTheID", advanceSet+replaced(advances, ` AND id = :id`, ``)),
		advance("AdvanceIgnoresSubject", "OtherSubjectUntouched", advanceSet+replaced(advances, `subject = :subject AND `, ``)),
		advance("AdvanceKeepsFailures", "StepClearsFailures", replaced(advanceSet, `failures = 0, `, ``)+advances),
		advance("AdvanceLeavesDisabled", "StepOnDisabledEnables", replaced(advanceSet, `, state = 2`, ``)+advances),
		advance("AdvanceRefusesDisabled", "StepOnDisabledEnables", advanceSet+replaced(advances, `state IN (2, 3)`, `state = 2`)),
		advance("AdvanceOnPending", "StepOnPendingRefused", replaced(advanceSet, `, state = 2`, ``)+theRecord+` AND last_step < :again`),
		take("EnableIgnoresExpiry", "EnableExpiryBoundary", replaced(pendingRow, ` AND expires_at > :now`, ``)),
		take("EnableAtExpiry", "EnableExpiryBoundary", replaced(pendingRow, `expires_at > :now`, `expires_at >= :now`)),
		take("EnableIgnoresID", "EnableNeedsThePendingID", replaced(pendingRow, ` AND id = :id`, ``)),
		take("EnableIgnoresSubject", "OtherSubjectUntouched", replaced(pendingRow, `subject = :subject AND `, ``)),
		broken("EnableLeavesPending", "EnablePromotes", onTakePending, credentialText(d, takeArgs, `SELECT created_at FROM goauth_totp WHERE `+pendingRow)),
		fill("EnableKeepsTheOldCurrent", "EnableReplacesCurrent", 2, fillInto+`ON CONFLICT (subject, slot) DO NOTHING`),
		broken("ResealIgnoresOld", "ResealNeedsTheOldBytes", onReseal, credentialText(d, resealArgs, `UPDATE goauth_totp SET secret = :sealed WHERE `+theRecord)),
		broken("ResealIgnoresID", "ResealNeedsTheID", onReseal, credentialText(d, resealArgs, `UPDATE goauth_totp SET secret = :sealed WHERE subject = :subject AND secret = :old`)),
		broken("ResealIgnoresSubject", "OtherSubjectUntouched", onReseal, credentialText(d, resealArgs, `UPDATE goauth_totp SET secret = :sealed WHERE id = :id AND secret = :old`)),
		broken("ResealSkipsPending", "ResealKeepsTheRest", onReseal, credentialText(d, resealArgs, `UPDATE goauth_totp SET secret = :sealed WHERE `+theRecord+` AND secret = :old AND slot = 2`)),
		fill("PutPendingKeepsTheFirst", "PutPendingReplacesPending", 1, fillInto+`ON CONFLICT (subject, slot) DO NOTHING`),
		fill("PutPendingKeepsFailures", "PutPendingReplacesPending", 1, fillInto+fillAll+fillRest),
		fill("PutPendingWritesOverCurrent", "PutPendingKeepsCurrent", 1, strings.Replace(fillInto, ":slot", "2", 1)+fillAll+`failures = excluded.failures, `+fillRest),
		broken("PutPendingDeletesCurrent", "PutPendingKeepsCurrent", onFill, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			named := credentialNamed(fillArgs, args)
			if named["slot"][0] == int64(1) {
				if _, err := named.run(ctx, d, c, `DELETE FROM goauth_totp WHERE subject = :subject AND slot = 2`); err != nil {
					return answer{}, err
				}
			}
			return named.run(ctx, d, c, fillInto+fillAll+`failures = excluded.failures, `+fillRest)
		}),
		broken("PendingIgnoresSubject", "OtherSubjectUntouched", onPending, credentialText(d, "subject now", replaced(pendingTOTP, `subject = ? AND slot = 1 AND expires_at > ?`, `slot = 1 AND expires_at > :now`)+` ORDER BY subject = :subject`)),
		broken("CurrentIgnoresSubject", "OtherSubjectUntouched", onCurrent, credentialText(d, "subject", replaced(currentTOTP, `subject = ? AND slot = 2`, `slot = 2`)+` ORDER BY subject = :subject`)),
		broken("CurrentReadsAnySlot", "PutPendingThenPending", onCurrent, credentialText(d, "subject", replaced(currentTOTP, `subject = ? AND slot = 2`, `subject = :subject ORDER BY slot DESC`))),
		broken("PendingIgnoresExpiry", "PendingExpiryBoundary", onPending, credentialText(d, "subject now", replaced(pendingTOTP, `subject = ? AND slot = 1 AND expires_at > ?`, `subject = :subject AND slot = 1`))),
		broken("PendingAtExpiry", "PendingExpiryBoundary", onPending, credentialText(d, "subject now", replaced(pendingTOTP, `subject = ? AND slot = 1 AND expires_at > ?`, `subject = :subject AND slot = 1 AND expires_at >= :now`))),
		broken("ImportOverwrites", "InsertHeld_ErrDuplicate", onFillEmpty, credentialText(d, fillArgs, fillInto+fillAll+`failures = excluded.failures, `+fillRest)),
		broken("DeleteLeavesCurrent", "DeleteRemovesBothSlots", onDeleteTOTP, credentialText(d, "subject", `DELETE FROM goauth_totp WHERE subject = :subject AND slot = 1`)),
		{Name: "DeleteLeavesPending", Fails: "DeleteRemovesBothSlots", Suite: func(t *testing.T) {
			second := newRule(t, onDeleteTOTP, credentialText(d, "subject", `DELETE FROM goauth_totp WHERE subject = :subject AND slot = 2`))
			totpSuite(d, atomicTOTP, newRule(t, onDeletePending, doNothing), second)(t)
		}},
		broken("TOTPDeleteIgnoresSubject", "OtherSubjectUntouched", onDeleteTOTP, credentialText(d, "subject", `DELETE FROM goauth_totp`)),
	}
}

// doNothing answers a write that is not made.
func doNothing(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) {
	return answer{}, nil
}

// countInTwo reads the failures of a record it may count on, and writes what write makes
// of them and of the limit.
func countInTwo(d db, write func(failures, limit int64) string) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		named := credentialNamed(countArgs, args)
		found, err := named.run(ctx, d, c, `SELECT failures FROM goauth_totp WHERE `+countWhere)
		if err != nil || !rowsFound(found) {
			return answer{columns: []string{"failures"}}, err
		}
		c.w.between()
		return named.run(ctx, d, c, write(found.rows[0][0].(int64), named["max"][0].(int64))) //nolint:errcheck // whole numbers
	}
}

const (
	onPutSheet     = `^INSERT INTO goauth_recovery_sheets`
	onDeleteCodes  = `^DELETE FROM goauth_recovery_codes`
	onDeleteSheet  = `^DELETE FROM goauth_recovery_sheets`
	onUseCode      = `^UPDATE goauth_recovery_codes`
	onUnusedCodes  = `^SELECT count`
	onSheetStatus  = `(?s)^SELECT s\.id.*s\.subject = \S+$`
	onSheetByCode  = `(?s)^SELECT s\.id.*EXISTS`
	useCodeArgs    = "at subject list"
	useCodeSet     = `UPDATE goauth_recovery_codes SET used_at = :at WHERE `
	countedCodes   = `(SELECT count(*) FROM goauth_recovery_codes c WHERE c.subject = s.subject AND c.used_at IS NULL)`
	statusFrom     = ` FROM goauth_recovery_sheets s WHERE s.subject = :subject`
	statusSelect   = `SELECT s.id, s.created_at, ` + countedCodes + statusFrom
	matchingCode   = `m.subject = s.subject AND m.used_at IS NULL AND m.digest IN (:list)`
	putSheetValues = `INSERT INTO goauth_recovery_sheets (subject, id, created_at) VALUES (:subject, :id, :created) ON CONFLICT (subject) DO UPDATE SET `
)

func recoveryVariants(d db) []mutant.Mutant {
	broken := func(name, fails, pattern string, run replacement) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { recoverySuite(d, newRule(t, pattern, run))(t) }}
	}
	spend := func(name, fails, where string) mutant.Mutant {
		return broken(name, fails, onUseCode, credentialText(d, useCodeArgs, useCodeSet+where))
	}
	find := func(name, fails, match string) mutant.Mutant {
		return broken(name, fails, onSheetByCode, credentialText(d, "subject list", statusSelect+` AND EXISTS (SELECT 1 FROM goauth_recovery_codes m WHERE `+match+`)`))
	}
	status := func(name, fails, text string) mutant.Mutant {
		return broken(name, fails, onSheetStatus, credentialText(d, "subject", text))
	}
	sheet := func(name, fails, set string) mutant.Mutant {
		return broken(name, fails, onPutSheet, credentialText(d, "subject id created", putSheetValues+set))
	}
	// twice reads the sheet, lets another call run, and counts then.
	twice := func(layout, look string) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			named := credentialNamed(layout, args)
			found, err := named.run(ctx, d, c, look)
			if err != nil || !rowsFound(found) {
				return found, err
			}
			c.w.between()
			left, err := named.run(ctx, d, c, `SELECT count(*) FROM goauth_recovery_codes WHERE subject = :subject AND used_at IS NULL`)
			if err != nil {
				return answer{}, err
			}
			return answer{columns: []string{"id", "created_at", "left"}, rows: [][]driver.Value{append(found.rows[0], left.rows[0][0])}}, nil
		}
	}
	const sheetAlone = `SELECT s.id, s.created_at` + statusFrom
	return []mutant.Mutant{
		spend("SpendIgnoresUse", "CodeSpentOnce", `subject = :subject AND digest IN (:list)`),
		// One code is marked, whichever it is: two would be a fault of the store.
		spend("SpendIgnoresTheDigest", "WrongCodeIsNotFound",
			`subject = :subject AND used_at IS NULL AND digest = (SELECT m.digest FROM goauth_recovery_codes m WHERE m.subject = :subject AND m.used_at IS NULL ORDER BY m.digest LIMIT 1)`),
		spend("SpendIgnoresSubject", "OtherSubjectUntouched", `digest IN (:list) AND used_at IS NULL`),
		spend("SpendFirstDigestOnly", "MatchesAnyDigest", `subject = :subject AND digest IN (:first) AND used_at IS NULL`),
		broken("SpendCountsSpentCodes", "SpendCountsWhatRemains", onUnusedCodes, credentialText(d, "subject", `SELECT count(*) FROM goauth_recovery_codes WHERE subject = :subject`)),
		find("RecoveryFindIgnoresTheDigest", "WrongCodeIsNotFound", `m.subject = s.subject AND m.used_at IS NULL`),
		find("RecoveryFindIgnoresSubject", "OtherSubjectUntouched", `m.used_at IS NULL AND m.digest IN (:list)`),
		find("RecoveryFindFirstDigestOnly", "MatchesAnyDigest", strings.Replace(matchingCode, ":list", ":first", 1)),
		find("RecoveryFindIgnoresUse", "FindIgnoresSpentCodes", `m.subject = s.subject AND m.digest IN (:list)`),
		broken("RecoveryFindSpends", "FindSpendsNothing", onSheetByCode, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			named := credentialNamed("subject list", args)
			found, err := named.run(ctx, d, c, statusSelect+` AND EXISTS (SELECT 1 FROM goauth_recovery_codes m WHERE `+matchingCode+`)`)
			if err != nil {
				return answer{}, err
			}
			_, err = named.run(ctx, d, c, `UPDATE goauth_recovery_codes SET used_at = 1 WHERE subject = :subject AND digest IN (:list)`)
			return found, err
		}),
		broken("RecoveryFindReadsTwice", "FindWithReplaceInside", onSheetByCode,
			twice("subject list", sheetAlone+` AND EXISTS (SELECT 1 FROM goauth_recovery_codes m WHERE `+matchingCode+`)`)),
		status("StatusIgnoresSubject", "OtherSubjectUntouched", `SELECT s.id, s.created_at, (SELECT count(*) FROM goauth_recovery_codes c WHERE c.used_at IS NULL)`+statusFrom),
		status("StatusCountsSpentCodes", "SpendCountsWhatRemains", `SELECT s.id, s.created_at, (SELECT count(*) FROM goauth_recovery_codes c WHERE c.subject = s.subject)`+statusFrom),
		status("StatusHidesASpentSheet", "LastCodeKeepsTheSheet", statusSelect+` AND EXISTS (SELECT 1 FROM goauth_recovery_codes m WHERE m.subject = s.subject AND m.used_at IS NULL)`),
		broken("StatusReadsTwice", "StatusWithReplaceInside", onSheetStatus, twice("subject", sheetAlone)),
		{Name: "ReplaceKeepsOldCodes", Fails: "ReplaceDropsTheOldCodes", Suite: func(t *testing.T) { recoverySuite(d, newRule(t, onDeleteCodes, doNothing))(t) }},
		sheet("ReplaceKeepsTheOldID", "ReplaceDropsTheOldCodes", `created_at = excluded.created_at`),
		sheet("ReplaceKeepsTheOldCreatedAt", "ReplaceDropsTheOldCodes", `id = excluded.id`),
		broken("ReplaceSheetIgnoresSubject", "OtherSubjectUntouched", onDeleteCodes, credentialText(d, "subject", `DELETE FROM goauth_recovery_codes`)),
		broken("RecoveryDeleteIgnoresSubject", "OtherSubjectUntouched", onDeleteSheet, credentialText(d, "subject", `DELETE FROM goauth_recovery_sheets`)),
		{Name: "DeleteLeavesTheSheet", Fails: "DeleteLeavesNothing", Suite: func(t *testing.T) { recoverySuite(d, newRule(t, onDeleteSheet, doNothing))(t) }},
		{Name: "DeleteLeavesTheCodes", Fails: "Rows", Suite: func(t *testing.T) {
			t.Run("Rows", func(t *testing.T) { //nolint:paralleltest // alone in its process
				deleteLeavesNoRow(t, d, newRule(t, onDeleteCodes, doNothing))
			})
		}},
	}
}

const (
	onWriteEncoded = `encoded_version = encoded_version \+ 1`
	onSwapEncoded  = `^UPDATE app_subjects SET encoded = \S+ WHERE id = \S+ AND encoded =`
	writeArgs      = "encoded id version"
	swapArgs       = "encoded id old"
)

func passwordVariants(d db) []mutant.Mutant {
	broken := func(name, fails, pattern, layout, text string) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
			passwordSuite(d, atomicEncoded, newRule(t, pattern, credentialText(d, layout, text)))(t)
		}}
	}
	split := func(name, fails, stillAtomic, pattern, layout, look, write string) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
			passwordSuite(d, []string{stillAtomic}, newRule(t, pattern, credentialPair(d, layout, look, rowsFound, write, answerWritten)))(t)
		}}
	}
	const (
		writes = `UPDATE app_subjects SET encoded = :encoded, encoded_version = encoded_version + 1 WHERE `
		swaps  = `UPDATE app_subjects SET encoded = :encoded WHERE `
	)
	return []mutant.Mutant{
		split("WriteSelectsThenUpdates", "InterleavedWrite/OneWinner", "Swap", onWriteEncoded, writeArgs, `SELECT 1 FROM app_subjects WHERE id = :id AND encoded_version = :version`, writes+`id = :id`),
		split("SwapSelectsThenUpdates", "InterleavedSwap/OneWinner", "Write", onSwapEncoded, swapArgs, `SELECT 1 FROM app_subjects WHERE id = :id AND encoded = :old`, swaps+`id = :id`),
		broken("SwapIgnoresOld", "SwapOfAnotherStringChangesNothing", onSwapEncoded, swapArgs, swaps+`id = :id`),
		broken("SwapRaisesTheVersion", "SwapKeepsTheVersion", onSwapEncoded, swapArgs, writes+`id = :id AND encoded = :old`),
		broken("SwapIgnoresSubject", "SubjectsAreApart", onSwapEncoded, swapArgs, swaps+`encoded = :old`),
		broken("WriteRestartsTheVersion", "RemovalNeverRestartsTheVersion", onWriteEncoded, writeArgs,
			`UPDATE app_subjects SET encoded = :encoded, encoded_version = CASE WHEN encoded IS NULL THEN 1 ELSE encoded_version + 1 END WHERE id = :id AND encoded_version = :version`),
		broken("WriteIgnoresTheVersion", "WriteAtAnotherVersionChangesNothing", onWriteEncoded, writeArgs, writes+`id = :id`),
		broken("WriteIgnoresSubject", "SubjectsAreApart", onWriteEncoded, writeArgs, writes+`encoded_version = :version`),
	}
}

func credentialVariants(d db) []mutant.Mutant {
	return slices.Concat(tokenVariants(d), attemptVariants(d), totpVariants(d), recoveryVariants(d), passwordVariants(d))
}

// locklessToken takes the lock out of the calls that a unit makes, and of no other.
type locklessToken struct {
	*sqlstore.TokenStore
	off *atomic.Bool
}

func (s locklessToken) without() func() {
	s.off.Store(true)
	return func() { s.off.Store(false) }
}

func (s locklessToken) Insert(ctx context.Context, r token.Record, now time.Time) error {
	defer s.without()()
	return s.TokenStore.Insert(ctx, r, now)
}

func (s locklessToken) Replace(ctx context.Context, r token.Record, now time.Time) error {
	defer s.without()()
	return s.TokenStore.Replace(ctx, r, now)
}

func (s locklessToken) Consume(ctx context.Context, p token.Purpose, digests []keyring.Digest, now time.Time) (token.Record, error) {
	defer s.without()()
	return s.TokenStore.Consume(ctx, p, digests, now)
}

func (s locklessToken) Invalidate(ctx context.Context, p token.Purpose, subject string, now time.Time) (int, error) {
	defer s.without()()
	return s.TokenStore.Invalidate(ctx, p, subject, now)
}

func (s locklessToken) Import(ctx context.Context, r token.Record, digests []keyring.Digest, now time.Time) error {
	defer s.without()()
	return s.TokenStore.Import(ctx, r, digests, now)
}

// racedCredentialVariants are hidden by SQLite, with its one writer at a time.
func racedCredentialVariants() []mutant.Mutant {
	d := onPostgres
	raced := func(name, fails string, body func(t *testing.T)) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) { t.Run(fails, body) }} //nolint:paralleltest // alone in its process
	}
	var variants []mutant.Mutant
	for _, m := range credentialUnits() {
		store, name, _ := strings.Cut(m.name, ".")
		variants = append(variants, raced(strings.TrimSuffix(store, "Store")+name+"WithoutTheSubjectLock", "Waits", func(t *testing.T) {
			waitsForTheSubject(t, m, newRule(t, onLock, noLock))
		}))
		if store != "TokenStore" {
			continue
		}
		variants = append(variants, mutant.Mutant{Name: "Token" + name + "UnitWithoutTheLock", Fails: "UnitHoldsTheSubjectLock/" + name, Suite: func(t *testing.T) {
			var off atomic.Bool
			lock := newRule(t, onLock, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				switch {
				case off.Load():
					return noLock(ctx, c, args)
				case len(args) == 1:
					return c.answer(ctx, d.marks(lockSubject), args, 0)
				}
				return credentialNamed("list purpose", args).run(ctx, d, c, lockOwnersOfList)
			})
			tokenSuiteBound(d, func(s *sqlstore.TokenStore) token.Store { return locklessToken{s, &off} }, lock)(t)
		}})
	}
	removal := func(name, fails string, race credentialRace, ofFirst bool) mutant.Mutant {
		return raced(name, fails, func(t *testing.T) {
			rules := []*rule{newRule(t, onLock, noLock)}
			race.missed = true
			if ofFirst {
				race.firstRules = rules
			} else {
				race.secondRules = rules
			}
			race.run(t, d)
		})
	}
	// The form that SQLite runs. On PostgreSQL it waits for each row in the order of its plan.
	plainSweep := func(t *testing.T) *rule {
		return newRule(t, onSweep, credentialText(d, sweepArgs, `DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at <= :before LIMIT :limit) AND reset_at <= :again`))
	}
	totps, sheets := totpRemovalRaces(), credentialRace{first: replaceSheet, second: deleteSheets, hold: credentialHoldBeforeCommit, left: nothingLeft}
	return append(variants,
		removal("PutPendingOutlivesARemoval", "PutPending_Delete", totps["PutPending_Delete"], true),
		removal("ImportedOutlivesARemoval", "Insert_Delete", totps["Insert_Delete"], true),
		removal("SheetOutlivesARemoval", "BeforeCommit", sheets, true),
		removal("RemovalMissesAPending", "PutPending_Delete", totps["PutPending_Delete"], false),
		removal("RemovalMissesASheet", "BeforeCommit", sheets, false),
		raced("TOTPDeleteInOneStatement", "RemoveDuringEnable", func(t *testing.T) {
			removeDuringEnable(t, d, false, func() []*rule { return []*rule{newRule(t, onLock, noLock)} }, newRule(t, onDeletePending, doNothing))
		}),
		raced("ReplaceDeletesTheCodesFirst", "SecondReplace", func(t *testing.T) {
			var sheets sync.Map // from a connection to the arguments of the sheet it has not written yet
			codesFirst := newRule(t, onPutSheet, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				sheets.Store(c.number, slices.Clone(args))
				return c.answer(ctx, d.marks(deleteCodes), args, 0)
			})
			sheetNext := newRule(t, onDeleteCodes, func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue) (answer, error) {
				args, _ := sheets.Load(c.number)
				return c.answer(ctx, d.marks(putSheet), args.([]driver.NamedValue), 0, 1, 2) //nolint:errcheck // stored above
			})
			secondReplace(t, newRule(t, onLock, noLock), codesFirst, sheetNext)
		}),
		raced("SpendTakesTheLockLate", "SpendBesideReplace", func(t *testing.T) {
			var taken atomic.Bool
			spendBesideOthers(t, spendCompetitors["Replace"], newRule(t, onLock, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				if taken.CompareAndSwap(false, true) {
					return noLock(ctx, c, args)
				}
				return c.answer(ctx, d.marks(lockSubject), args, 0)
			}))
		}),
		// With the lock in place the last condition of the sweep changes nothing that can be
		// seen, so this one leaves out both.
		raced("SweepNeitherLocksNorLooksAgain", "ReopenedWindowSurvives", func(t *testing.T) {
			sweepBesideAHit(t, newRule(t, onSweep, credentialText(d, sweepArgs, `DELETE FROM goauth_attempts WHERE k IN (SELECT k FROM goauth_attempts WHERE reset_at <= :before LIMIT :limit)`)))
		}),
		raced("SweepWaitsForRows", "PassesOverAHeldWindow", func(t *testing.T) { sweepPassesOver(t, sweepInOrder(t)) }),
		raced("SweepHoldsAndWaits", "TwoResets", func(t *testing.T) { sweepBesideTwo(t, resetCounter, sweepInOrder(t)) }),
		raced("SweepAsOnSQLiteBesideTwoCounts", "TwoCounts", func(t *testing.T) { sweepBesideTwo(t, countAgain, plainSweep(t)) }),
		raced("SweepAsOnSQLiteInTwoOrders", "TwoOrders", func(t *testing.T) {
			sweepsInTwoOrders(t, func() []*rule { return []*rule{plainSweep(t)} })
		}),
		raced("ConsumeSelectsThenUpdatesWithoutTheLock", "ConsumeWaits", func(t *testing.T) {
			update := credentialPair(d, consumeArgs, findSelect+`digest IN (:list) AND purpose = :purpose AND used_at IS NULL AND expires_at > :until`, rowsFound,
				consumeSet+`digest IN (:list) AND purpose = :purpose`, answerFound)
			consumeWaits(t, d, true, newRule(t, onLock, noLock), newRule(t, onConsume, update))
		}),
	)
}

// Every rule of every statement has a variant that leaves it out, and the suites must
// catch each on both databases.
func TestVariants_CredentialsOnSQLite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, credentialVariants(onSQLite)...)
}

func TestVariants_CredentialsOnPostgres(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	onPostgresOnly(t, credentialVariants(onPostgres))
}

func TestVariants_CredentialsRaced(t *testing.T) { //nolint:paralleltest // see above
	onPostgresOnly(t, racedCredentialVariants())
}
