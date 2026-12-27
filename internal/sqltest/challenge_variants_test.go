package sqltest

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// every is the statement with each occurrence of a part replaced.
func (s stated) every(part, by string) stated {
	if !strings.Contains(string(s), part) {
		panic(fmt.Sprintf("%q does not stand in %s", part, s))
	}
	return stated(strings.ReplaceAll(string(s), part, by))
}

// custom runs a function in place of the statement. run gives it another text with the
// arguments of the shipped one.
func (s stated) custom(broken func(ctx context.Context, c *wrappedConn, args []driver.NamedValue, run func(text stated) (answer, error)) (answer, error)) breakage {
	return breakage{of: s, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			return broken(ctx, c, args, func(text stated) (answer, error) { return text.run(ctx, d, c, s, args) })
		}
	}}
}

// behind runs the shipped statement and then another one. The answer is that of the
// shipped one.
func (s stated) behind(more stated) breakage {
	return s.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		a, err := run(s)
		if err == nil {
			_, err = run(more)
		}
		return a, err
	})
}

// refuses answers that no row was written when an argument is what no names.
func (s stated) refuses(argument string, no func(v driver.Value) bool) breakage {
	at := slices.Index(s.arguments(), argument)
	return s.custom(func(_ context.Context, _ *wrappedConn, args []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		if no(args[at].Value) {
			return answer{}, nil
		}
		return run(s)
	})
}

// clearsMore leaves out a part of a condition, and says that one row went at most: the
// store takes a second one for a fault.
func (s stated) clearsMore(part string) breakage {
	return s.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		a, err := run(s.with(part, ""))
		a.affected = min(a.affected, 1)
		return a, err
	})
}

type duringKey struct{}

// during is a breakage of the calls of one method alone. The wrapper of the store names
// the method in the context.
func during(method string, b breakage) breakage {
	whole := b.run
	b.run = func(d db) replacement {
		broken := whole(d)
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			if ctx.Value(duringKey{}) != method {
				return b.of.run(ctx, d, c, b.of, args)
			}
			return broken(ctx, c, args)
		}
	}
	return b
}

const (
	slotOf        = `subject = :subject AND class = :class AND session = :session`
	openSlotIndex = `goauth_challenges_open`
	dropSlotIndex = `DROP INDEX ` + openSlotIndex
)

// upTo is the statement before a part of it.
func (s stated) upTo(part string) stated {
	head, _, found := strings.Cut(string(s), part)
	if !found {
		panic(fmt.Sprintf("%q does not stand in %s", part, s))
	}
	return stated(head)
}

// plainCreate is the insert without a word about who holds the slot.
var plainCreate = putChallenge.upTo(" ON CONFLICT")

// createInTwo stores a challenge in place of the one in its slot where no index keeps the
// slot to one: right for one caller.
var createInTwo = putChallenge.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
	if _, err := run(`DELETE FROM goauth_challenges WHERE ` + slotOf); err != nil {
		return answer{}, err
	}
	return run(plainCreate)
})

const onChallengeFind = `^SELECT id, token, .*FROM goauth_challenges\s+WHERE token IN`

// findBy runs a Find with another condition. where is given the marks of the digests, and
// that of now for each use of it.
func findBy(where func(d db, marks string) string, uses func(digests []int, now int) []int, more ...stated) breakage {
	return breakage{pattern: onChallengeFind, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			digests := make([]int, len(args)-1)
			for i := range digests {
				digests[i] = i
			}
			marks := strings.TrimSuffix(strings.Repeat("?, ", len(digests)), ", ")
			a, err := c.answer(ctx, d.marks(`SELECT `+challengeColumns+` FROM goauth_challenges WHERE `+where(d, marks)), args, uses(digests, len(args)-1)...)
			for _, text := range more {
				if err == nil {
					_, err = c.answer(ctx, d.marks(text.asked()), args, digests[0])
				}
			}
			return a, err
		}
	}}
}

// blobArgument is one mark for bytes, in a place where nothing else says so.
func blobArgument(d db) string {
	return `CAST(? AS ` + map[bool]string{true: `BYTEA`, false: `BLOB`}[d.dialect == sqlstore.Postgres] + `)`
}

// foldedBytes and paddedBytes compare digests as a column of text does.
func foldedBytes(d db, a, b string) string {
	if d.dialect == sqlstore.Postgres {
		return `lower(encode(` + a + `, 'escape')) = lower(encode(` + b + `, 'escape'))`
	}
	return `lower(CAST(` + a + ` AS TEXT)) = lower(CAST(` + b + ` AS TEXT))`
}

func paddedBytes(d db, a, b string) string {
	hex := func(v string) string {
		if d.dialect == sqlstore.Postgres {
			return `encode(` + v + `, 'hex')`
		}
		return `hex(` + v + `)`
	}
	return `rtrim(` + hex(a) + `, '02') = rtrim(` + hex(b) + `, '02')`
}

// createClearing removes also what other names, which the slot of the new one is not.
func createClearing(other func(d db) string) breakage {
	return breakage{of: putChallenge, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			if _, err := stated(`DELETE FROM goauth_challenges WHERE `+other(d)).run(ctx, d, c, putChallenge, args); err != nil {
				return answer{}, err
			}
			return putChallenge.run(ctx, d, c, putChallenge, args)
		}
	}}
}

// sumOfAttempts holds the cap against the attempts on the open challenges of a subject.
// The counter is written, and nothing reads it. pauses lets somebody come between.
func sumOfAttempts(pauses bool) []breakage {
	var sum remembered
	uncapped := takeOne.with(" OR goauth_challenge_counters.used < :limit", " OR goauth_challenge_counters.used >= 0")
	return []breakage{
		spendAttempt.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			found, err := run(`SELECT CAST(coalesce(sum(o.attempts), 0) AS BIGINT) FROM goauth_challenges o JOIN goauth_challenges t ON t.subject = o.subject AND t.class = o.class WHERE t.id = :id`)
			if err != nil {
				return answer{}, err
			}
			if pauses {
				comeBetween(ctx, c)
			}
			sum.keep(found)
			return run(spendAttempt)
		}),
		takeOne.custom(func(ctx context.Context, _ *wrappedConn, args []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			if ctx.Value(duringKey{}) != "Spend" {
				return run(takeOne)
			}
			full := false
			if err := sum.each(func(row []driver.Value) error {
				full = row[0].(int64) >= args[len(args)-1].Value.(int64) //nolint:errcheck // the sum and the limit are integers
				return nil
			}); err != nil {
				return answer{}, err
			}
			if full {
				return answer{columns: []string{"window_ends"}}, nil
			}
			return run(uncapped)
		}),
	}
}

func challengeText(name, fails string, breaks ...breakage) variant {
	v := text(name, fails, breaks...)
	v.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{ChallengeStore: s, p: p}
	}
	return v
}

// challengeTexts are the rules of the statements, each left out once.
func challengeTexts() []variant {
	const closed = "goauth_challenge_counters.window_ends <= "
	find := func(name, fails string, where func(d db, marks string) string, uses func(digests []int, now int) []int, more ...stated) variant {
		return challengeText(name, fails, findBy(where, uses, more...))
	}
	digestsAndNow := func(digests []int, now int) []int { return append(digests, now) }
	digestsOnly := func(digests []int, _ int) []int { return digests }
	// A test of the key ends before anything is given back, so that statement stays whole.
	keyed := func(name, fails string, change func(s stated) stated) variant {
		return challengeText(name, fails, takeOne.says(change(takeOne)), fullCounter.says(change(fullCounter)))
	}
	clearing := func(name, fails, other string) variant {
		return challengeText(name, fails, createClearing(func(db) string { return other }))
	}
	shifted := takeOne.with(closed+":now", "("+closed+":now OR goauth_challenge_counters.window_ends > :ends)").
		with(closed+":at", "("+closed+":at OR goauth_challenge_counters.window_ends > :ends)").
		with(closed+":closed", closed+":closed OR goauth_challenge_counters.window_ends > :ends")
	list := make([]variant, 0, 128)
	list = append(list,
		challengeText("CapIsASumOverChallenges", "SecondChallengeKeepsTheCount", sumOfAttempts(false)...),
		challengeText("SpendTakesNoAttempt", "SpendTakesFromEverything", spendAttempt.says(spendAttempt.with("attempts = attempts + 1", "attempts = attempts").with("facts, attempts,", "facts, attempts + 1,"))),
		challengeText("SpendIgnoresDigest", "SpendRefusedChangesNothing", spendAttempt.without(" AND token = :token")),
		challengeText("SpendIgnoresID", "SpendRefusedChangesNothing", spendAttempt.without("id = :id AND ")),
		challengeText("SpendAllowsOneMore", "SpendExhausted", spendAttempt.instead("attempts < :limit", "attempts <= :limit")),
		challengeText("SpendAcceptsExpired", "ExpiryBoundary", spendAttempt.without(" AND expires_at > :now")),
		challengeText("SpendExpiryInclusive", "ExpiryBoundary", spendAttempt.instead("expires_at > :now", "expires_at >= :now")),

		challengeText("ChargeAllowsOneMore", "ChargeLimitBoundary", takeOne.instead("used < :limit", "used <= :limit")),
		challengeText("WindowInclusive", "WindowBoundary", takeOne.says(takeOne.every(closed, "goauth_challenge_counters.window_ends < ")), fullCounter.instead("window_ends > :now", "window_ends >= :now")),
		challengeText("WindowExtended", "WindowBoundary", takeOne.instead("ELSE goauth_challenge_counters.window_ends END", "ELSE excluded.window_ends END")),
		challengeText("WindowKeepsItsCount", "WindowBoundary", takeOne.instead("THEN 1 ELSE", "THEN goauth_challenge_counters.used + 1 ELSE")),
		challengeText("EarlierNowOpensAWindow", "EarlierNowCountsInTheOpenWindow", takeOne.says(shifted)),
		keyed("CounterIgnoresClass", "CountersAreSeparate", func(s stated) stated { return s.every(":class", "1") }),
		keyed("CounterIgnoresSession", "CountersAreSeparate", func(s stated) stated { return s.every(":session", "''") }),
		keyed("CounterIgnoresSubject", "CountersAreSeparate", func(s stated) stated { return s.every(":subject", "'everybody'") }),
		keyed("CountersFoldSessions", "SessionsCompareAsBytes", func(s stated) stated { return s.every(":session", "lower(:session)") }),
		keyed("CountersFoldSubjects", "SubjectsCompareAsBytes", func(s stated) stated { return s.every(":subject", "lower(:subject)") }),
		keyed("CountersTrimSubjects", "SubjectsCompareAsBytes", func(s stated) stated { return s.every(":subject", "trim(:subject)") }),

		clearing("CreateIgnoresClass", "CreateKeepsOtherSlots", `subject = :subject`),
		clearing("CreateIgnoresSession", "CreateKeepsOtherSlots", `subject = :subject AND class = :class`),
		clearing("CreateIgnoresSubject", "CreateKeepsOtherSlots", `class = :class AND session = :session`),
		clearing("SessionsFoldCase", "SessionsCompareAsBytes", `subject = :subject AND class = :class AND lower(session) = lower(:session)`),
		clearing("SessionsTrimmed", "SessionsCompareAsBytes", `subject = :subject AND class = :class AND trim(session) = trim(:session)`),
		clearing("SubjectsFoldCase", "SubjectsCompareAsBytes", `class = :class AND session = :session AND lower(subject) = lower(:subject)`),
		clearing("SubjectsTrimmed", "SubjectsCompareAsBytes", `class = :class AND session = :session AND trim(subject) = trim(:subject)`),
		challengeText("DigestsFoldCase", "DigestsCompareAsBytes", createClearing(func(d db) string { return foldedBytes(d, "token", ":token") })),
		challengeText("DigestsPadded", "DigestsCompareAsBytes", createClearing(func(d db) string { return paddedBytes(d, "token", ":token") })),
		challengeText("CreateKeepsTheCount", "CreateReplacesTheSlot", putChallenge.without("attempts = excluded.attempts, ")),

		find("FindExpiredHidesLive", "FindMatchesAnyDigest", func(_ db, marks string) string {
			return `token IN (` + marks + `) AND expires_at > ? AND NOT EXISTS (SELECT 1 FROM goauth_challenges e WHERE e.token IN (` + marks + `) AND e.expires_at <= ?)`
		}, func(digests []int, now int) []int { return slices.Concat(digests, []int{now}, digests, []int{now}) }),
		find("FindMatchesByPrefix", "FindRefusals", func(d db, _ string) string {
			return `length(` + blobArgument(d) + `) > 0 AND substr(token, 1, length(` + blobArgument(d) + `)) = ` + blobArgument(d) + ` AND expires_at > ?`
		}, func(_ []int, now int) []int { return []int{0, 0, 0, now} }),
		find("FindMatchesALongerDigest", "FindRefusals", func(d db, _ string) string {
			return `substr(` + blobArgument(d) + `, 1, length(token)) = token AND expires_at > ?`
		}, func(_ []int, now int) []int { return []int{0, now} }),
		find("FindCounts", "FindWritesNothing", func(_ db, marks string) string { return `token IN (` + marks + `) AND expires_at > ?` }, digestsAndNow,
			`UPDATE goauth_challenges SET attempts = attempts + 1 WHERE token = :first`),
		find("FindReturnsExpired", "ExpiryBoundary", func(_ db, marks string) string { return `token IN (` + marks + `)` }, digestsOnly),
		find("ExpiryInclusive", "ExpiryBoundary", func(_ db, marks string) string { return `token IN (` + marks + `) AND expires_at >= ?` }, digestsAndNow),

		challengeText("RefundTakesNothingBack", "RefundGivesBack", giveOne.skipped(0)),
		challengeText("RefundIgnoresWindow", "RefundOnlyItsWindow", during("Refund", giveOne.without(" AND window_ends = :ends"))),
		challengeText("RefundBelowZero", "RefundNeverBelowZero", during("Refund", giveOne.without(" AND used > 0"))),
		challengeText("AdvanceRefundIgnoresWindow", "CarriedRefundOnlyItsWindow", during("Advance", giveOne.without(" AND window_ends = :ends"))),
		challengeText("AdvanceRefundBelowZero", "CarriedRefundNeverBelowZero", during("Advance", giveOne.without(" AND used > 0"))),
		challengeText("ConsumeRefundIgnoresWindow", "CarriedRefundOnlyItsWindow", during("Consume", giveOne.without(" AND window_ends = :ends"))),
		challengeText("ConsumeRefundBelowZero", "CarriedRefundNeverBelowZero", during("Consume", giveOne.without(" AND used > 0"))),

		challengeText("AdvanceKeepsNext", "AdvanceWritesTheWholeStep", step.without("token = :next, ")),
		challengeText("AdvanceKeepsTheClass", "AdvanceWritesTheWholeStep", step.without("class = :class, ")),
		challengeText("AdvanceKeepsStage", "AdvanceWritesTheWholeStep", step.without("stage = :stage, ")),
		challengeText("AdvanceKeepsMethods", "AdvanceWritesTheWholeStep", step.without("methods = :methods, ")),
		challengeText("AdvanceKeepsProofs", "AdvanceWritesTheWholeStep", step.without("proofs = :proofs, ")),
		challengeText("AdvanceKeepsTheFacts", "AdvanceWritesTheWholeStep", step.without("facts = :facts, ")),
		challengeText("AdvanceKeepsExpiresAt", "AdvanceWritesTheWholeStep", step.without("expires_at = :expires_at, ")),
		challengeText("AdvanceMovesTheHardLimit", "AdvanceWritesTheWholeStep", step.instead("expires_at = :expires_at, ", "expires_at = :expires_at, hard_expires_at = :expires_at, ")),
		challengeText("AdvanceKeepsOverEmptyStage", "AdvanceWritesEmptyValues", step.instead("stage = :stage,", "stage = CASE WHEN :stage = '' THEN stage ELSE :stage END,")),
		challengeText("AdvanceKeepsOverEmptyMethods", "AdvanceWritesEmptyValues", step.instead("methods = :methods,", "methods = CASE WHEN :methods = '[]' THEN methods ELSE :methods END,")),
		challengeText("AdvanceKeepsOverEmptyProofs", "AdvanceWritesEmptyValues", step.instead("proofs = :proofs,", "proofs = CASE WHEN :proofs = '[]' THEN proofs ELSE :proofs END,")),
		challengeText("AdvanceKeepsOverEmptyFacts", "AdvanceWritesEmptyValues", step.instead("facts = :facts,", "facts = coalesce(:facts, facts),")),
		challengeText("AdvanceIgnoresDigest", "AdvanceRefusals", step.without(" AND token = :token")),
		challengeText("AdvanceAcceptsExpired", "ExpiryBoundary", step.without(" AND expires_at > :now")),
		challengeText("AdvanceExpiryInclusive", "ExpiryBoundary", step.instead(" AND expires_at > :now", " AND expires_at >= :now")),
		challengeText("AdvancePassesTheHardLimit", "AdvanceHardLimitBoundary", step.without(" AND hard_expires_at >= :limit")),
		challengeText("AdvanceStopsBeforeTheHardLimit", "AdvanceHardLimitBoundary", step.instead("hard_expires_at >= :limit", "hard_expires_at > :limit")),
		challengeText("AdvanceOfAnotherSubjectApplies", "AdvanceOfAnotherSubjectRefused", step.without(" AND subject = :subject")),
		challengeText("AdvanceOfAnotherSessionApplies", "AdvanceOfAnotherSessionRefused", step.without(" AND session = :session")),
		mismatched("AdvanceMismatchDeletesTheNamedSlot", "AdvanceOfAnotherSubjectRefused", func(b *brokenChallenges, a *challenge.Advance) {
			b.exec(`DELETE FROM goauth_challenges WHERE subject = ? AND class = ? AND session = ?`, a.Subject, int(a.Class), a.Session)
		}),
		mismatched("AdvanceMismatchRefunds", "AdvanceOfAnotherSessionRefused", func(b *brokenChallenges, a *challenge.Advance) {
			b.right("a refund", b.ChallengeStore.Refund(context.Background(), a.Refund, longAgo))
		}),
		challengeText("AdvanceDeletesEverySession", "AdvanceReplacesTheNewSlot", clearSlot.clearsMore(" AND session = :session")),
		challengeText("AdvanceDeletesEverySubject", "AdvanceReplacesTheNewSlot", clearSlot.clearsMore("subject = :subject AND ")),

		challengeText("ConsumeNeverDeletes", "ConsumeOnce", endChallenge.instead("DELETE FROM goauth_challenges", "UPDATE goauth_challenges SET stage = stage")),
		challengeText("ConsumeIgnoresDigest", "ConsumeRefusals", endChallenge.without(" AND token = :token")),
		challengeText("ConsumeAcceptsExpired", "ExpiryBoundary", endChallenge.without(" AND expires_at > :now")),
		challengeText("ConsumeExpiryInclusive", "ExpiryBoundary", endChallenge.instead("expires_at > :now", "expires_at >= :now")),
		challengeText("DiscardSparesRecovery", "DiscardEndsEveryClass", discardAll.instead(":subject", ":subject AND class <> 4")),
		challengeText("DiscardSparesStepUp", "DiscardEndsEveryClass", discardAll.instead(":subject", ":subject AND session = ''")),
		challengeText("DiscardClearsCounters", "DiscardKeepsOthers", discardAll.behind(`DELETE FROM goauth_challenge_counters WHERE subject = :subject`)),
		challengeText("DiscardIgnoresSubject", "DiscardKeepsOthers", discardAll.without(" WHERE subject = :subject")),
		challengeText("DiscardFoldsSubjects", "SubjectsCompareAsBytes", discardAll.instead(folded("subject", ":subject"))),
	)
	// The stores that forget one column of the challenge they replace.
	for field, column := range map[string]string{
		"ID": "id", "Token": "token", "Action": "action", "Stage": "stage", "Methods": "methods", "Proofs": "proofs", "Since": "since", "Facts": "facts",
		"Attempts": "attempts", "CreatedAt": "created_at", "ExpiresAt": "expires_at", "HardExpiresAt": "hard_expires_at",
	} {
		assignment := " " + column + " = excluded." + column + ","
		if column == "hard_expires_at" { // the last one
			assignment = ", " + column + " = excluded." + column
		}
		list = append(list, challengeText("CreateKeeps"+field, "CreateReplacesEveryColumn", putChallenge.without(assignment)))
	}
	for field, column := range map[string]string{"Stage": "stage", "Since": "since", "Methods": "methods", "Proofs": "proofs", "Facts": "facts"} {
		empty := map[string]string{"Methods": " = '[]'", "Proofs": " = '[]'", "Facts": " IS NULL"}[field]
		if empty == "" {
			empty = " = ''"
		}
		list = append(list, challengeText("CreateKeepsOverEmpty"+field, "CreateReplacesEveryColumn", putChallenge.instead(" "+column+" = excluded."+column+",",
			" "+column+" = CASE WHEN excluded."+column+empty+" THEN goauth_challenges."+column+" ELSE excluded."+column+" END,")))
	}
	return list
}

// mismatched does something after an Advance that names another subject or session than
// the challenge has, whatever that was answered.
func mismatched(name, fails string, more func(b *brokenChallenges, a *challenge.Advance)) variant {
	v := challengeText(name, fails)
	v.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{ChallengeStore: s, p: p, stepped: func(b *brokenChallenges, a *challenge.Advance, before *challenge.Record, _ bool) {
			if a.Subject != before.Subject || a.Session != before.Session {
				more(b, a)
			}
		}}
	}
	return v
}

// challengeSeamed and challengeMet are seamed and met for the challenge suite.
func challengeSeamed(name, fails, method string, breaks ...breakage) variant {
	v := challengeText(name, fails, breaks...)
	v.method, v.loose, v.inside = method, true, true
	return v
}

func challengeMet(name, fails, wrong, rival string, breaks ...breakage) variant {
	v := challengeText(name, fails, breaks...)
	v.wrong, v.rival, v.loose = wrong, rival, true
	return v
}

// chargeInSteps reads a counter, lets somebody come between, and writes what follows from
// what it read: the count plus one, or, when it adds, one more than there is by then. when
// says for which counters it does so.
func chargeInSteps(adds bool, when func(known, open bool, args []driver.NamedValue) bool) breakage {
	const write = `INSERT INTO goauth_challenge_counters (subject, class, session, used, window_ends) VALUES (?, ?, ?, ?, ?) ON CONFLICT (subject, class, session) DO UPDATE SET used = `
	return breakage{of: takeOne, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			value := func(i int) driver.Value { return args[i].Value }
			found, err := stated(`SELECT used, window_ends FROM goauth_challenge_counters WHERE `+slotOf).run(ctx, d, c, takeOne, args)
			if err != nil {
				return answer{}, err
			}
			used, ends, now, limit := int64(0), value(3), value(4), value(7)
			known, open := len(found.rows) > 0, false
			if known && found.rows[0][1].(int64) > now.(int64) { //nolint:errcheck // both columns are integers
				used, ends, open = found.rows[0][0].(int64), found.rows[0][1], true //nolint:errcheck // see above
			}
			if !when(known, open, args) {
				return takeOne.run(ctx, d, c, takeOne, args)
			}
			if used >= limit.(int64) { //nolint:errcheck // see above
				return answer{columns: []string{"window_ends"}}, nil
			}
			comeBetween(ctx, c)
			count := `excluded.used`
			if adds {
				count = `CASE WHEN goauth_challenge_counters.window_ends = excluded.window_ends THEN goauth_challenge_counters.used + 1 ELSE 1 END`
			}
			return c.all(ctx, d.marks(write+count+`, window_ends = excluded.window_ends RETURNING window_ends`), value(0), value(1), value(2), used+1, ends)
		}
	}}
}

func anyCounter(bool, bool, []driver.NamedValue) bool { return true }

// ofEverySession is the counter that all challenges of a subject share.
func ofEverySession(_, _ bool, args []driver.NamedValue) bool { return args[2].Value == "" }

// writesBack reads a challenge, lets somebody come between, and stores it as it was read,
// but for what change says, in place of whatever is in its slot by then. A look that finds
// nothing runs the shipped statement.
func writesBack(s stated, look string, change func(d db, row, args []driver.Value) []driver.Value, result func(row []driver.Value) answer) breakage {
	return breakage{of: s, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT `+challengeColumns+` FROM goauth_challenges WHERE `+look).run(ctx, d, c, s, args)
			if err != nil || len(found.rows) == 0 {
				return answer{columns: found.columns}, err
			}
			comeBetween(ctx, c)
			values := make([]driver.Value, len(args))
			for i := range args {
				values[i] = args[i].Value
			}
			row := change(d, slices.Clone(found.rows[0]), values)
			_, err = c.exec(ctx, d.marks(`DELETE FROM goauth_challenges WHERE id = ? OR subject = ? AND class = ? AND session = ?`), row[0], row[2], row[3], row[5])
			// Two that write the same one back may meet here, on its id, its digest or its slot.
			if err == nil {
				_, err = c.exec(ctx, d.marks(`INSERT INTO goauth_challenges (`+challengeColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) `+
					`ON CONFLICT DO NOTHING`), row...)
			}
			if err == nil {
				_, err = c.exec(ctx, d.marks(`UPDATE goauth_challenges SET attempts = ? WHERE id = ?`), row[atAttempts], row[0])
			}
			a := result(row)
			a.columns = found.columns
			return a, err
		}
	}}
}

// The places of a challenge's columns.
const (
	atToken, atClass, atStage, atMethods, atProofs, atFacts, atAttempts, atExpiresAt = 1, 3, 6, 7, 8, 10, 11, 13
)

// challengeSplits are the methods that decide in one statement and write in another.
func challengeSplits() []variant {
	liveOne := `id = :id AND token = :token AND expires_at > :now`
	spendApart := breakage{of: spendAttempt, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT 1 FROM goauth_challenges WHERE `+liveOne+` AND attempts < :limit`).run(ctx, d, c, spendAttempt, args)
			if err != nil || len(found.rows) == 0 {
				return answer{columns: strings.Split(challengeColumns, ", ")}, err
			}
			comeBetween(ctx, c)
			return spendAttempt.with(" AND token = :token AND expires_at > :now AND attempts < :limit", "").run(ctx, d, c, spendAttempt, args)
		}
	}}
	spendBack := writesBack(spendAttempt, liveOne+` AND attempts < :limit`, func(_ db, row, _ []driver.Value) []driver.Value {
		row[atAttempts] = row[atAttempts].(int64) + 1 //nolint:errcheck // the column is an integer
		return row
	}, func(row []driver.Value) answer { return answer{rows: [][]driver.Value{row}} })
	liveStep := `id = :id AND token = :token AND expires_at > :now AND hard_expires_at >= :limit AND subject = :subject AND session = :session`
	stepBack := writesBack(step, liveStep, func(_ db, row, args []driver.Value) []driver.Value {
		for to, from := range map[int]int{atToken: 0, atClass: 1, atStage: 2, atMethods: 3, atProofs: 4, atFacts: 5, atExpiresAt: 6} {
			row[to] = args[from]
		}
		if args[7] == int64(1) {
			row[atAttempts] = int64(0)
		}
		return row
	}, func([]driver.Value) answer { return answer{affected: 1} })
	stepStale := breakage{of: step, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT attempts FROM goauth_challenges WHERE `+liveStep).run(ctx, d, c, step, args)
			if err != nil || len(found.rows) == 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			return step.with("ELSE attempts END", fmt.Sprintf("ELSE %d END", found.rows[0][0])).run(ctx, d, c, step, args)
		}
	}}
	stepApart := step.split(stated(`SELECT 1 FROM goauth_challenges WHERE `+liveStep), step.with(" AND token = :token AND expires_at > :now AND hard_expires_at >= :limit", ""))
	// It answers that the challenge was there, whoever removed it since.
	consumeApart := func(write stated) breakage {
		return endChallenge.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			found, err := run(stated(`SELECT 1 FROM goauth_challenges WHERE ` + liveOne))
			if err != nil || len(found.rows) == 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			_, err = run(write)
			return answer{affected: 1}, err
		})
	}
	consumeByID := consumeApart(`DELETE FROM goauth_challenges WHERE id = :id`)
	var slot remembered
	consumeSlot := breakage{of: endChallenge, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT subject, class, session FROM goauth_challenges WHERE `+liveOne).run(ctx, d, c, endChallenge, args)
			if err != nil || len(found.rows) == 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			_, err = c.exec(ctx, d.marks(`DELETE FROM goauth_challenges WHERE subject = ? AND class = ? AND session = ?`), found.rows[0]...)
			return answer{affected: 1}, err
		}
	}}
	consumeStale := []breakage{
		endChallenge.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			found, err := run(`SELECT k.session, k.used FROM goauth_challenge_counters k JOIN goauth_challenges t ON t.subject = k.subject WHERE t.id = :id`)
			if err != nil {
				return answer{}, err
			}
			slot.keep(found)
			comeBetween(ctx, c)
			return run(endChallenge)
		}),
		{of: giveOne, run: func(d db) replacement {
			return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				if ctx.Value(duringKey{}) != "Consume" {
					return giveOne.run(ctx, d, c, giveOne, args)
				}
				return answer{affected: 1}, slot.each(func(row []driver.Value) error {
					if row[0] != args[2].Value {
						return nil
					}
					_, err := c.exec(ctx, d.marks(`UPDATE goauth_challenge_counters SET used = ? WHERE subject = ? AND session = ?`), row[1].(int64)-1, args[0].Value, row[0]) //nolint:errcheck // the column is an integer
					return err
				})
			}
		}},
	}
	giveApart := giveOne.split(`SELECT 1 FROM goauth_challenge_counters WHERE `+slotOf+` AND window_ends = :ends AND used > 0`, giveOne.with(" AND used > 0", ""))
	giveAnyWindow := giveOne.split(`SELECT 1 FROM goauth_challenge_counters WHERE `+slotOf+` AND window_ends = :ends AND used > 0`, giveOne.with(" AND window_ends = :ends", ""))
	giveStale := breakage{of: giveOne, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT used FROM goauth_challenge_counters WHERE `+slotOf+` AND window_ends = :ends AND used > 0`).run(ctx, d, c, giveOne, args)
			if err != nil || len(found.rows) == 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			return giveOne.with("used = used - 1", fmt.Sprintf("used = %d - 1", found.rows[0][0])).run(ctx, d, c, giveOne, args)
		}
	}}
	discardApart := discardAll.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		// The class that a challenge can move to goes first.
		if _, err := run(discardAll.with(":subject", ":subject AND class = 4")); err != nil {
			return answer{}, err
		}
		comeBetween(ctx, c)
		return run(discardAll.with(":subject", ":subject AND class <> 4"))
	})
	createOver := breakage{of: putChallenge, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT id FROM goauth_challenges WHERE `+slotOf).run(ctx, d, c, putChallenge, args)
			if err != nil {
				return answer{}, err
			}
			comeBetween(ctx, c)
			for _, row := range found.rows {
				if _, err = c.exec(ctx, d.marks(`DELETE FROM goauth_challenges WHERE id = ?`), row[0]); err != nil {
					return answer{}, err
				}
			}
			return putChallenge.run(ctx, d, c, putChallenge, args)
		}
	}}
	createCounting := breakage{of: putChallenge, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			spent := func() (int64, error) {
				found, err := stated(`SELECT attempts FROM goauth_challenges WHERE `+slotOf).run(ctx, d, c, putChallenge, args)
				if err != nil || len(found.rows) == 0 {
					return 0, err
				}
				return found.rows[0][0].(int64), nil //nolint:errcheck // the column is an integer
			}
			then, err := spent()
			if err != nil {
				return answer{}, err
			}
			comeBetween(ctx, c)
			now, err := spent()
			if err != nil {
				return answer{}, err
			}
			args = slices.Clone(args)
			args[atAttempts].Value = args[atAttempts].Value.(int64) + now - then //nolint:errcheck // see above
			return putChallenge.run(ctx, d, c, putChallenge, args)
		}
	}}
	seams := make([]variant, 0, 48)
	seams = append(seams,
		challengeSeamed("CapIsASumReadBeforeTheWrite", "InterleavedSpend/LastPlace", "Spend", sumOfAttempts(true)...),
		challengeSeamed("SpendReadsThenWrites", "InterleavedSpend/LastAttempt", "Spend", spendApart),
		challengeSeamed("SpendWritesBackTheRecord", "InterleavedSpend/CreateInside", "Spend", spendBack),
		challengeSeamed("SpendWritesBackTheOldDigest", "InterleavedSpend/AdvanceInside", "Spend", spendBack),
		challengeSeamed("SpendRevivesConsumed", "InterleavedSpend/ConsumeInside", "Spend", spendBack),
		challengeSeamed("SpendRevivesDiscarded", "InterleavedSpend/DiscardInside", "Spend", spendBack),
		challengeSeamed("SpendWritesStaleCounter", "InterleavedSpend/RefundInside", "Spend", chargeInSteps(false, anyCounter)),
		challengeSeamed("CounterReadThenWritten", "InterleavedCharge/LastPlace", "Charge", chargeInSteps(true, anyCounter)),
		challengeSeamed("FreshCounterReadThenInserted", "InterleavedCharge/FreshCounter", "Charge", chargeInSteps(false, func(known, _ bool, _ []driver.NamedValue) bool { return !known })),
		challengeSeamed("EndedWindowReadThenReset", "InterleavedCharge/EndedWindow", "Charge", chargeInSteps(false, func(known, open bool, _ []driver.NamedValue) bool { return known && !open })),
		challengeSeamed("ChargeWritesStaleCount", "InterleavedCharge/RefundInside", "Charge", chargeInSteps(false, anyCounter)),
		challengeSeamed("CreateDropsTheMovedRecord", "InterleavedCreate/AdvanceInside", "Create", createOver),
		challengeSeamed("CreateTakesTheStaleCount", "InterleavedCreate/SpendInside", "Create", createCounting),
		challengeSeamed("RefundReadsThenWrites", "InterleavedRefund/RefundInside", "Refund", giveApart),
		challengeSeamed("RefundWritesStaleCount", "InterleavedRefund/ChargeInside", "Refund", giveStale),
		challengeSeamed("RefundChecksTheWindowFirst", "InterleavedRefund/NewWindowInside", "Refund", giveAnyWindow),
		challengeSeamed("AdvanceReadsThenWrites", "InterleavedAdvance/OneWinner", "Advance", stepApart),
		challengeSeamed("AdvanceWritesStaleCount", "InterleavedAdvance/SpendInside", "Advance", stepStale),
		challengeSeamed("AdvanceRevivesConsumed", "InterleavedAdvance/ConsumeInside", "Advance", stepBack),
		challengeSeamed("AdvanceRevivesSuperseded", "InterleavedAdvance/CreateInside", "Advance", stepBack),
		challengeSeamed("AdvanceRevivesDiscarded", "InterleavedAdvance/DiscardInside", "Advance", stepBack),
		challengeSeamed("ConsumeReadsThenDeletes", "InterleavedConsume/OneWinner", "Consume", consumeByID),
		challengeSeamed("ConsumeDeletesTheAdvanced", "InterleavedConsume/AdvanceInside", "Consume", consumeByID),
		challengeSeamed("ConsumeWritesStaleCounter", "InterleavedConsume/SpendInside", "Consume", consumeStale...),
		challengeSeamed("ConsumeDeletesTheSlot", "InterleavedConsume/CreateInside", "Consume", consumeSlot),
		challengeSeamed("DiscardSlotBySlot", "InterleavedDiscard/AdvanceInside", "Discard", discardApart),
	)
	refunds := challengeMet("RefundRacesUndeclared", "ConcurrentRefund_NeverBelowZero", "Refund", "Refund", giveApart)
	refunds.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{ChallengeStore: s, p: p, lastOnly: true}
	}
	slots := challengeMet("AdvanceSlotRacesUndeclared", "ConcurrentAdvance_OneSlot", "Advance", "Advance", clearSlot.then())
	slots.expects = uniqueViolation
	finds := challengeMet("FindReadsTwice", "ConcurrentFind_AnswersWhatWasAsked", "Find", "Advance", findTwice)
	finds.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{ChallengeStore: s, p: p, foundOnly: true}
	}
	return append(seams,
		challengeMet("SpendRacesUndeclared", "ConcurrentSpend_NeverOverTheChallenge", "Spend", "Spend", spendBack),
		challengeMet("SpendCounterRacesUndeclared", "ConcurrentSpend_NeverOverTheCounter", "Spend", "Spend", chargeInSteps(false, ofEverySession)),
		challengeMet("SpendRevivesConsumedUndeclared", "ConcurrentConsumeAndSpend", "Spend", "Consume", spendBack),
		challengeMet("SpendWritesBackUndeclared", "ConcurrentCreateAndSpend", "Spend", "Create", spendBack),
		challengeMet("ChargeRacesUndeclared", "ConcurrentCharge_NeverOverTheLimit", "Charge", "Charge", chargeInSteps(false, anyCounter)),
		refunds,
		challengeMet("RefundWritesStaleCountUndeclared", "ConcurrentChargeAndRefund", "Refund", "Charge", giveStale),
		challengeMet("AdvanceRacesUndeclared", "ConcurrentAdvance_OneWinner", "Advance", "Advance", stepApart),
		slots,
		challengeMet("AdvanceStaleCountUndeclared", "ConcurrentAdvanceAndSpend", "Advance", "Spend", stepStale),
		challengeMet("AdvanceRevivesDiscardedUndeclared", "ConcurrentAdvanceAndDiscard", "Advance", "Discard", stepBack),
		challengeMet("ConsumeRacesUndeclared", "ConcurrentConsume_OneWinner", "Consume", "Consume", consumeByID),
		challengeMet("ConsumeDeletesTheAdvancedUndeclared", "ConcurrentConsumeAndAdvance", "Consume", "Advance", consumeByID),
		challengeMet("DiscardSlotBySlotUndeclared", "ConcurrentAdvanceAndDiscard", "Discard", "Advance", discardApart),
		finds,
	)
}

// findTwice reads the id behind a digest, lets somebody come between, and reads the
// challenge without a look at its digest. It is right for every call that meets nobody.
var findTwice = breakage{pattern: onChallengeFind, run: func(d db) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		last := len(args) - 1
		if meetingOf(ctx) == nil {
			return c.answer(ctx, d.marks(`SELECT `+challengeColumns+` FROM goauth_challenges WHERE token = ? AND expires_at > ?`), args, 0, last)
		}
		found, err := c.answer(ctx, d.marks(`SELECT id FROM goauth_challenges WHERE token = ? AND expires_at > ?`), args, 0, last)
		if err != nil || len(found.rows) == 0 {
			return answer{columns: strings.Split(challengeColumns, ", ")}, err
		}
		comeBetween(ctx, c)
		return c.all(ctx, d.marks(`SELECT `+challengeColumns+` FROM goauth_challenges WHERE id = ?`), found.rows[0][0])
	}
}}

// challengeSchemas are faults of the table: nothing keeps a slot to one record, or a
// column refuses what it has to hold.
func challengeSchemas() []variant {
	unindexed := func(v variant) variant { v.schema = []string{dropSlotIndex}; return v }
	lookThenInsert := putChallenge.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
		found, err := run(`SELECT 1 FROM goauth_challenges WHERE ` + slotOf)
		if err != nil {
			return answer{}, err
		}
		if len(found.rows) > 0 {
			if _, err = run(`DELETE FROM goauth_challenges WHERE ` + slotOf); err != nil {
				return answer{}, err
			}
			return run(plainCreate)
		}
		comeBetween(ctx, c)
		return run(plainCreate)
	})
	raced := unindexed(challengeMet("CreateRacesUndeclared", "ConcurrentCreate_OneLeft", "Create", "Create", lookThenInsert))
	// The calls that meet nobody replace one record of the slot, so that the second one
	// stays to be found.
	raced.breaks[0].right = `UPDATE goauth_challenges SET id = :id, token = :token WHERE id = (SELECT min(id) FROM goauth_challenges WHERE ` + slotOf + `)`
	refuses := func(name string, breaks ...breakage) variant {
		v := challengeText(name, "CreateReplacesTheSlot", breaks...)
		v.expects = uniqueViolation
		return v
	}
	// Both challenges share the slot then, and a Create replaces neither.
	oldDigest := unindexed(challengeText("AdvanceKeepsTheOldDigest", "AdvancedDigestIsDead", putChallenge.says(plainCreate)))
	oldDigest.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		return &brokenChallenges{ChallengeStore: s, p: p, stepped: func(b *brokenChallenges, a *challenge.Advance, before *challenge.Record, ok bool) {
			if ok {
				old := *before
				old.ID += "'"
				b.right("a copy of the old one", b.ChallengeStore.Create(context.Background(), old, old.CreatedAt))
			}
		}}
	}
	oldSlot := challengeText("AdvanceHoldsTheOldSlot", "AdvanceMovesTheSlot")
	oldSlot.challenges = func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		moved := map[challenge.Counter]string{} // by the slot it left
		return &brokenChallenges{ChallengeStore: s, p: p, stepped: func(_ *brokenChallenges, a *challenge.Advance, before *challenge.Record, ok bool) {
			if ok {
				moved[challenge.Counter{Subject: before.Subject, Class: before.Class, Session: before.Session}] = a.ID
			}
		}, creates: func(b *brokenChallenges, r *challenge.Record) {
			b.exec(`DELETE FROM goauth_challenges WHERE id = ?`, moved[challenge.Counter{Subject: r.Subject, Class: r.Class, Session: r.Session}])
		}}
	}
	return []variant{
		unindexed(challengeText("CreateLeavesTwoOpen", "CreateReplacesTheSlot", putChallenge.says(plainCreate))),
		refuses("CreateRefusesAHeldSlot", putChallenge.says(plainCreate)),
		refuses("CreateRefusesAnExpiredSlot", putChallenge.custom(func(_ context.Context, _ *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			if _, err := run(`DELETE FROM goauth_challenges WHERE ` + slotOf + ` AND expires_at > :created_at`); err != nil {
				return answer{}, err
			}
			return run(plainCreate)
		})),
		challengeText("EmptySessionRefused", "EmptyFieldsRoundTrip", putChallenge.refuses(":session", func(v driver.Value) bool { return v == "" })),
		challengeText("NilFactsRefused", "EmptyFieldsRoundTrip", putChallenge.refuses(":facts", func(v driver.Value) bool { return v == nil })),
		oldSlot,
		oldDigest,
		unindexed(challengeText("AdvanceLeavesTwoInTheSlot", "AdvanceReplacesTheNewSlot", createInTwo, clearSlot.skipped(0))),
		unindexed(challengeSeamed("CreateReadsThenInserts", "InterleavedCreate/CreateInside", "Create", lookThenInsert)),
		unindexed(challengeSeamed("CreateLeavesTwoWhenRaced", "InterleavedCreate/AdvanceIntoTheSlot", "Create", lookThenInsert)),
		unindexed(challengeSeamed("AdvanceLeavesTwoWhenRaced", "InterleavedAdvance/OneSlot", "Advance", createInTwo, clearSlot.then())),
		raced,
	}
}

// challengeLocks leave out the lock of the subject.
func challengeLocks() []variant {
	advance := challengeSeamed("AdvanceWithoutTheLock", "InterleavedAdvance/OneSlot", "Advance", during("Advance", withoutLock), clearSlot.then())
	advance.expects = uniqueViolation
	create := challengeSeamed("CreateWithoutTheLock", "InterleavedCreate/AdvanceIntoTheSlot", "Create", during("Create", withoutLock), putChallenge.then())
	create.expects, create.loose, create.hidden = uniqueViolation, false, true
	met := challengeMet("CreateWithoutTheLockUndeclared", "ConcurrentCreateAndAdvance_OneSlot", "Create", "Advance", withoutLock,
		putChallenge.custom(func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue, run func(stated) (answer, error)) (answer, error) {
			a, err := run(putChallenge)
			if err == nil {
				err = meetingOf(ctx).pauseUntilBlocked(ctx, c)
			}
			return a, err
		}))
	met.expects, met.loose, met.hidden = uniqueViolation, false, true
	return []variant{advance, create, met}
}

// pauseUntilBlocked is the point between a row that is written and its commit. The rival
// cannot end before that commit, so it is waited for until it waits.
func (m *meeting) pauseUntilBlocked(ctx context.Context, c *wrappedConn) error {
	m.count(&m.looks, m.looked)
	for deadline := time.Now().Add(m.limit); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		select {
		case <-m.ran:
			return nil
		default:
		}
		if c.pid == 0 { // SQLite: another connection has begun something and not ended it
			if e, busy := c.w.unfinishedBut(c.number); busy && e.kind == begin {
				return nil
			}
			continue
		}
		waiting, err := c.all(ctx, `SELECT count(*) FROM pg_locks w JOIN pg_locks h ON h.transactionid = w.transactionid AND h.granted AND h.pid = pg_backend_pid() WHERE NOT w.granted`)
		if err != nil {
			return err
		}
		if waiting.rows[0][0] != int64(0) {
			return nil
		}
	}
	die(noOverlap)
	return nil
}

// unfinishedBut returns the event that a connection has begun and not ended, other than
// the one with this number.
func (w *wrapper) unfinishedBut(number int64) (event, bool) {
	open := map[int64]event{}
	for _, e := range w.events() {
		if e.conn == number {
			continue
		}
		if e.phase == before {
			open[e.conn] = e
		} else {
			delete(open, e.conn)
		}
	}
	for _, e := range open {
		return e, true
	}
	return event{}, false
}

// brokenChallenges is the shipped store with something around it. Every call names its
// method in the context.
type brokenChallenges struct {
	*sqlstore.ChallengeStore
	p *pool
	m *meeting

	owners    sync.Map   // the subject of a challenge, by its id
	turn      sync.Mutex // held by a Refund that does not count
	lastOnly  bool       // a Refund counts that takes the last attempt
	foundOnly bool       // a Find counts that finds

	instant func(method string, now time.Time) time.Time
	subject func(method, subject string) string
	creates func(b *brokenChallenges, r *challenge.Record)
	nothing bool // a Create stores nothing
	finds   func(b *brokenChallenges, tokens []keyring.Digest, now time.Time) (challenge.Record, error)
	steps   func(b *brokenChallenges, a *challenge.Advance) (refused bool)
	stepped func(b *brokenChallenges, a *challenge.Advance, before *challenge.Record, ok bool)
	ends    func(b *brokenChallenges, receipts *[]challenge.Receipt) (refused bool)
	ended   func(b *brokenChallenges, id string, receipts []challenge.Receipt, ok bool)
	spent   func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *challenge.SpendResult)
	charged func(b *brokenChallenges, charges []challenge.Charge, now time.Time, got *challenge.SpendResult)
	refunds func(receipts []challenge.Receipt) []challenge.Receipt
}

// enter names the method of a call and lets it meet another one. key is what the two have
// in common.
func (b *brokenChallenges) enter(ctx context.Context, method, key string) (context.Context, func()) {
	return b.m.join(context.WithValue(ctx, duringKey{}, method), method, key)
}

func (b *brokenChallenges) at(method string, now time.Time) time.Time {
	if b.instant == nil {
		return now
	}
	return b.instant(method, now)
}

func (b *brokenChallenges) of(method, subject string) string {
	if b.subject == nil {
		return subject
	}
	return b.subject(method, subject)
}

func (b *brokenChallenges) owner(id string) string {
	subject, _ := b.owners.Load(id)
	name, _ := subject.(string) //nolint:errcheck // "" for a challenge that nobody made
	return name
}

// right ends the process when a call that a fault makes on the side fails.
func (b *brokenChallenges) right(what string, err error) {
	if err != nil {
		die(fmt.Sprintf("%s: %v", what, err))
	}
}

func (b *brokenChallenges) exec(statement string, args ...any) {
	_, err := b.p.ExecContext(context.Background(), b.p.d.marks(statement), args...)
	b.right(statement, err)
}

// window reads a counter as an attempt at now finds it.
func (b *brokenChallenges) window(c challenge.Counter, now time.Time) (used int, ends time.Time) {
	var micro int64
	err := b.p.QueryRowContext(context.Background(), b.p.d.marks(`SELECT used, window_ends FROM goauth_challenge_counters WHERE subject = ? AND class = ? AND session = ?`),
		c.Subject, int(c.Class), c.Session).Scan(&used, &micro)
	if err != nil || micro <= now.UnixMicro() {
		return 0, time.Time{}
	}
	return used, time.UnixMicro(micro).UTC()
}

// record reads a challenge by its id, whatever its digest is.
func (b *brokenChallenges) record(id string) *challenge.Record {
	var token []byte
	if err := b.p.QueryRowContext(context.Background(), b.p.d.marks(`SELECT token FROM goauth_challenges WHERE id = ?`), id).Scan(&token); err != nil {
		return nil
	}
	r, err := b.ChallengeStore.Find(context.Background(), []keyring.Digest{token}, longAgo)
	b.right("read a challenge", err)
	return &r
}

// longAgo is before the end of everything that the suite stores.
var longAgo = time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)

// holder reads the challenge that is open in the slot of r.
func (b *brokenChallenges) holder(r *challenge.Record) *challenge.Record {
	var id string
	if err := b.p.QueryRowContext(context.Background(), b.p.d.marks(`SELECT id FROM goauth_challenges WHERE subject = ? AND class = ? AND session = ?`),
		r.Subject, int(r.Class), r.Session).Scan(&id); err != nil {
		return nil
	}
	return b.record(id)
}

func (b *brokenChallenges) chargesOf(method string, charges []challenge.Charge) []challenge.Charge {
	charges = slices.Clone(charges)
	for i := range charges {
		charges[i].Counter.Subject = b.of(method, charges[i].Counter.Subject)
	}
	return charges
}

func (b *brokenChallenges) receiptsOf(method string, receipts []challenge.Receipt) []challenge.Receipt {
	receipts = slices.Clone(receipts)
	for i := range receipts {
		receipts[i].Counter.Subject = b.of(method, receipts[i].Counter.Subject)
	}
	return receipts
}

func (b *brokenChallenges) Create(ctx context.Context, r challenge.Record, now time.Time) error {
	ctx, leave := b.enter(ctx, "Create", r.Subject)
	defer leave()
	if b.creates != nil && !now.IsZero() {
		b.creates(b, &r)
	}
	r.Subject = b.of("Create", r.Subject)
	b.owners.Store(r.ID, r.Subject)
	if b.nothing {
		return nil
	}
	return b.ChallengeStore.Create(ctx, r, b.at("Create", now))
}

func (b *brokenChallenges) Find(ctx context.Context, tokens []keyring.Digest, now time.Time) (challenge.Record, error) {
	if b.finds != nil {
		return b.finds(b, tokens, now)
	}
	now = b.at("Find", now)
	if b.foundOnly {
		if r, err := b.ChallengeStore.Find(ctx, tokens, now); err != nil || !startedTogether() {
			return r, err
		}
		met, leave := b.enter(ctx, "Find", "")
		defer leave()
		return b.ChallengeStore.Find(met, tokens, now)
	}
	return b.ChallengeStore.Find(ctx, tokens, now)
}

func (b *brokenChallenges) Spend(ctx context.Context, r challenge.SpendRequest, now time.Time) (challenge.SpendResult, error) {
	ctx, leave := b.enter(ctx, "Spend", b.owner(r.ID))
	defer leave()
	r.Charges = b.chargesOf("Spend", r.Charges)
	now = b.at("Spend", now)
	got, err := b.ChallengeStore.Spend(ctx, r, now)
	if err == nil && b.spent != nil {
		b.spent(b, &r, now, &got)
	}
	return got, err
}

func (b *brokenChallenges) Advance(ctx context.Context, a challenge.Advance, now time.Time) (bool, error) {
	key := a.Subject
	if b.foundOnly {
		key = "" // a Find knows no subject
	}
	ctx, leave := b.enter(ctx, "Advance", key)
	defer leave()
	a.Subject, a.Refund = b.of("Advance", a.Subject), b.receiptsOf("AdvanceRefund", a.Refund)
	if b.steps != nil && !now.IsZero() && b.steps(b, &a) {
		return false, nil
	}
	var before *challenge.Record
	if b.stepped != nil {
		before = b.record(a.ID) //nolint:contextcheck // a look on the side, whatever becomes of the call
	}
	ok, err := b.ChallengeStore.Advance(ctx, a, b.at("Advance", now))
	if err == nil && before != nil {
		b.stepped(b, &a, before, ok)
	}
	return ok, err
}

func (b *brokenChallenges) Consume(ctx context.Context, id string, token keyring.Digest, receipts []challenge.Receipt, now time.Time) (bool, error) {
	ctx, leave := b.enter(ctx, "Consume", b.owner(id))
	defer leave()
	receipts = b.receiptsOf("Consume", receipts)
	given := receipts
	if b.ends != nil && !now.IsZero() && b.ends(b, &given) {
		return false, nil
	}
	ok, err := b.ChallengeStore.Consume(ctx, id, token, given, b.at("Consume", now))
	if err == nil && b.ended != nil {
		b.ended(b, id, receipts, ok)
	}
	return ok, err
}

func counterKey(c challenge.Counter) string { return c.Subject + "/" + c.Session }

func (b *brokenChallenges) Charge(ctx context.Context, charges []challenge.Charge, now time.Time) (challenge.SpendResult, error) {
	ctx, leave := b.enter(ctx, "Charge", counterKey(charges[0].Counter))
	defer leave()
	charges, now = b.chargesOf("Charge", charges), b.at("Charge", now)
	got, err := b.ChallengeStore.Charge(ctx, charges, now)
	if err == nil && b.charged != nil {
		b.charged(b, charges, now, &got)
	}
	return got, err
}

func (b *brokenChallenges) Refund(ctx context.Context, receipts []challenge.Receipt, now time.Time) error {
	if len(receipts) == 0 {
		return b.ChallengeStore.Refund(ctx, receipts, b.at("Refund", now))
	}
	key := counterKey(receipts[0].Counter)
	if b.lastOnly && startedTogether() {
		// Two calls that do not count would otherwise both see two attempts and take the
		// last one, and the calls that are to meet would find none.
		b.turn.Lock()
		if used, _ := b.window(receipts[0].Counter, now); used != 1 { //nolint:contextcheck // as in Advance
			defer b.turn.Unlock()
			return b.ChallengeStore.Refund(ctx, receipts, now)
		}
		b.turn.Unlock()
	}
	ctx, leave := b.enter(ctx, "Refund", key)
	defer leave()
	receipts = b.receiptsOf("Refund", receipts)
	if b.refunds != nil {
		receipts = b.refunds(receipts)
	}
	return b.ChallengeStore.Refund(ctx, receipts, b.at("Refund", now))
}

func (b *brokenChallenges) Discard(ctx context.Context, subject string, now time.Time) error {
	ctx, leave := b.enter(ctx, "Discard", subject)
	defer leave()
	return b.ChallengeStore.Discard(ctx, b.of("Discard", subject), b.at("Discard", now))
}

func challengeAround(name, fails string, edit func(b *brokenChallenges)) variant {
	return variant{name: name, fails: fails, sessionFault: sessionFault{challenges: func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
		b := &brokenChallenges{ChallengeStore: s, p: p}
		edit(b)
		return b
	}}}
}

// keptOver gives a field the value of the challenge before it where the new one is empty
// in one of the two forms of a slice: a store can know one of them only.
func keptOver(into, held any, field string, empty func(v reflect.Value) bool) {
	old := reflect.ValueOf(held)
	if value := reflect.ValueOf(into).Elem().FieldByName(field); !old.IsNil() && empty(value) {
		value.Set(old.Elem().FieldByName(field))
	}
}

// challengesAround are the rules that no statement holds.
func challengesAround() []variant {
	type (
		record  = challenge.Record
		charge  = challenge.Charge
		receipt = challenge.Receipt
		result  = challenge.SpendResult
	)
	creates := func(name, fails string, edit func(r *record)) variant {
		return challengeAround(name, fails, func(b *brokenChallenges) { b.creates = func(_ *brokenChallenges, r *record) { edit(r) } })
	}
	instants := func(edit func(at time.Time) time.Time) func(r *record) {
		return func(r *record) {
			for _, at := range []*time.Time{&r.CreatedAt, &r.ExpiresAt, &r.HardExpiresAt} {
				*at = edit(*at)
			}
		}
	}
	cut := func(name string, what func(r *record) *string) variant {
		return creates(name, "SizeFloors", func(r *record) {
			if v := what(r); len(*v) >= 64 {
				*v = (*v)[:len(*v)-1]
			}
		})
	}
	spent := func(name, fails string, edit func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result)) variant {
		return challengeAround(name, fails, func(b *brokenChallenges) { b.spent = edit })
	}
	charged := func(name, fails string, edit func(b *brokenChallenges, charges []charge, now time.Time, got *result)) variant {
		return challengeAround(name, fails, func(b *brokenChallenges) { b.charged = edit })
	}
	// lockedBy is the answer of a store that looks at the counters alone.
	lockedBy := func(b *brokenChallenges, charges []charge, now time.Time) (result, bool) {
		var last time.Time
		for _, c := range charges {
			if used, ends := b.window(c.Counter, now); used >= c.Limit && ends.After(last) {
				last = ends
			}
		}
		return result{Outcome: challenge.OutcomeLocked, RetryAt: last}, !last.IsZero()
	}
	hides := func(outcome challenge.Outcome) func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
		return func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
			if full, locked := lockedBy(b, r.Charges, now); locked && got.Outcome == outcome {
				*got = full
			}
		}
	}
	takesOn := func(outcome challenge.Outcome) func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
		return func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
			if got.Outcome == outcome {
				_, err := b.ChallengeStore.Charge(context.Background(), r.Charges, now)
				b.right("a charge beside a refusal", err)
			}
		}
	}
	earliest := func(b *brokenChallenges, charges []charge, now time.Time, got *result) {
		if got.Outcome != challenge.OutcomeLocked {
			return
		}
		for _, c := range charges {
			if used, ends := b.window(c.Counter, now); used >= c.Limit && ends.Before(got.RetryAt) {
				got.RetryAt = ends
			}
		}
	}
	latestOfAny := func(b *brokenChallenges, charges []charge, now time.Time, got *result) {
		if got.Outcome != challenge.OutcomeLocked {
			return
		}
		for _, c := range charges {
			if _, ends := b.window(c.Counter, now); ends.After(got.RetryAt) {
				got.RetryAt = ends
			}
		}
	}
	reversed := func(got *result) { got.Receipts = slices.Clone(got.Receipts); slices.Reverse(got.Receipts) }
	stale := func(b *brokenChallenges, receipts []receipt) bool {
		return slices.ContainsFunc(receipts, func(r receipt) bool {
			used, ends := b.window(r.Counter, longAgo)
			return used == 0 || !ends.Equal(r.WindowEnds.Truncate(time.Microsecond))
		})
	}
	among := func(name string, pick func(tokens []keyring.Digest) []keyring.Digest) variant {
		return challengeAround(name, "FindMatchesAnyDigest", func(b *brokenChallenges) {
			b.finds = func(b *brokenChallenges, tokens []keyring.Digest, now time.Time) (record, error) {
				return b.ChallengeStore.Find(context.Background(), pick(tokens), now)
			}
		})
	}
	// Two digests that differ in the last byte are one then.
	digests := creates("DigestTruncated", "SizeFloors", func(r *record) { r.Token = bytes.Clone(r.Token[:min(len(r.Token), 65)]) })
	digests.expects = uniqueViolation
	list := []variant{
		digests,
		challengeAround("CreateStoresNothing", "CreateThenFind", func(b *brokenChallenges) { b.nothing = true }),
		creates("FactsDropped", "RoundTripsEveryField", func(r *record) { r.Facts = nil }),
		creates("ProofsDropped", "RoundTripsEveryField", func(r *record) { r.Proofs = nil }),
		creates("SecondProofDropped", "RoundTripsEveryField", func(r *record) { r.Proofs = r.Proofs[:min(1, len(r.Proofs))] }),
		creates("MethodsSorted", "RoundTripsEveryField", func(r *record) {
			r.Methods = slices.Clone(r.Methods)
			slices.SortFunc(r.Methods, func(a, b amr.Method) int { return strings.Compare(string(b), string(a)) })
		}),
		creates("InstantsCutToMillisecond", "RoundTripsEveryField", instants(func(at time.Time) time.Time { return at.Truncate(time.Millisecond) })),
		creates("InstantsDropZone", "RoundTripsEveryField", instants(inUTC)),
		creates("CountForcedToZero", "RoundTripsEveryField", func(r *record) { r.Attempts = 0 }),
		creates("FactsTruncated", "SizeFloors", func(r *record) { r.Facts = r.Facts[:min(len(r.Facts), 2<<10-1)] }),
		cut("ActionTruncated", func(r *record) *string { return &r.Action }),
		cut("StageTruncated", func(r *record) *string { return &r.Stage }),
		cut("SessionTruncated", func(r *record) *string { return &r.Session }),
		cut("SubjectTruncated", func(r *record) *string { return &r.Subject }),

		among("FindFirstDigestOnly", func(digests []keyring.Digest) []keyring.Digest { return digests[:min(1, len(digests))] }),
		among("FindLastDigestOnly", func(digests []keyring.Digest) []keyring.Digest { return digests[max(0, len(digests)-1):] }),
		challengeAround("FindEmptyListMatches", "FindRefusals", func(b *brokenChallenges) {
			b.finds = func(b *brokenChallenges, digests []keyring.Digest, now time.Time) (record, error) {
				var held []byte
				if len(digests) == 0 && b.p.QueryRowContext(context.Background(), `SELECT token FROM goauth_challenges LIMIT 1`).Scan(&held) == nil {
					digests = []keyring.Digest{held}
				}
				return b.ChallengeStore.Find(context.Background(), digests, now)
			}
		}),
		challengeAround("FindNotFoundIsNil", "FindRefusals", func(b *brokenChallenges) {
			b.finds = func(b *brokenChallenges, digests []keyring.Digest, now time.Time) (record, error) {
				r, err := b.ChallengeStore.Find(context.Background(), digests, now)
				if errors.Is(err, store.ErrNotFound) {
					err = nil
				}
				return r, err
			}
		}),
		challengeAround("ZeroNowIsNotFound", "ZeroNowRefused", func(b *brokenChallenges) {
			b.finds = func(b *brokenChallenges, tokens []keyring.Digest, now time.Time) (record, error) {
				if now.IsZero() {
					return record{}, store.ErrNotFound
				}
				return b.ChallengeStore.Find(context.Background(), tokens, now)
			}
		}),
		challengeAround("StoreClock", "InstantsDecideNotTheWallClock", func(b *brokenChallenges) {
			b.instant = func(_ string, now time.Time) time.Time {
				if now.IsZero() {
					return now
				}
				return time.Now()
			}
		}),

		spent("SpendAnswersLockedForDead", "SpendDeadIsNeverLocked", hides(challenge.OutcomeRefused)),
		spent("SpendAnswersLockedForExhausted", "SpendDeadIsNeverLocked", hides(challenge.OutcomeExhausted)),
		spent("SpendRefusedStillCharges", "SpendRefusedChangesNothing", takesOn(challenge.OutcomeRefused)),
		spent("SpendExhaustedStillCharges", "SpendExhausted", takesOn(challenge.OutcomeExhausted)),
		spent("SpendAnswersTheRecordBefore", "SpendTakesFromEverything", func(_ *brokenChallenges, _ *challenge.SpendRequest, _ time.Time, got *result) {
			got.Record.Attempts = max(0, got.Record.Attempts-1)
		}),
		spent("ReceiptsInAnotherOrder", "SpendTakesFromEverything", func(_ *brokenChallenges, _ *challenge.SpendRequest, _ time.Time, got *result) { reversed(got) }),
		spent("SpendKeepsAttemptWhenLocked", "SpendLocked_ChangesNothing", func(b *brokenChallenges, r *challenge.SpendRequest, _ time.Time, got *result) {
			if got.Outcome == challenge.OutcomeLocked {
				b.exec(`UPDATE goauth_challenges SET attempts = attempts + 1 WHERE id = ?`, r.ID)
			}
		}),
		spent("SpendKeepsFirstChargeWhenLocked", "SpendLocked_ChangesNothing", func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
			if got.Outcome == challenge.OutcomeLocked {
				_, err := b.ChallengeStore.Charge(context.Background(), r.Charges[:1], now)
				b.right("the first charge", err)
			}
		}),
		spent("RetryAtIsTheEarliest", "SpendLocked_ChangesNothing", func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
			earliest(b, r.Charges, now, got)
		}),
		spent("RetryAtNamesAFreeCounter", "SpendLocked_ChangesNothing", func(b *brokenChallenges, r *challenge.SpendRequest, now time.Time, got *result) {
			latestOfAny(b, r.Charges, now, got)
		}),

		charged("ChargeReceiptsInAnotherOrder", "ChargeAnswersItsReceipts", func(_ *brokenChallenges, _ []charge, _ time.Time, got *result) { reversed(got) }),
		charged("ChargeDropsAReceipt", "ChargeAnswersItsReceipts", func(_ *brokenChallenges, _ []charge, _ time.Time, got *result) {
			got.Receipts = got.Receipts[:min(1, len(got.Receipts))]
		}),
		charged("ChargeReceiptNamesANewWindow", "ChargeAnswersItsReceipts", func(_ *brokenChallenges, charges []charge, now time.Time, got *result) {
			for i := range got.Receipts {
				got.Receipts[i].WindowEnds = now.Add(charges[i].Window)
			}
		}),
		charged("ChargeAnswersARecord", "ChargeAnswersItsReceipts", func(_ *brokenChallenges, charges []charge, _ time.Time, got *result) {
			got.Record.Subject = charges[0].Counter.Subject
		}),
		charged("ChargeRetryAtIsTheEarliest", "ChargeLocked_NamesTheLatestFullWindow", earliest),
		charged("ChargeRetryAtNamesAFreeCounter", "ChargeLocked_NamesTheLatestFullWindow", latestOfAny),
		charged("ChargeRetryAtMissing", "ChargeLocked_NamesTheLatestFullWindow", func(_ *brokenChallenges, _ []charge, _ time.Time, got *result) { got.RetryAt = time.Time{} }),
		charged("ChargeLockedKeepsReceipts", "ChargeLocked_NamesTheLatestFullWindow", func(_ *brokenChallenges, charges []charge, _ time.Time, got *result) {
			if got.Outcome == challenge.OutcomeLocked {
				got.Receipts = append(got.Receipts, receipt{Counter: charges[0].Counter, WindowEnds: got.RetryAt})
			}
		}),
		challengeAround("RefundReadsTheFirstReceipt", "RefundGivesBack", func(b *brokenChallenges) {
			b.refunds = func(receipts []receipt) []receipt { return receipts[:min(1, len(receipts))] }
		}),

		challengeAround("AdvanceAlwaysResets", "AdvanceKeepsOrResetsAttempts", func(b *brokenChallenges) {
			b.steps = func(_ *brokenChallenges, a *challenge.Advance) bool { a.ResetAttempts = true; return false }
		}),
		challengeAround("AdvanceNeverResets", "AdvanceKeepsOrResetsAttempts", func(b *brokenChallenges) {
			b.steps = func(_ *brokenChallenges, a *challenge.Advance) bool { a.ResetAttempts = false; return false }
		}),
		challengeAround("AdvanceDropsTheRefund", "AdvanceWritesTheWholeStep", func(b *brokenChallenges) {
			b.steps = func(_ *brokenChallenges, a *challenge.Advance) bool { a.Refund = nil; return false }
		}),
		challengeAround("AdvanceRefusedByAStaleReceipt", "CarriedRefundOnlyItsWindow", func(b *brokenChallenges) {
			b.steps = func(b *brokenChallenges, a *challenge.Advance) bool { return stale(b, a.Refund) }
		}),
		challengeAround("AdvanceRefusedRefunds", "AdvanceRefusals", func(b *brokenChallenges) {
			b.stepped = func(b *brokenChallenges, a *challenge.Advance, _ *record, ok bool) {
				if !ok && len(a.Refund) > 0 {
					b.right("a refund beside a refusal", b.ChallengeStore.Refund(context.Background(), a.Refund, t0))
				}
			}
		}),
		challengeAround("AdvanceRefusedDeletesTheOther", "AdvanceRefusals", func(b *brokenChallenges) {
			b.stepped = func(b *brokenChallenges, a *challenge.Advance, _ *record, ok bool) {
				if !ok {
					b.exec(`DELETE FROM goauth_challenges WHERE subject = ? AND class = ? AND session = ? AND id <> ?`, a.Subject, int(a.Class), a.Session, a.ID)
				}
			}
		}),
		challengeAround("ConsumeDropsTheRefund", "ConsumeOnce", func(b *brokenChallenges) {
			b.ends = func(_ *brokenChallenges, receipts *[]receipt) bool { *receipts = nil; return false }
		}),
		challengeAround("ConsumeRefusedByAStaleReceipt", "CarriedRefundOnlyItsWindow", func(b *brokenChallenges) {
			b.ends = func(b *brokenChallenges, receipts *[]receipt) bool { return stale(b, *receipts) }
		}),
		challengeAround("ConsumeRefusedRefunds", "ConsumeRefusals", func(b *brokenChallenges) {
			b.ended = func(b *brokenChallenges, _ string, receipts []receipt, ok bool) {
				if !ok && len(receipts) > 0 {
					b.right("a refund beside a refusal", b.ChallengeStore.Refund(context.Background(), receipts, t0))
				}
			}
		}),
		challengeAround("ConsumeRefusedDeletes", "ConsumeRefusals", func(b *brokenChallenges) {
			b.ended = func(b *brokenChallenges, id string, _ []receipt, ok bool) {
				if !ok {
					b.exec(`DELETE FROM goauth_challenges WHERE id = ?`, id)
				}
			}
		}),
		{
			name: "ChargesOneByOne", fails: "ChargeAllOrNothing",
			sessionFault: sessionFault{loose: true, challenges: func(s *sqlstore.ChallengeStore, p *pool) challenge.Store {
				return &brokenChallenges{ChallengeStore: s, p: p}
			}},
		},
	}
	for _, field := range []string{"Methods", "Proofs", "Facts"} {
		for form, empty := range map[string]func(v reflect.Value) bool{
			"Nil":   func(v reflect.Value) bool { return v.IsNil() },
			"Blank": func(v reflect.Value) bool { return !v.IsNil() && v.Len() == 0 },
		} {
			list = append(list,
				challengeAround("CreateKeepsOver"+form+field, "CreateReplacesEveryColumn", func(b *brokenChallenges) {
					b.creates = func(b *brokenChallenges, r *record) { keptOver(r, b.holder(r), field, empty) }
				}),
				challengeAround("AdvanceKeepsOver"+form+field, "AdvanceWritesEmptyValues", func(b *brokenChallenges) {
					b.steps = func(b *brokenChallenges, a *challenge.Advance) bool {
						keptOver(a, b.record(a.ID), field, empty)
						return false
					}
				}))
		}
	}
	for _, method := range []string{"Create", "Find", "Spend", "Advance", "Consume", "Charge", "Refund", "Discard"} {
		list = append(list, challengeAround(method+"AcceptsZeroNow", "ZeroNowRefused", func(b *brokenChallenges) {
			b.instant = func(called string, now time.Time) time.Time {
				if called == method && now.IsZero() {
					return now.Add(time.Microsecond) // the first instant that is none
				}
				return now
			}
		}))
	}
	accepts := func(name, method string, bad func(subject string) bool) variant {
		return challengeAround(name, "SubjectOutsideTheRuleRefused", func(b *brokenChallenges) {
			b.subject = func(called, subject string) string {
				if called == method && bad(subject) {
					return "somebody"
				}
				return subject
			}
		})
	}
	empty := func(subject string) bool { return subject == "" }
	for _, method := range []string{"Spend", "Advance", "AdvanceRefund", "Consume", "Charge", "Refund", "Discard"} {
		list = append(list, accepts(method+"AcceptsEmptySubject", method, empty))
	}
	return append(list,
		accepts("AcceptsEmptySubject", "Create", empty),
		accepts("AcceptsLongSubject", "Create", func(subject string) bool { return len(subject) > 255 }),
		accepts("AcceptsInvalidUTF8", "Create", func(subject string) bool { return strings.Contains(subject, "\xff") }),
		accepts("AcceptsNUL", "Create", func(subject string) bool { return strings.Contains(subject, "\x00") }))
}

func allChallengeVariants() []variant {
	return slices.Concat(challengeTexts(), challengeSplits(), challengeSchemas(), challengeLocks(), challengesAround())
}

func challengeVariants(d db) []mutant.Mutant {
	return mutantsOf(d, challengeSuite, atomicChallenge, allChallengeVariants())
}

func TestVariants_ChallengesOnSQLite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, challengeVariants(onSQLite)...)
}

func TestVariants_ChallengesOnPostgres(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	onPostgresOnly(t, challengeVariants(onPostgres))
}
