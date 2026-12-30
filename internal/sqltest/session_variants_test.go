package sqltest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/internal/mutant"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// A broken store of the two suites is the shipped one, broken in one of five ways: a
// statement runs with another text, or as a look and a write with somebody between them; a
// call or its answer is changed on the way; the schema lacks something; a lock is not
// taken. Each has the name that the suite gives it and must fail the same subtest.

// with is the statement with one part of it replaced. The part must be there, once.
func (s stated) with(part, by string) stated {
	if strings.Count(string(s), part) != 1 {
		panic(fmt.Sprintf("%q does not stand once in %s", part, s))
	}
	return stated(strings.Replace(string(s), part, by, 1))
}

// arguments are the names of a statement's arguments, in their order.
func (s stated) arguments() []string { return argumentName.FindAllString(string(s), -1) }

// given picks from the arguments of the shipped statement those that text names.
func (s stated) given(shipped stated) []int {
	names := shipped.arguments()
	picked := make([]int, 0, len(names))
	for _, name := range s.arguments() {
		i := slices.Index(names, name)
		if i < 0 {
			panic(fmt.Sprintf("%s has no argument %s", shipped, name))
		}
		picked = append(picked, i)
	}
	return picked
}

// run runs text in place of the shipped statement whose arguments args are.
func (s stated) run(ctx context.Context, d db, c *wrappedConn, shipped stated, args []driver.NamedValue) (answer, error) {
	return c.answer(ctx, d.marks(s.asked()), args, s.given(shipped)...)
}

// breakage is one shipped statement and what runs in its place.
type breakage struct {
	of      stated
	pattern string // when of is empty: a statement whose text depends on its arguments
	run     func(d db) replacement
	right   stated // what a call runs that does not meet another; the shipped statement when empty
}

func (b breakage) rule(t *testing.T, d db, m *meeting) *rule {
	t.Helper()
	pattern := b.pattern
	if pattern == "" {
		pattern = b.of.pattern()
	}
	broken := b.run(d)
	return newRule(t, pattern, func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		// Where two calls are made to meet, every other call is right, so that no second
		// fault hides the first.
		if m != nil && b.of != "" && !m.has(ctx) {
			right := b.right
			if right == "" {
				right = b.of
			}
			return right.run(ctx, d, c, b.of, args)
		}
		a, err := broken(ctx, c, args)
		// What a replaced text may fail with is a rule that the fault breaks. Anything else
		// is a text that is wrong.
		if code := failureCode(err); code != "" && code != uniqueViolation && code != deadlockDetected {
			die(fmt.Sprintf("a failure of the database that is not its fault: %v", err))
		}
		return a, err
	})
}

// says runs another text.
func (s stated) says(text stated) breakage {
	return breakage{of: s, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			return text.run(ctx, d, c, s, args)
		}
	}}
}

// without runs the statement with a part of it left out, and instead one with another
// part in its place.
func (s stated) without(part string) breakage     { return s.says(s.with(part, "")) }
func (s stated) instead(part, by string) breakage { return s.says(s.with(part, by)) }

// skipped answers that a statement affected n rows, and does not run it.
func (s stated) skipped(n int64) breakage {
	return breakage{of: s, run: func(db) replacement {
		return func(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) {
			return answer{affected: n}, nil
		}
	}}
}

// split makes a look and a write of one statement, and lets somebody come between. The
// write runs when the look found a row.
func (s stated) split(look, write stated) breakage {
	return breakage{of: s, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := look.run(ctx, d, c, s, args)
			if err != nil || len(found.rows) == 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			return write.run(ctx, d, c, s, args)
		}
	}}
}

// then runs the statement as it is, and lets somebody come after it.
func (s stated) then() breakage {
	return breakage{of: s, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			a, err := s.run(ctx, d, c, s, args)
			comeBetween(ctx, c)
			return a, err
		}
	}}
}

// comeBetween is the point between the two halves of a broken statement: the seam of the
// suite, or the call that this one meets.
func comeBetween(ctx context.Context, c *wrappedConn) {
	if m := meetingOf(ctx); m != nil {
		m.pause()
		return
	}
	c.w.between()
}

// meeting makes two calls overlap that a suite starts at once, in a store that claims to
// be atomic: the first call of the wrong method has made its look, the first one of its
// rival runs from beginning to end, and the wrong one writes. Where a method races itself,
// two calls look before either writes. Every other call waits until then, so nothing
// depends on the scheduler.
type meeting struct {
	tb           testing.TB
	wrong, rival string
	when         func(m *meeting, ctx context.Context) bool // which calls of the wrong method count; nil for all

	mu                         sync.Mutex
	key                        string // of the two; the first to come decides
	chosen                     bool
	calls, looks, writes       int
	rivalCame                  bool
	looked, ran, over, arrived chan struct{}
	limit                      time.Duration
	die                        func(why string)
}

// die ends the process, as a panic does, with a word that mutant.Run takes for another
// death than the one it wants. A panic in a driver would run into the locks that
// database/sql holds around it, and never end.
func die(why string) {
	fmt.Fprintf(os.Stderr, "panic: %s\n", why)
	os.Exit(2)
}

func newMeeting(tb testing.TB, wrong, rival string) *meeting {
	return &meeting{
		tb: tb, wrong: wrong, rival: rival, limit: overlapLimit, die: die,
		looked: make(chan struct{}), ran: make(chan struct{}), over: make(chan struct{}), arrived: make(chan struct{}),
	}
}

type meetingKey struct{}

func meetingOf(ctx context.Context) *meeting {
	m, _ := ctx.Value(meetingKey{}).(*meeting) //nolint:errcheck // nil for a call that meets nobody
	return m
}

// has reports whether a call is one of the two that are wrong.
func (m *meeting) has(ctx context.Context) bool { return meetingOf(ctx) == m }

// need is how many calls of the wrong method take part.
func (m *meeting) need() int {
	if m.wrong == m.rival {
		return 2
	}
	return 1
}

// wait ends the process when the other call never comes: a child that ends so has caught
// nothing.
func (m *meeting) wait(on <-chan struct{}) {
	select {
	case <-on:
	case <-time.After(m.limit):
		m.die(noOverlap)
	}
}

// startedTogether reports whether the caller is one of those that a suite starts at once.
func startedTogether() bool {
	pc := make([]uintptr, 48)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, "test.together.") || strings.Contains(frame.Function, "mutant.Concurrent.") {
			return true
		}
		if !more {
			return false
		}
	}
}

// join is called at the begin of a method and returns the context it goes on with, and
// what it calls at its end.
func (m *meeting) join(ctx context.Context, method, key string) (context.Context, func()) {
	free := func() {}
	if m == nil || method != m.wrong && method != m.rival || !startedTogether() {
		return ctx, free
	}
	if method == m.wrong && m.when != nil && !m.when(m, ctx) {
		return ctx, free
	}
	m.mu.Lock()
	if !m.chosen {
		m.chosen, m.key = true, key
	}
	switch {
	case key != m.key:
		m.mu.Unlock()
		return ctx, free
	case method == m.wrong && m.calls < m.need():
		m.calls++
		m.mu.Unlock()
		return context.WithValue(ctx, meetingKey{}, m), func() { m.count(&m.writes, m.over) }
	case method == m.rival && m.wrong != m.rival && !m.rivalCame:
		m.rivalCame = true
		close(m.arrived)
		m.mu.Unlock()
		m.wait(m.looked)
		return ctx, func() { close(m.ran) }
	}
	m.mu.Unlock()
	m.wait(m.over)
	return ctx, free
}

// count opens a gate when the last of the wrong calls has come.
func (m *meeting) count(n *int, gate chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	*n++
	if *n == m.need() {
		close(gate)
	}
}

func (m *meeting) pause() {
	m.count(&m.looks, m.looked)
	if m.wrong == m.rival {
		m.wait(m.looked)
		return
	}
	m.wait(m.ran)
}

// Under a loose wrapper a unit is a list of statements: each is seen at once by everybody,
// and a rollback takes back nothing. For every other call it is a unit still.
func TestWrapper_LooseUnitsCommitEachStatement(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		for name, loose := range map[string]bool{"loose": true, "of another call": false} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				p := d.migrated(t, options{conns: 2})
				p.w.loose = func(context.Context) bool { return loose }
				seen := -1
				err := p.handle(t).Atomic(t.Context(), func(ctx context.Context, q sqlstore.DBTX) error {
					for _, subject := range []string{"first", "second"} {
						if _, err := q.ExecContext(ctx, d.marks(`INSERT INTO goauth_subjects (subject, rev) VALUES (?, 1)`), subject); err != nil {
							return err
						}
						if seen < 0 {
							seen = p.count(t, "goauth_subjects") //nolint:contextcheck // on the other connection
						}
					}
					return errInjected
				})
				want := map[bool][2]int{true: {1, 2}, false: {0, 0}}[loose]
				if left := p.count(t, "goauth_subjects"); !errors.Is(err, errInjected) || seen != want[0] || left != want[1] {
					t.Errorf("error %v, %d rows seen after the first statement and %d after the rollback, want %v", err, seen, left, want)
				}
			})
		}
	})
}

// A caller's own transaction begins without a lock on SQLite. A machine that is slow at
// that moment is no proof that the call waits for the unit that is held.
func TestWrapper_ADeferredBeginIsNoWait(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"BeginTx": false, "BEGIN IMMEDIATE": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := onSQLite.migrated(t, options{})
			reached, resume := make(chan struct{}), make(chan struct{})
			p.w.on(func(_ context.Context, e event) error {
				if e.phase == before && e.kind == begin {
					close(reached)
					<-resume
				}
				return nil
			})
			call := started(func() error {
				if want {
					return p.handle(t).Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error { return nil })
				}
				tx, err := p.BeginTx(t.Context(), nil)
				if err != nil {
					return err
				}
				return tx.Rollback()
			})
			<-reached
			e, waits := p.w.unfinished()
			close(resume)
			if err := call.wait(t); err != nil || waits != want {
				t.Errorf("at %s the call counts as waiting: %v, want %v; its error: %v", describe(e), waits, want, err)
			}
		})
	}
}

func TestMeeting_FailsWhenNobodyComes(t *testing.T) {
	t.Parallel()
	for _, rival := range []string{"Create", "Advance"} {
		m, why := newMeeting(t, "Create", rival), ""
		m.limit, m.die = 10*time.Millisecond, func(text string) { why = text }
		m.pause()
		if why != noOverlap {
			t.Errorf("a call that nobody met ended with %q, want %q", why, noOverlap)
		}
	}
	m := newMeeting(t, "Create", "Create")
	if err := together(2, func(int) error { m.pause(); return nil }); err != nil {
		t.Error(err)
	}
}

// variant is one broken store.
type variant struct {
	name, fails string
	breaks      []breakage
	sessionFault
	method string // whose seam it needs, when the method is atomic in the shipped store

	wrong, rival string // two methods that meet; the first one is declared atomic
	when         func(m *meeting, ctx context.Context) bool
	expects      string // the failure of the database that the fault is
	hidden       bool   // on SQLite, where one writer at a time hides it
}

// uniqueViolation is what both databases answer to a second row for a unique key.
const uniqueViolation = "23505"

// failureCode is the code of a failure of either database, "" for what is no failure of
// one.
func failureCode(err error) string {
	switch {
	case err == nil || errors.Is(err, errInjected) || errors.Is(err, context.Canceled):
		return ""
	case sqlState(err) != "":
		return sqlState(err)
	case strings.Contains(err.Error(), "UNIQUE constraint failed"):
		return uniqueViolation
	}
	return "unknown"
}

// strict ends the process when the database fails in a way that the fault does not name:
// a text that does not parse, or a wrong number of arguments, is no broken rule.
func (v *variant) strict(p *pool) {
	p.w.on(func(_ context.Context, e event) error {
		if code := failureCode(e.err); e.phase == after && code != "" && code != v.expects {
			die(fmt.Sprintf("%s: a failure of the database that is not its fault: %s: %v", v.name, describe(e), e.err))
		}
		return nil
	})
}

// fault prepares what one run of a suite needs.
func (v *variant) fault() *sessionFault {
	f := v.sessionFault
	f.opened = v.strict
	var m *meeting
	if v.wrong != "" {
		f.meet = func(t *testing.T) *meeting {
			if m == nil {
				m = newMeeting(t, v.wrong, v.rival)
				m.when = v.when
			}
			return m
		}
	} else {
		f.meet = func(*testing.T) *meeting { return nil }
	}
	f.rules = func(t *testing.T, d db) []*rule {
		t.Helper()
		rules := make([]*rule, len(v.breaks))
		for i, b := range v.breaks {
			rules[i] = b.rule(t, d, f.meet(t))
		}
		return rules
	}
	return &f
}

// atomic is what a harness declares: the shipped list, without the method whose seam the
// fault needs, and with one that is not atomic and says so.
func (v *variant) atomic(shipped []string) []string {
	list := slices.DeleteFunc(slices.Clone(shipped), func(m string) bool { return m == v.method })
	if v.wrong != "" && v.wrong != "Find" && !slices.Contains(list, v.wrong) { // Find is no raced method
		list = append(list, v.wrong)
	}
	return list
}

type suiteOf func(d db, atomic []string, f *sessionFault) func(t *testing.T)

// mutantsOf returns the broken stores for one database.
func mutantsOf(d db, suite suiteOf, atomic []string, variants []variant) []mutant.Mutant {
	var out []mutant.Mutant
	for i := range variants {
		v := &variants[i]
		if v.hidden && d.dialect == sqlstore.SQLite {
			continue
		}
		out = append(out, mutant.Mutant{Name: v.name, Fails: v.fails, Suite: func(t *testing.T) { suite(d, v.atomic(atomic), v.fault())(t) }})
	}
	return out
}

func text(name, fails string, breaks ...breakage) variant {
	return variant{name: name, fails: fails, breaks: breaks}
}

// seamed is a variant in which the competitor of the suite runs inside a statement, whose
// unit takes no lock and nothing back.
func seamed(name, fails, method string, breaks ...breakage) variant {
	return variant{name: name, fails: fails, method: method, breaks: breaks, sessionFault: sessionFault{loose: true, inside: true}}
}

// met is a variant whose method is declared atomic, and meets a rival.
func met(name, fails, wrong, rival string, breaks ...breakage) variant {
	v := around(name, fails, func(*brokenSessions) {})
	v.wrong, v.rival, v.breaks, v.loose = wrong, rival, breaks, true
	return v
}

// around is a variant in which a call or its answer changes on the way.
func around(name, fails string, edit func(s *brokenSessions)) variant {
	return variant{name: name, fails: fails, sessionFault: sessionFault{sessions: func(s *sqlstore.SessionStore, p *pool) session.Store {
		b := &brokenSessions{SessionStore: s, p: p}
		edit(b)
		return b
	}}}
}

// folded and padded compare a column as a collation does that knows no case, and as one
// that fills up with spaces.
func folded(column, argument string) (string, string) {
	return column + " = " + argument, "lower(" + column + ") = lower(" + argument + ")"
}

func padded(column, argument string) (string, string) {
	return column + " = " + argument, "rtrim(" + column + ") = rtrim(" + argument + ")"
}

const onLookup = `FROM goauth_session_tokens t JOIN`

// lookupBy runs a Lookup over the first digests that take allows, with its two texts: how
// the tables are joined, and how a digest is compared.
func lookupBy(join string, take int, where func(d db, marks string) string) breakage {
	return breakage{pattern: onLookup, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			args = args[:min(len(args), take)]
			pick := make([]int, len(args))
			for i := range pick {
				pick[i] = i
			}
			head, _, _ := strings.Cut(string(familyByDigest), " FROM ")
			marks := strings.TrimSuffix(strings.Repeat("?, ", len(args)), ", ")
			return c.answer(ctx, d.marks(head+` FROM goauth_session_tokens t `+join+` goauth_families f ON f.family = t.family WHERE `+where(d, marks)), args, pick...)
		}
	}}
}

func byDigest(_ db, marks string) string { return `t.digest IN (` + marks + `)` }

// byFoldedDigest compares the letters of one digest without their case.
func byFoldedDigest(d db, marks string) string {
	if d.dialect == sqlstore.Postgres {
		return `lower(encode(t.digest, 'escape')) = lower(encode(` + marks + `, 'escape'))`
	}
	return `lower(hex(CAST(lower(CAST(t.digest AS TEXT)) AS BLOB))) = lower(hex(CAST(lower(CAST(` + marks + ` AS TEXT)) AS BLOB)))`
}

// lookupTwice reads the token, lets somebody come between, and reads the family.
var lookupTwice = breakage{pattern: onLookup, run: func(d db) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		columns := make([]string, strings.Count(allFamilyColumns, ",")+strings.Count(sessionColumns, ",")+2)
		row, err := c.all(ctx, d.marks(`SELECT `+sessionColumns+`, family FROM goauth_session_tokens WHERE digest = ?`), args[0].Value)
		if err != nil || len(row.rows) == 0 {
			return answer{columns: columns}, err
		}
		comeBetween(ctx, c)
		last := len(row.rows[0]) - 1
		family, err := c.all(ctx, d.marks(`SELECT `+allFamilyColumns+` FROM goauth_families WHERE family = ?`), row.rows[0][last])
		if err != nil || len(family.rows) == 0 {
			return answer{columns: columns}, err
		}
		return answer{columns: columns, rows: [][]driver.Value{append(family.rows[0], row.rows[0][:last]...)}}, nil
	}
}}

// sessionTexts are the rules of the statements, each left out once.
func sessionTexts() []variant {
	ofSubject := func(change func(column, argument string) (string, string)) []breakage {
		part, by := change("subject", ":subject")
		return []breakage{lockFamilies.instead(part, by), purgeTokens.instead(part, by), purgeFamilies.instead(part, by)}
	}
	foldSubject := func(s stated) breakage { return s.instead(folded("subject", ":subject")) }
	return []variant{
		text("CreateIgnoresTombstone", "PurgeLeavesTombstone", lockUnpurged.without(" WHERE goauth_subjects.purged_at IS NULL")),
		text("CreateLosesToken", "CreateThenGetAndLookup", putTokenRow.skipped(1)),
		text("TombstoneFoldsSubject", "SubjectsCompareAsBytes", lockUnpurged.instead("VALUES (:subject, 1)",
			"SELECT CAST(:subject AS TEXT), 1 WHERE NOT EXISTS (SELECT 1 FROM goauth_subjects p WHERE lower(p.subject) = lower(:subject) AND p.purged_at IS NOT NULL)")),
		text("LookupFoldsCase", "LookupComparesBytes", lookupBy("JOIN", 1, byFoldedDigest)),
		text("LookupReadsFirstDigestOnly", "LookupMatchesAnyDigest", lookupBy("JOIN", 1, byDigest)),

		text("ActivateClearsNewestSuccessor", "ActivateRotation", clearOlder.without(" AND generation < :generation")),
		text("ActivateKeepsOldSuccessors", "ActivateRotation", clearOlder.instead("generation < :generation", "generation < 0")),
		text("ActivateKeepsOldStamp", "ActivateRotation", raise.without(", fingerprint = :fingerprint")),
		text("ActivateExpiredFamily", "ActivateRotation", lockFamily.instead("generation, expires_at", "generation, 9000000000000000000")),
		text("ActivateIgnoresRevoke", "ActivateAfterRevoke", activateMint.without(" AND state = 1"),
			lockFamily.instead("subject, state,", "subject, CASE WHEN state = 3 THEN 1 ELSE state END,")),
		text("ActivateLate", "ActivateMintDeadline", activateMint.instead("activate_by > :now", "activate_by >= :now")),
		text("ActivateMatchesGeneration", "ActivateMatchesDigest", promotePending.without("digest = :digest AND ")),
		text("ActivateTwice", "ActivateMint", promotePending.instead("state = 2", "state IN (2, 3)")),

		text("RekeyExpiredFamily", "RekeyRefused", rekeyFamily.without(" AND expires_at > :at")),
		text("RekeyFoldsSubject", "SubjectsCompareAsBytes", foldSubject(rekeyFamily)),
		text("RekeyIgnoresGeneration", "RekeyRefused", rekeyFamily.without(" AND generation = :generation")),
		text("RekeyIgnoresSubject", "RekeyRefused", rekeyFamily.without(" AND subject = :subject")),
		text("RekeyMovesExpiry", "Rekey", rekeyFamily.instead("last_seen_at = :now", "last_seen_at = :now, expires_at = expires_at + 1000000")),
		text("RekeyKeepsPendingRow", "Rekey", dropForRekey.instead("state IN (1, 2)", "state = 1")),
		text("RekeyKeepsRowsInsideWindow", "Rekey", dropForRekey.without(" OR rotated_at >= :since")),
		text("RekeyWindowExclusive", "Rekey", dropForRekey.instead("rotated_at >= :since", "rotated_at > :since")),
		text("RekeyKeepsTheMethods", "Rekey", rekeyFamily.instead("methods = :methods", "methods = coalesce(methods, :methods)")),
		text("RekeyAddsToTheMethods", "Rekey", rekeyFamily.instead("methods = :methods",
			"methods = substr(:methods, 1, length(:methods) - 1) || ',' || substr(methods, 2)")),

		text("RevokeFoldsSubject", "SubjectsCompareAsBytes", foldSubject(revokeFamily)),
		text("RevokePadsSubject", "SubjectsCompareAsBytes", revokeFamily.instead(padded("subject", ":subject"))),
		text("RevokeIgnoresSubject", "Revoke", revokeFamily.without(" AND subject = :subject")),
		text("RevokeKeepsAttrs", "Revoke", revokeFamily.without(", attrs = NULL")),
		text("RevokeKeepsSuccessors", "Revoke", clearFamily.skipped(0)),
		text("RevokeSkipsPending", "Revoke", revokeFamily.instead("state IN (1, 2)", "state = 2")),
		text("RevokePerTokenRow", "Revoke", revokeFamily.says(`UPDATE goauth_session_tokens SET state = 3, rotated_at = :now WHERE family = :family AND state = 1 `+
			`AND family IN (SELECT family FROM goauth_families WHERE subject = :subject)`)),
		text("RevokeSubjectClearsTombstone", "PurgeLeavesTombstone", stated(strings.Replace(lockSubject, "?", ":subject", 1)).instead("rev + 1", "rev + 1, purged_at = NULL")),
		text("RevokeSubjectFoldsExcept", "SubjectsCompareAsBytes", revokeFamilies.instead("family <> :except", "lower(family) <> lower(:except)")),
		text("RevokeSubjectFoldsSubject", "SubjectsCompareAsBytes", foldSubject(revokeFamilies)),
		text("RevokeSubjectIgnoresExcept", "RevokeSubject", revokeFamilies.without(" AND family <> :except")),
		text("RevokeSubjectSkipsPending", "RevokeSubject", revokeFamilies.instead("state IN (1, 2)", "state = 2")),
		text("RevokeSubjectSkipsRotationInFlight", "RevokeSubject", revokeFamilies.instead("state IN (1, 2)", "(state = 1 OR state = 2 AND NOT EXISTS "+
			"(SELECT 1 FROM goauth_session_tokens t WHERE t.family = goauth_families.family AND t.state = 2))")),

		text("RotateKeepsStalePending", "RotateTable/CurrentIsRotated", dropPending.skipped(0)),
		text("RotateMarksOldRotated", "RotateTable/CurrentIsRotated", setSuccessor.instead("successor = :successor", "successor = :successor, state = 3, rotated_at = created_at")),
		text("EraseCountsEveryRow", "EraseSuccessorsCountsWhatItDropped", eraseFamily.without(" AND successor IS NOT NULL")),
		text("EraseIgnoresInstant", "EraseSuccessors", familiesToErase.without(" AND rotated_at < :before"), eraseFamily.without(" AND rotated_at < :before")),
		text("EraseTouchesCurrentRow", "EraseSuccessors", familiesToErase.instead("state = 3 AND rotated_at < :before", "(state = 1 OR rotated_at < :before)"),
			eraseFamily.instead("state = 3 AND rotated_at < :before", "(state = 1 OR rotated_at < :before)")),

		text("ListFoldsSubject", "SubjectsCompareAsBytes", foldSubject(liveFamilies)),
		text("ListIgnoresExpiry", "List", liveFamilies.without(" AND expires_at > :now")),
		text("ListReturnsPending", "List", liveFamilies.instead("state = 2", "state IN (1, 2)")),
		text("PurgeFoldsSubject", "SubjectsCompareAsBytes", ofSubject(folded)...),
		text("PurgePadsSubject", "SubjectsCompareAsBytes", ofSubject(padded)...),
		// A token without its family shows to a Lookup that asks for no family.
		text("PurgeKeepsTokens", "PurgeLeavesTombstone", purgeTokens.skipped(0), lookupBy("LEFT JOIN", 9, byDigest)),
		text("PurgeSkipsRevoked", "PurgeLeavesTombstone", lockFamilies.instead("state = 3", "generation = generation"),
			purgeTokens.instead("subject = :subject", "subject = :subject AND state <> 3"), purgeFamilies.instead("subject = :subject", "subject = :subject AND state <> 3")),
		text("SetAttrsIgnoresRevision", "SetAttrs", writeAttrs.without(" AND attrs_rev = :revision")),
		text("SetAttrsOnRevoked", "SetAttrs", writeAttrs.instead("state = 2", "state IN (2, 3)")),
		text("TouchMovesBack", "Touch", touchFamily.without(" AND last_seen_at < :before")),
		text("TouchMovesEndedFamily", "Touch", touchFamily.without(" AND state = 2")),
	}
}

// remembered is a look whose rows a later statement of the same call uses.
type remembered struct {
	mu   sync.Mutex
	rows [][]driver.Value
}

func (r *remembered) keep(a answer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows = a.rows
}

func (r *remembered) each(run func(row []driver.Value) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		if err := run(row); err != nil {
			return err
		}
	}
	return nil
}

// sessionSplits are the methods that decide in one statement and write in another.
func sessionSplits() []variant {
	overwrite := putFamily.with("DO NOTHING", "DO UPDATE SET subject = excluded.subject, state = excluded.state, generation = excluded.generation, methods = excluded.methods, "+
		"proofs = excluded.proofs, fingerprint = excluded.fingerprint, attrs = excluded.attrs")
	create := breakage{of: putFamily, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT 1 FROM goauth_families WHERE family = :family`).run(ctx, d, c, putFamily, args)
			if err != nil || len(found.rows) > 0 {
				return answer{}, err
			}
			comeBetween(ctx, c)
			return overwrite.run(ctx, d, c, putFamily, args)
		}
	}}
	tombstoneFirst := breakage{of: lockUnpurged, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := stated(`SELECT 1 FROM goauth_subjects WHERE subject = :subject AND purged_at IS NOT NULL`).run(ctx, d, c, lockUnpurged, args)
			if err != nil || len(found.rows) > 0 {
				return answer{columns: []string{"rev"}}, err
			}
			comeBetween(ctx, c)
			return lockUnpurged.with(" WHERE goauth_subjects.purged_at IS NULL", "").run(ctx, d, c, lockUnpurged, args)
		}
	}}
	// The state of the family is looked at once, and the tokens and the family are written
	// as if it were that still.
	activate := []breakage{lockFamily.then(), activateMint.without(" AND state = 1"), promotePending.without(" AND state = 2")}
	rekey := rekeyFamily.split(`SELECT 1 FROM goauth_families WHERE family = :family AND subject = :subject AND state = 2 AND generation = :generation AND expires_at > :at`,
		rekeyFamily.with(" AND subject = :subject AND state = 2 AND generation = :generation AND expires_at > :at", ""))
	setAttrs := writeAttrs.split(`SELECT 1 FROM goauth_families WHERE family = :family AND state = 2 AND attrs_rev = :revision AND expires_at > :now`,
		writeAttrs.with(" AND state = 2 AND attrs_rev = :revision AND expires_at > :now", ""))
	touch := touchFamily.split(`SELECT 1 FROM goauth_families WHERE family = :family AND state = 2 AND last_seen_at < :before`,
		touchFamily.with(" AND state = 2 AND last_seen_at < :before", ""))
	revoke := revokeFamily.split(`SELECT 1 FROM goauth_families WHERE family = :family AND subject = :subject AND state IN (1, 2)`,
		revokeFamily.with(" AND subject = :subject AND state IN (1, 2)", ""))
	// These two write only over what they looked at, and so miss what changed.
	stale := func(s stated, look string) breakage {
		return breakage{of: s, run: func(d db) replacement {
			return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				found, err := stated(look).run(ctx, d, c, s, args)
				if err != nil {
					return answer{}, err
				}
				comeBetween(ctx, c)
				var all answer
				for _, row := range found.rows {
					n, writeErr := c.exec(ctx, d.marks(`UPDATE goauth_families SET state = 3, revoked_at = ?, attrs = NULL WHERE family = ? AND state = ?`), args[0].Value, row[0], row[1])
					all.affected, err = all.affected+n, errors.Join(err, writeErr)
				}
				return all, err
			}
		}}
	}
	revokeStale := stale(revokeFamily, `SELECT family, state FROM goauth_families WHERE family = :family AND subject = :subject AND state IN (1, 2)`)
	revokeSubjectStale := stale(revokeFamilies, `SELECT family, state FROM goauth_families WHERE subject = :subject AND family <> :except AND state IN (1, 2)`)
	erase := []breakage{familiesToErase.then(), eraseFamily.without(" AND rotated_at < :before")}

	// Purge deletes the families that it saw before it had any lock.
	var seen remembered
	purgeSeen := func(s stated, where string) breakage {
		return breakage{of: s, run: func(d db) replacement {
			return func(ctx context.Context, c *wrappedConn, _ []driver.NamedValue) (answer, error) {
				return answer{}, seen.each(func(row []driver.Value) error {
					_, err := c.exec(ctx, d.marks(where), row[0])
					return err
				})
			}
		}}
	}
	purge := []breakage{
		{of: purgeSubject, run: func(d db) replacement {
			return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				found, err := stated(`SELECT family FROM goauth_families WHERE subject = :subject`).run(ctx, d, c, purgeSubject, args)
				if err != nil {
					return answer{}, err
				}
				seen.keep(found)
				comeBetween(ctx, c)
				return purgeSubject.run(ctx, d, c, purgeSubject, args)
			}
		}},
		lockFamilies.skipped(0),
		purgeSeen(purgeTokens, `DELETE FROM goauth_session_tokens WHERE family = ?`), purgeSeen(purgeFamilies, `DELETE FROM goauth_families WHERE family = ?`),
	}
	// A rotation that runs meanwhile holds the family and wants the token that is deleted.
	wrongOrder := []breakage{
		{of: lockFamilies, run: func(d db) replacement {
			return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
				a, err := purgeTokens.run(ctx, d, c, lockFamilies, args)
				comeBetween(ctx, c)
				return a, err
			}
		}},
		purgeTokens.skipped(0),
	}
	// It takes its turn only when the holder does not rotate.
	losing := breakage{of: revokeFamily, run: func(d db) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			generation := func() (any, error) {
				found, err := stated(`SELECT generation FROM goauth_families WHERE family = :family AND subject = :subject AND state IN (1, 2)`).run(ctx, d, c, revokeFamily, args)
				if err != nil || len(found.rows) == 0 {
					return int64(0), err
				}
				return found.rows[0][0], nil
			}
			read, err := generation()
			if err != nil {
				return answer{}, err
			}
			if read.(int64) < 2 { //nolint:errcheck // the column is an integer
				return revokeFamily.run(ctx, d, c, revokeFamily, args) // nobody rotates it
			}
			for deadline := time.Now().Add(overlapLimit); ; time.Sleep(time.Millisecond) {
				now, err := generation()
				if err != nil || now != read {
					return answer{}, err
				}
				if time.Now().After(deadline) {
					die(noOverlap)
				}
			}
		}
	}}

	const loses = "InterleavedPurge/Rotate"
	purges := seamed("PurgeDeletesTokensFirst", loses, "Purge", wrongOrder...)
	purges.loose, purges.hidden, purges.expects = false, true, deadlockDetected
	kept := variant{name: "CreateKeepsFamilyOnDuplicateDigest", fails: "CreateDuplicateLeavesNothing", sessionFault: sessionFault{loose: true}}
	lookups := met("LookupRacesUndeclared", "ConcurrentLookup_OneSnapshot", "Lookup", "Rekey", lookupTwice)
	lookups.when = func(m *meeting, _ context.Context) bool {
		// The re-keys begin once every reader has found the first head.
		select {
		case <-m.arrived:
			return true
		default:
			return false
		}
	}
	rotations := met("ActivateOfARotationDeclaredAtomic", "ConcurrentActivate_OneWinner/Rotation", "Activate", "Activate", activate...)
	rotations.sessions = func(s *sqlstore.SessionStore, p *pool) session.Store {
		return &brokenSessions{SessionStore: s, p: p, rotations: true}
	}
	touches := met("TouchRacesUndeclared", "ConcurrentTouch_LatestWins", "Touch", "the latest Touch", touch)
	return []variant{
		seamed("CreateReadThenWrite", "InterleavedCreate/SameFamily", "Create", create),
		met("CreateRacesUndeclared", "ConcurrentCreate_OneWinner", "Create", "Create", create),
		seamed("CreateChecksTombstoneFirst", "InterleavedCreate/Purge", "Create", tombstoneFirst),
		kept,
		seamed("LookupInTwoReads", "InterleavedLookup/Rekey", "Lookup", lookupTwice),
		lookups,
		seamed("ActivateReadThenWrite", "InterleavedActivate/RevokeSubject", "Activate", activate...),
		met("ActivateRacesUndeclared", "ConcurrentActivate_OneWinner", "Activate", "Activate", activate...),
		rotations,
		seamed("RekeyReadThenWrite", "InterleavedRekey/Rekey", "Rekey", rekey),
		met("RekeyRacesUndeclared", "ConcurrentRekey_OneWinner", "Rekey", "Rekey", rekey),
		seamed("RevokeWritesStaleRecord", "InterleavedRevoke/Activate", "Revoke", revokeStale),
		met("RevokeRacesUndeclared", "ConcurrentRevoke_OneWinner", "Revoke", "Revoke", revoke),
		{name: "RevokeLosesToRotation", fails: "RevokeWinsAgainstARotationLoop", breaks: []breakage{losing}, sessionFault: sessionFault{loose: true}},
		seamed("RevokeSubjectWritesStaleRecords", "InterleavedRevokeSubject/Activate", "RevokeSubject", revokeSubjectStale),
		met("RevokeSubjectRacesUndeclared", "ConcurrentRevokeSubject_LeavesNothingLive", "RevokeSubject", "Activate", revokeSubjectStale),
		seamed("RotateReadModifyWrite", "InterleavedRotate/TwoFirstRotations", "Rotate", tokensToDecide.then()),
		met("RotateRacesUndeclared", "ConcurrentRotate_OneSuccessor", "Rotate", "Rotate", tokensToDecide.then()),
		seamed("EraseWithoutRecheck", "InterleavedEraseSuccessors/Activate", "EraseSuccessors", erase...),
		met("EraseRacesUndeclared", "ConcurrentEraseSuccessors_KeepsLaterOnes", "EraseSuccessors", "Activate", erase...),
		purges,
		met("PurgeRacesUndeclared", "ConcurrentPurge_LeavesNothing", "Purge", "Create", purge...),
		seamed("SetAttrsReadThenWrite", "InterleavedSetAttrs/SetAttrs", "SetAttrs", setAttrs),
		met("SetAttrsRacesUndeclared", "ConcurrentSetAttrs_OneWinner", "SetAttrs", "SetAttrs", setAttrs),
		seamed("TouchReadThenWrite", "InterleavedTouch/Touch", "Touch", touch),
		touches,
	}
}

// brokenSessions is the shipped store with something around it.
type brokenSessions struct {
	*sqlstore.SessionStore
	p *pool
	m *meeting

	instant func(method string, now time.Time) time.Time
	stores  func(r *session.Record, t *session.TokenRow)
	unknown bool // a Lookup of an unknown digest answers nothing and no error
	attrs   bool // a List reads the attributes too
	asks    func(r *session.Rotation, now *time.Time, f *session.Record, presented *session.TokenRow)
	rotated func(r *session.Rotation, now time.Time, f *session.Record, presented *session.TokenRow, got *session.RotateResult)

	rotations bool // an Activate meets another one only when it ends a rotation

	revokesUnbound session.Store // where the Create of a bound store runs
}

func (s *brokenSessions) at(method string, now time.Time) time.Time {
	if s.instant == nil {
		return now
	}
	return s.instant(method, now)
}

func (s *brokenSessions) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	ctx, leave := s.m.join(ctx, "Create", "")
	defer leave()
	if s.stores != nil {
		r.Proofs = slices.Clone(r.Proofs)
		s.stores(&r, &t)
	}
	if s.revokesUnbound != nil {
		return s.revokesUnbound.Create(ctx, r, t, now)
	}
	return s.SessionStore.Create(ctx, r, t, s.at("Create", now))
}

func (s *brokenSessions) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	if s.rotations && startedTogether() {
		if f, err := s.Get(ctx, a.Family); err != nil || f.State == session.StatePending {
			return s.SessionStore.Activate(ctx, a, now)
		}
	}
	ctx, leave := s.m.join(ctx, "Activate", "")
	defer leave()
	return s.SessionStore.Activate(ctx, a, s.at("Activate", now))
}

func (s *brokenSessions) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	ctx, leave := s.m.join(ctx, "Lookup", "")
	defer leave()
	r, t, err := s.SessionStore.Lookup(ctx, digests)
	if s.unknown && errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	return r, t, err
}

func (s *brokenSessions) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	ctx, leave := s.m.join(ctx, "Rekey", "")
	defer leave()
	return s.SessionStore.Rekey(ctx, k, s.at("Rekey", now))
}

func (s *brokenSessions) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	ctx, leave := s.m.join(ctx, "Revoke", "")
	defer leave()
	return s.SessionStore.Revoke(ctx, subject, family, s.at("Revoke", now))
}

func (s *brokenSessions) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	ctx, leave := s.m.join(ctx, "RevokeSubject", "")
	defer leave()
	return s.SessionStore.RevokeSubject(ctx, subject, except, s.at("RevokeSubject", now))
}

func (s *brokenSessions) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	ctx, leave := s.m.join(ctx, "Rotate", "")
	defer leave()
	now = s.at("Rotate", now)
	if now.IsZero() || s.asks == nil && s.rotated == nil {
		return s.SessionStore.Rotate(ctx, r, now)
	}
	f, presented, err := s.SessionStore.Lookup(ctx, []keyring.Digest{r.Presented})
	if errors.Is(err, store.ErrNotFound) || f.Family != r.Family { // the token is of no family, or of another one
		presented = session.TokenRow{}
		f, err = s.Get(ctx, r.Family)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return session.RotateResult{}, err
	}
	if s.asks != nil {
		s.asks(&r, &now, &f, &presented)
	}
	got, err := s.SessionStore.Rotate(ctx, r, now)
	if err == nil && s.rotated != nil {
		s.rotated(&r, now, &f, &presented, &got)
	}
	return got, err
}

func (s *brokenSessions) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	ctx, leave := s.m.join(ctx, "EraseSuccessors", "")
	defer leave()
	return s.SessionStore.EraseSuccessors(ctx, s.at("EraseSuccessors", before))
}

func (s *brokenSessions) Touch(ctx context.Context, family string, seen time.Time) error {
	method := "Touch"
	if s.m != nil && startedTogether() {
		// The latest visit of the subtest is that of its first caller. It runs once an
		// earlier one has made its look, and that one then writes over it.
		if r, err := s.Get(ctx, family); err == nil && seen.Sub(r.CreatedAt) == 32*time.Second {
			method = s.m.rival
		}
	}
	ctx, leave := s.m.join(ctx, method, "")
	defer leave()
	return s.SessionStore.Touch(ctx, family, s.at("Touch", seen))
}

func (s *brokenSessions) List(ctx context.Context, subject string, now time.Time) ([]session.Record, error) {
	list, err := s.SessionStore.List(ctx, subject, s.at("List", now))
	for i := range list {
		if s.attrs && err == nil {
			list[i], err = s.Get(ctx, list[i].Family)
		}
	}
	return list, err
}

func (s *brokenSessions) Purge(ctx context.Context, subject string, now time.Time) error {
	ctx, leave := s.m.join(ctx, "Purge", "")
	defer leave()
	return s.SessionStore.Purge(ctx, subject, s.at("Purge", now))
}

func (s *brokenSessions) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	ctx, leave := s.m.join(ctx, "SetAttrs", "")
	defer leave()
	return s.SessionStore.SetAttrs(ctx, family, rev, sealed, version, s.at("SetAttrs", now))
}

// endNow ends a family outside of the rules, as a broken decision does.
func (s *brokenSessions) endNow(family string, now time.Time) {
	if _, err := s.p.ExecContext(context.Background(), s.p.d.marks(`UPDATE goauth_families SET state = 3, revoked_at = ?, attrs = NULL WHERE family = ?`), now.UnixMicro(), family); err != nil {
		panic(err)
	}
}

func inUTC(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), at.Minute(), at.Second(), at.Nanosecond(), time.UTC)
}

func eachInstantOf(r *session.Record, edit func(time.Time) time.Time) {
	for _, at := range []*time.Time{&r.AuthTime, &r.CreatedAt, &r.ActivateBy, &r.LastSeenAt, &r.ExpiresAt, &r.RevokedAt} {
		if !at.IsZero() {
			*at = edit(*at)
		}
	}
}

// sessionsAround are the rules that no statement holds: what is encoded and decoded, the
// refusals before a statement, and the table of Rotate.
func sessionsAround() []variant {
	const tick = time.Microsecond
	type (
		rotation = session.Rotation
		record   = session.Record
		row      = session.TokenRow
		result   = session.RotateResult
	)
	stores := func(name, fails string, edit func(r *record, t *row)) variant {
		return around(name, fails, func(s *brokenSessions) { s.stores = edit })
	}
	asks := func(name, line string, edit func(r *rotation, now *time.Time, f *record, t *row)) variant {
		return around(name, "RotateTable/"+line, func(s *brokenSessions) { s.asks = edit })
	}
	// answers changes one outcome into another, and ends the family for a reuse.
	answers := func(name, line string, right, wrong session.RotateOutcome, when func(f *record, t *row) bool) variant {
		return around(name, "RotateTable/"+line, func(s *brokenSessions) {
			s.rotated = func(r *rotation, now time.Time, f *record, t *row, got *result) {
				if got.Outcome != right || !when(f, t) {
					return
				}
				if wrong == session.RotateReuseDetected {
					s.endNow(r.Family, now)
				}
				*got = result{Outcome: wrong}
			}
		})
	}
	always := func(*record, *row) bool { return true }
	clock := func(name string, edit func(now time.Time) time.Time) variant {
		return around(name, "InstantsDecideNotTheWallClock", func(s *brokenSessions) {
			s.instant = func(_ string, now time.Time) time.Time {
				if now.IsZero() {
					return now
				}
				return edit(now)
			}
		})
	}
	list := make([]variant, 0, 48)
	list = append(list,
		stores("CreateDropsStandIn", "RoundTripsEveryField", func(r *record, _ *row) { r.FederatedStandIn = false }),
		stores("CreateForcesCounters", "RoundTripsEveryField", func(r *record, _ *row) { r.AttrsRev = 1 }),
		stores("InstantsDropZone", "RoundTripsEveryField", func(r *record, _ *row) { eachInstantOf(r, inUTC) }),
		stores("InstantsCutToMillisecond", "RoundTripsEveryField", func(r *record, _ *row) {
			eachInstantOf(r, func(at time.Time) time.Time { return at.Truncate(time.Millisecond) })
		}),
		stores("ProofKindDropped", "RoundTripsEveryField", func(r *record, _ *row) {
			for i := range r.Proofs {
				r.Proofs[i].Kind = amr.PasswordInput
			}
		}),
		stores("ProofIDTruncated", "SizeFloors", func(r *record, _ *row) {
			for i := range r.Proofs {
				r.Proofs[i].ID = r.Proofs[i].ID[:min(len(r.Proofs[i].ID), 1022)]
			}
		}),
		stores("RevisionCutTo32Bits", "SizeFloors", func(r *record, _ *row) { r.AttrsRev &= 1<<32 - 1 }),
		stores("FamilyIDTruncated", "SizeFloors", func(r *record, t *row) {
			r.Family = r.Family[:min(len(r.Family), 254)]
			t.Family = r.Family
		}),
		around("LookupUnknownAnswersZero", "UnknownIsNotFound", func(s *brokenSessions) { s.unknown = true }),
		around("ListReturnsAttrs", "List", func(s *brokenSessions) { s.attrs = true }),
		clock("StoreClock", func(time.Time) time.Time { return time.Now() }),
		clock("NowDropsZone", inUTC),

		asks("RotateExpiredFamily", "EndedFamilyIsRefused", func(_ *rotation, now *time.Time, f *record, _ *row) {
			if f.Family != "" && !now.Before(f.ExpiresAt) {
				*now = f.ExpiresAt.Add(-tick)
			}
		}),
		answers("RotateUnknownIsReuse", "UnknownToken", session.RotateUnknown, session.RotateReuseDetected, always),
		answers("RotatePendingToken", "PendingTokenIsRefused", session.RotateRefused, session.RotateRotated, func(f *record, t *row) bool {
			return f.State == session.StateActive && t.State == session.TokenPending
		}),
		asks("RotateSupersedesYoungPending", "YoungPendingIsRetry", func(r *rotation, _ *time.Time, _ *record, t *row) {
			if t.State == session.TokenCurrent {
				r.PendingFor = -time.Hour
			}
		}),
		answers("RotateYoungPendingIsReuse", "YoungPendingIsRetry", session.RotateRetry, session.RotateReuseDetected, always),
		asks("RotatePendingWindowInclusive", "YoungPendingIsRetry", func(r *rotation, _ *time.Time, _ *record, t *row) {
			if t.State == session.TokenCurrent {
				r.PendingFor += tick
			}
		}),
		asks("RotateGraceZeroReplays", "NoGraceIsReuse", func(r *rotation, _ *time.Time, _ *record, _ *row) { r.Grace = max(r.Grace, time.Second) }),
		asks("RotateReplaysEarlyClock", "EarlyClockIsRefused", func(_ *rotation, now *time.Time, _ *record, t *row) {
			if t.State == session.TokenRotated && now.Before(t.RotatedAt) {
				*now = t.RotatedAt
			}
		}),
		answers("RotateEarlyClockIsReuse", "EarlyClockIsRefused", session.RotateRefused, session.RotateReuseDetected, func(f *record, t *row) bool {
			return f.State == session.StateActive && t.State == session.TokenRotated
		}),
		asks("RotateIgnoresSkew", "InsideWindowIsReplayed", func(r *rotation, now *time.Time, _ *record, t *row) {
			if t.State == session.TokenRotated && now.After(t.RotatedAt) {
				r.Skew = 0
			}
		}),
		answers("RotateErasedSuccessorIsReuse", "ErasedSuccessorIsRefused", session.RotateRefused, session.RotateReuseDetected, func(f *record, t *row) bool {
			return f.State == session.StateActive && t.State == session.TokenRotated && len(t.Successor) == 0
		}),
		asks("RotateWindowInclusive", "PastWindowIsReuse", func(r *rotation, now *time.Time, _ *record, t *row) {
			if now.Truncate(tick).Equal(t.RotatedAt.Add(r.Grace + r.Skew)) {
				*now = now.Add(-tick)
			}
		}),
		around("RotateReplaysOldSuccessor", "RotateTable/NotHeadMinusOneIsReuse", func(s *brokenSessions) {
			s.rotated = func(r *rotation, now time.Time, f *record, t *row, got *result) {
				if got.Outcome == session.RotateReuseDetected && t.Generation+1 < f.Generation && now.Before(t.RotatedAt.Add(r.Grace)) {
					*got = result{Outcome: session.RotateReplayed, Generation: f.Generation}
				}
			}
		}),
		around("RotateReplayAnswersPresentedDigest", "ReplayAnswersTheHead", func(s *brokenSessions) {
			s.rotated = func(r *rotation, _ time.Time, _ *record, _ *row, got *result) {
				if got.Outcome == session.RotateReplayed {
					got.SuccessorDigest = r.Presented
				}
			}
		}),
		around("ReplayMakesNewSuccessor", "ConcurrentReplays_SameSuccessor", func(s *brokenSessions) {
			s.rotated = func(r *rotation, _ time.Time, _ *record, _ *row, got *result) {
				if got.Outcome == session.RotateReplayed {
					got.Successor, got.SuccessorDigest = r.Successor, r.Next.Digest
				}
			}
		}),
		around("RotateReuseOnlyReported", "ReuseEndsTheFamily", func(s *brokenSessions) {
			s.rotated = func(r *rotation, _ time.Time, f *record, _ *row, got *result) {
				if got.Outcome != session.RotateReuseDetected {
					return
				}
				if _, err := s.p.ExecContext(context.Background(), s.p.d.marks(`UPDATE goauth_families SET state = 2, revoked_at = NULL, attrs = ? WHERE family = ?`), []byte(f.Attrs), r.Family); err != nil {
					panic(err)
				}
			}
		}),
	)
	for _, method := range []string{"Create", "Activate", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "List", "Purge", "SetAttrs"} {
		list = append(list, around(method+"AcceptsZeroInstant", "ZeroInstantRefused/"+method, func(s *brokenSessions) {
			s.instant = func(called string, now time.Time) time.Time {
				if called == method && now.IsZero() {
					return now.Add(time.Microsecond) // the first instant that is none
				}
				return now
			}
		}))
	}
	return list
}

// sessionsInTransactions are faulty in what a transaction of the caller's does.
func sessionsInTransactions() []variant {
	unbound := variant{name: "BoundCreateRuns", fails: "BoundHandleRefusesMintWrites"}
	unbound.bound = func(s *sqlstore.SessionStore, p *pool) session.Store {
		h, err := sqlstore.New(p.DB, p.d.dialect)
		if err != nil {
			panic(err)
		}
		outside, err := sqlstore.NewSessionStore(h)
		if err != nil {
			panic(err)
		}
		return &brokenSessions{SessionStore: s, p: p, revokesUnbound: outside}
	}
	kept := variant{name: "BoundRevokeIgnoresRollback", fails: "BoundHandleFollowsItsTransaction"}
	kept.end = func(tx *sql.Tx, err error) error { return errors.Join(err, tx.Commit()) }
	unlocked := variant{name: "RevokeSubjectWithoutSubjectLock", fails: "CreateWaitsForRevokeSubject", hidden: true}
	unlocked.breaks = []breakage{withoutLock}
	return []variant{unbound, kept, unlocked}
}

// withoutLock answers the lock of a subject and does not take it.
var withoutLock = breakage{of: stated(strings.Replace(lockSubject, "?", ":subject", 1)), run: func(db) replacement { return noLock }}

func allSessionVariants() []variant {
	return slices.Concat(sessionTexts(), sessionSplits(), sessionsAround(), sessionsQuiet(), sessionsInTransactions())
}

func sessionVariants(d db) []mutant.Mutant {
	return mutantsOf(d, sessionSuite, atomicSession, allSessionVariants())
}

func TestVariants_SessionsOnSQLite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, sessionVariants(onSQLite)...)
}

func TestVariants_SessionsOnPostgres(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	onPostgresOnly(t, sessionVariants(onPostgres))
}
