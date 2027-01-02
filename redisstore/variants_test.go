package redisstore

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// edit replaces one piece of one script, which must occur exactly once.
type edit struct {
	script   *script
	from, to string
}

func (e edit) apply() error {
	if n := strings.Count(e.script.body, e.from); n != 1 {
		return errors.New(e.script.name + ": the piece " + e.from + " does not occur exactly once")
	}
	*e.script = *newScript(e.script.name, e.script.flags, strings.Replace(e.script.body, e.from, e.to, 1))
	return nil
}

// variant is the package with one rule broken, and the test that must fail: a subtest
// of a suite, or a test of this package.
type variant struct {
	name  string
	fails string
	run   func(t *testing.T) // what the child runs
	edits []edit
}

func runFlow(t *testing.T)    { t.Helper(); flowtest.Suite(flowHarness(t, raceClient(t)))(t) }
func runCounter(t *testing.T) { t.Helper(); attempttest.Suite(counterHarness(t, raceClient(t)))(t) }
func runSession(t *testing.T) { t.Helper(); sessiontest.Suite(sessionHarness(t, raceClient(t)))(t) }

// own runs a test of this package under its own name.
func own(name string, test func(t *testing.T)) func(t *testing.T) {
	return func(t *testing.T) { t.Helper(); t.Run(name, test) }
}

func variants() []variant {
	flow := func(name, fails string, edits ...edit) variant { return variant{name, fails, runFlow, edits} }
	count := func(name, fails string, edits ...edit) variant { return variant{name, fails, runCounter, edits} }
	sess := func(name, fails string, edits ...edit) variant { return variant{name, fails, runSession, edits} }
	test := func(name, fails string, f func(*testing.T), edits ...edit) variant {
		return variant{name, fails, own(fails, f), edits}
	}
	const starved = "TestRevokeSubject_SignInsByAnotherClockCannotStarveIt_CWE613"
	const stopped, model = "TestPurge_StoppedAfterTheFirstScript", "TestStore_AgreesWithTheMemoryStore"
	const reuse, endless = "TestManager_ReuseEndsASessionThatAClockAheadRenewed", "TestFamilyWithoutALifetime_TakesNoTokenAndStillEnds"
	return []variant{
		flow("TakeIgnoresKind", "OtherKindLeavesFlowUsable", edit{takeScript, "f[1] ~= ARGV[2] or", "not f[1] or"}),
		flow("TakeIgnoresExpiry", "ExpiredIsNotFound", edit{takeScript, "not (tonumber(f[3]) > tonumber(ARGV[1]))", "false"}),
		flow("TakeAtExpiry", "ExpiryBoundary", edit{takeScript, "tonumber(f[3]) >", "tonumber(f[3]) >="}),
		flow("TakeIgnoresUse", "SecondTakeIsNotFound", edit{takeScript, "or f[2] or", "or"}),
		flow("TakeDeletesTheKey", "PutAfterTake_ErrDuplicate", edit{takeScript, "redis.call('HSET', KEYS[1], 'used_at', ARGV[1])", "redis.call('DEL', KEYS[1])"}),
		flow("PutKeepsOldFields", "PutOverExpiredID", edit{putScript, "redis.call('DEL', KEYS[1])\n", ""}),
		flow("PutOverwrites", "PutExistingID_ErrDuplicate", edit{putScript, "then return 0 end", "then end"}),
		{"TakeInTwoScripts", "InterleavedTake", runTwoStepTake, nil},

		count("HitMovesTheClose", "CloseNeverMoves", edit{hitScript, "'n', 1), f[2]}", "'n', 1), redis.call('HSET', KEYS[1], 'reset_at', ARGV[2]) and ARGV[2]}"}),
		count("HitReopensLate", "HitAtTheCloseReopens", edit{hitScript, "tonumber(f[2]) >", "tonumber(f[2]) >="}),
		{"HitInTwoScripts", "InterleavedHit", runTwoStepHit, nil},

		sess("CreateIgnoresTombstone", "PurgeLeavesTombstone", edit{createScript, "if redis.call('EXISTS', KEYS[4]) == 1 then return 'purged' end\n", ""}),
		sess("CreateIgnoresHeldDigest", "CreateDuplicateLeavesNothing", edit{createScript, "'EXISTS', KEYS[1], KEYS[2])", "'EXISTS', KEYS[1])"}),
		{"CreateLooksForTheTombstoneFirst", "InterleavedCreate", runTwoStepCreate, []edit{{createScript, "if redis.call('EXISTS', KEYS[4]) == 1 then return 'purged' end\n", ""}}},
		test("CreateIgnoresTheHold", starved, TestRevokeSubject_SignInsByAnotherClockCannotStarveIt_CWE613, edit{createScript, "if redis.call('EXISTS', KEYS[5]) == 1 then", "if false then"}),
		test("HoldEndsByTheClockOfTheSignIn", starved, TestRevokeSubject_SignInsByAnotherClockCannotStarveIt_CWE613,
			edit{createScript, "if redis.call('EXISTS', KEYS[5]) == 1 then", "if tonumber(redis.call('GET', KEYS[5]) or 0) > tonumber(ARGV[1]) then"},
			edit{revokeSubjectScript, "'SET', KEYS[2], 1,", "'SET', KEYS[2], string.format('%.0f', tonumber(ARGV[1]) + 5000000),"}),
		test("RevokeSubjectHoldsNobody", starved, TestRevokeSubject_SignInsByAnotherClockCannotStarveIt_CWE613, edit{revokeSubjectScript, "redis.call('SET', KEYS[2], 1, 'PX', ARGV[2])", ""}),
		test("RevokeSubjectHoldsOnce", "TestHold_EachRoundRenewsIt", TestHold_EachRoundRenewsIt, edit{revokeSubjectScript, "'PX', ARGV[2])", "'PX', ARGV[2], 'NX')"}),
		test("CreateForgetsByTheClock", "TestRevokeSubject_AfterASignInByAClockAhead", TestRevokeSubject_AfterASignInByAClockAhead, edit{createScript, "if redis.call('EXISTS', KEYS[i]) == 0 then", "if true then"}),
		test("CreateForgetsNothing", "TestSubjectSet_TrimsExpired", TestSubjectSet_TrimsExpired, edit{createScript, "if redis.call('EXISTS', KEYS[i]) == 0 then", "if false then"}),
		test("CreateForgetsByAnotherSession", "TestSubjectSet_ForgetsOnlyWhatTheServerDropped_CWE613", TestSubjectSet_ForgetsOnlyWhatTheServerDropped_CWE613,
			edit{createScript, "if redis.call('EXISTS', KEYS[i]) == 0 then", "if redis.call('EXISTS', KEYS[6]) == 0 then"}),
		test("SubjectSetEndsWithItsSessions", "TestServerClock_AStepShorterThanADayHidesNoSession_CWE613", TestServerClock_AStepShorterThanADayHidesNoSession_CWE613,
			edit{createScript, "left(KEYS[1]) + ARGV[5]", "left(KEYS[1]) + 0"}),
		test("SubjectSetTakesTheLastSession", "TestSubjectSet_ExpiryNeverShortens", TestSubjectSet_ExpiryNeverShortens, edit{createScript, "if redis.call('PTTL', KEYS[3]) < life then", "if true then"}),
		sess("ActivateIgnoresDigest", "ActivateMatchesDigest", edit{activateScript, "f[2] ~= ARGV[2] or", "not f[2] or"}),
		sess("ActivateKeepsOlderSuccessor", "ActivateRotation", edit{activateScript, "if f[4] then", "if false then"}),
		sess("ActivateIgnoresDeadline", "ActivateMintDeadline", edit{activateScript, "now < tonumber(f[5])", "true"}),
		{"LookupInTwoSnapshots", "InterleavedLookup", runTwoStepLookup, nil},
		sess("RekeyKeepsPending", "Rekey", edit{rekeyScript, "if f[6] then drop(f[6]) end\n", ""}, edit{rekeyScript, "redis.call('HDEL', KEYS[1], 'pend')\n", ""}),
		sess("RekeyKeepsRecentRows", "Rekey", edit{rekeyScript, "if rotated and rotated >= cut then", "if false then"}, edit{rekeyScript, "if rotated and noted == epoch then", "if false then"}),
		test("RekeyNotesEveryCut", "TestRekey_WithoutRotationAfterOneLeavesNoField", TestRekey_WithoutRotationAfterOneLeavesNoField, edit{rekeyScript, "if rotated and noted == epoch then", "if rotated then"}),
		sess("RekeyAppliesAtAnyGeneration", "RekeyRefused", edit{rekeyScript, "or f[3] ~= ARGV[3] ", ""}),
		sess("RevokeIgnoresSubject", "Revoke", edit{revokeScript, "f[1] ~= ARGV[1] or ", ""}),
		sess("RevokeKeepsAttrs", "Revoke", edit{revokeScript, "redis.call('HDEL', key, 'attrs')", ""}),
		sess("RevokeKeepsSuccessor", "Revoke", edit{revokeScript, "for i = 1, 3 do", "for i = 1, 0 do"}),
		sess("RevokeSubjectSkipsPending", "RevokeSubject", edit{revokeSubjectScript, "(st == '1' or st == '2')", "st == '2'"}),
		sess("PurgeWritesTheTombstoneLast", "InterleavedPurge",
			edit{purgeBeginScript, "redis.call('SET', KEYS[2], ARGV[1])\n", ""},
			edit{purgeEndScript, "if redis.call('EXISTS', KEYS[3]) == 0 then", "if false then"},
			edit{purgeEndScript, "if not passed[ARGV[2] .. id] then", "if false then"},
			edit{purgeEndScript, "return 1", "redis.call('SET', (string.gsub(KEYS[1], '{s}:sub:', '{s}:purged:', 1)), 1) return 1"}),
		{"RotateInTwoScripts", "InterleavedRotate", runTwoStepRotate, []edit{{rotateScript, "if f[1] ~= '2'", "f[5] = ARGV[11] ~= '' and ARGV[11]\nif f[1] ~= '2'"}}},
		sess("RotateIgnoresPending", "RotateTable", edit{rotateScript, "if f[5] and now <", "if false and now <"}),
		sess("RotateReplaysAnOldHead", "RotateTable", edit{rotateScript, " and own + 1 == head", ""}),
		sess("TouchMovesBack", "Touch", edit{touchScript, " and tonumber(f[2]) < tonumber(ARGV[1])", ""}),
		sess("SetAttrsIgnoresRevision", "SetAttrs", edit{setAttrsScript, " or f[3] ~= ARGV[2]", ""}),

		test("PurgeLeavesNoMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{purgeBeginScript, "redis.call('SADD', KEYS[3], ARGV[2])\n", ""}),
		test("LookupIgnoresTheMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{lookupScript, "if subject and", "if false and"}),
		test("GetIgnoresTheMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{getScript, "if subject and", "if false and"}),
		test("RotateIgnoresTheMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{rotateScript, " or redis.call('SISMEMBER', KEYS[3], f[9]) == 1", ""}),
		test("RekeyIgnoresTheMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{rekeyScript, "if redis.call('SISMEMBER', KEYS[3], f[1]) == 1 then return 0 end\n", ""}),
		test("ActivateIgnoresTheMark", stopped, TestPurge_StoppedAfterTheFirstScript, edit{activateScript, " or redis.call('SISMEMBER', KEYS[2], f[7]) == 1", ""}),
		test("PurgeTrustsItsFirstScript", "TestPurge_FirstScriptLostByTheServer_CWE613", TestPurge_FirstScriptLostByTheServer_CWE613, edit{purgeEndScript, "if redis.call('EXISTS', KEYS[3]) == 0 then", "if false then"}),
		test("PurgeErasesASetThatGrew", "TestPurge_FirstScriptLostWhileAnotherPurgeBegins_CWE613", TestPurge_FirstScriptLostWhileAnotherPurgeBegins_CWE613, edit{purgeEndScript, "if not passed[ARGV[2] .. id] then", "if false then"}),
		test("PurgeKeepsTheMark", "TestPurge_MarkEndsWithThePurge", TestPurge_MarkEndsWithThePurge, edit{purgeEndScript, "redis.call('SREM', KEYS[2], ARGV[1])\n", ""}),
		test("PurgeTombstoneExpires", "TestPurge_TombstoneAndMarkNeverExpire", TestPurge_TombstoneAndMarkNeverExpire, edit{purgeBeginScript, "redis.call('SET', KEYS[2], ARGV[1])", "redis.call('SET', KEYS[2], ARGV[1], 'PX', 3600000)"}),
		test("PurgeMarkExpires", "TestPurge_TombstoneAndMarkNeverExpire", TestPurge_TombstoneAndMarkNeverExpire, edit{purgeBeginScript, "return members", "redis.call('PEXPIRE', KEYS[3], 3600000) return members"}),
		test("PurgeDeletesFamilies", "TestPurge_UnlinksAndNeverDeletes", TestPurge_UnlinksAndNeverDeletes, edit{purgeEndScript, "redis.call('UNLINK', KEYS[i])", "redis.call('DEL', KEYS[i])"}),
		test("PurgeDeletesTheSet", "TestPurge_UnlinksAndNeverDeletes", TestPurge_UnlinksAndNeverDeletes, edit{purgeEndScript, "redis.call('UNLINK', KEYS[1])", "redis.call('DEL', KEYS[1])"}),
		test("RekeyKeepsTheSuccessor", "TestRekey_ErasesTheSuccessorItTakes", TestRekey_ErasesTheSuccessorItTakes, edit{rekeyScript, "if rotated and rotated >= cut then", "if false then"}),
		test("LookupIgnoresTheCut", model, TestStore_AgreesWithTheMemoryStore, edit{lookupScript, "if taken(KEYS[1], row[1], row[2]) then", "if false then"}),
		test("RotateIgnoresTheCut", model, TestStore_AgreesWithTheMemoryStore, edit{rotateScript, " or taken(KEYS[1], f[7], f[10])", ""}),
		test("ActivateNotesNoEpoch", model, TestStore_AgreesWithTheMemoryStore, edit{activateScript, "if f[8] then", "if false then"}),
		test("RotateKeepsAnOldSuccessor", "TestRotate_WithoutASuccessorClearsTheOldOne", TestRotate_WithoutASuccessorClearsTheOldOne, edit{rotateScript, " else redis.call('HDEL', KEYS[1], 'x:' .. d) end", " end"}),
		test("RotateTakesTheLifetimeFromTheCaller", reuse, TestManager_ReuseEndsASessionThatAClockAheadRenewed, edit{rotateScript, "'PX', life)", "'PX', string.format('%.0f', math.max(0, math.ceil((tonumber(f[2]) - now) / 1000)) + 60000))"}),
		test("RekeyTakesTheLifetimeFromTheCaller", reuse, TestManager_ReuseEndsASessionThatAClockAheadRenewed, edit{rekeyScript, "'PX', life)", "'PX', string.format('%.0f', math.max(0, math.ceil((tonumber(f[4]) - tonumber(ARGV[1])) / 1000)) + 60000))"}),
		test("RotateIgnoresAMissingLifetime", endless, TestFamilyWithoutALifetime_TakesNoTokenAndStillEnds, edit{rotateScript, "if not life then", "if false then"}),
		test("RekeyIgnoresAMissingLifetime", endless, TestFamilyWithoutALifetime_TakesNoTokenAndStillEnds, edit{rekeyScript, "if not life then", "if false then"}),
		test("PeekTakesHalfACount", "TestPeek_HalfACountIsAFault", TestPeek_HalfACountIsAFault, edit{peekScript, "if not f[1] ~= not f[2] then", "if false then"}),
		test("PutOverAHalfFlow", "TestPut_FlowWithoutAnExpiryIsAFault", TestPut_FlowWithoutAnExpiryIsAFault, edit{putScript, "if not e and redis.call('EXISTS', KEYS[1]) == 1 then", "if false then"}),
		test("RekeyIgnoresAnEarlierClock", model, TestStore_AgreesWithTheMemoryStore, edit{rekeyScript, "<= cut then break", "<= math.huge then break"}),
	}
}

func TestVariants_ReplaceExactlyOnce(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, v := range variants() {
		if seen[v.name] {
			t.Errorf("two variants are named %s", v.name)
		}
		seen[v.name] = true
		for _, e := range v.edits {
			if n := strings.Count(e.script.body, e.from); n != 1 || e.from == e.to {
				t.Errorf("%s: the piece occurs %d times in %s", v.name, n, e.script.name)
			}
		}
	}
}

// variantName names, in the environment of a child process, the variant it runs.
const variantName = "REDISSTORE_VARIANT"

// A suite that passes a correct store says nothing about what it catches. Each
// variant breaks one rule, runs in a process of its own, and must fail the test that
// guards the rule and die of nothing else.
func TestVariants_EachFailsItsSubtest(t *testing.T) { //nolint:paralleltest // some variants watch every command of the server
	open(t)
	if chosen, child := os.LookupEnv(variantName); child {
		for _, v := range variants() {
			if v.name != chosen {
				continue
			}
			for _, e := range v.edits {
				if err := e.apply(); err != nil {
					t.Skip(err) // the parent takes a skip for what it is
				}
			}
			t.Run(v.name, v.run)
			return
		}
		t.Skipf("no variant is named %s", chosen)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range variants() { //nolint:paralleltest // see above
		t.Run(v.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			//nolint:gosec // G204: this test binary, with arguments built here
			cmd := exec.CommandContext(ctx, bin, "-test.count=1", "-test.timeout=1m",
				"-test.run=^TestVariants_EachFailsItsSubtest$/^"+v.name+"$/^("+v.fails+"|Harness)$")
			cmd.Env = append(os.Environ(), variantName+"="+v.name)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the child passes: %v\n%s", err, out)
			}
			failed := regexp.MustCompile(`(?m)^\s*--- FAIL: TestVariants_EachFailsItsSubtest/` + v.name + `/` + v.fails + ` `)
			if !failed.Match(out) || otherDeath.Match(out) {
				t.Errorf("the child does not fail %s, or dies of something else:\n%s", v.fails, out)
			}
		})
	}
}

var otherDeath = regexp.MustCompile(`(?m)^(panic:|fatal error:|WARNING: DATA RACE)`)

// without returns names with one left out: a method of two steps is not atomic.
func without(names []string, out string) []string {
	var rest []string
	for _, n := range names {
		if n != out {
			rest = append(rest, n)
		}
	}
	return rest
}

// The stores below do one method in two scripts. Each script is atomic; what the
// first one saw is old when the second writes.

type twoStepFlows struct {
	*FlowStore
	between func()
}

func (s twoStepFlows) Take(ctx context.Context, id, kind string, now time.Time) (store.Flow, error) {
	at, err := instant(now)
	if err != nil {
		return store.Flow{}, err
	}
	if s.between != nil {
		ctx = seam(ctx, s.between)
	}
	on := []string{s.flowKey(id)}
	read := newScript("read", noWrites, `
local f = redis.call('HMGET', KEYS[1], 'kind', 'used_at', 'expires_at', 'payload')
if f[1] ~= ARGV[2] or f[2] or not (tonumber(f[3]) > tonumber(ARGV[1])) then return false end
return {f[4], f[3]}`)
	v, err := read.run(ctx, s.client, on, at, kind)
	if err != nil {
		return store.Flow{}, err
	}
	if v == nil {
		return store.Flow{}, store.ErrNotFound
	}
	if _, err = newScript("mark", noFlags, `return redis.call('HSET', KEYS[1], 'used_at', ARGV[1])`).run(ctx, s.client, on, at); err != nil {
		return store.Flow{}, err
	}
	var d decoder
	l := d.list(v, 2)
	return store.Flow{Kind: kind, Payload: []byte(d.text("payload", l[0])), ExpiresAt: d.instant("expires_at", l[1])}, d.err
}

func (s twoStepFlows) Put(ctx context.Context, id string, f store.Flow, now time.Time) error {
	if s.between != nil {
		ctx = seam(ctx, s.between)
	}
	return s.FlowStore.Put(ctx, id, f, now)
}

func runTwoStepTake(t *testing.T) {
	t.Helper()
	h := flowHarness(t, raceClient(t))
	fresh := func(t *testing.T, between func()) store.FlowStore {
		t.Helper()
		s, ok := h.New(t).(*FlowStore)
		if !ok {
			t.Fatal("another store")
		}
		return twoStepFlows{s, between}
	}
	broken := h
	broken.New = func(t *testing.T) store.FlowStore { t.Helper(); return fresh(t, nil) }
	broken.Seam, broken.Atomic = fresh, without(h.Atomic, "Take")
	flowtest.Suite(broken)(t)
}

type twoStepCounts struct {
	*Counter
	between func()
}

func (s twoStepCounts) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (attempt.Count, error) {
	if s.between != nil {
		ctx = seam(ctx, s.between)
	}
	c, err := s.Peek(ctx, key, now)
	if err != nil {
		return attempt.Count{}, err
	}
	if c.N == 0 {
		c.ResetAt = now.Add(window)
	}
	c.N++
	closes, err := instant(c.ResetAt)
	if err != nil {
		return attempt.Count{}, err
	}
	write := newScript("write", noFlags, `return redis.call('HSET', KEYS[1], 'n', ARGV[1], 'reset_at', ARGV[2])`)
	_, err = write.run(ctx, s.client, []string{s.attemptKey(key)}, c.N, closes)
	return c, err
}

func runTwoStepHit(t *testing.T) {
	t.Helper()
	h := counterHarness(t, raceClient(t))
	fresh := func(t *testing.T, between func()) attempt.Counter {
		t.Helper()
		s, ok := h.New(t).(*Counter)
		if !ok {
			t.Fatal("another store")
		}
		return twoStepCounts{s, between}
	}
	broken := h
	broken.New = func(t *testing.T) attempt.Counter { t.Helper(); return fresh(t, nil) }
	broken.Seam, broken.Atomic = fresh, without(h.Atomic, "Hit")
	attempttest.Suite(broken)(t)
}

// twoSnapshots reads the row of a token and its family in two scripts.
type twoSnapshots struct{ seamSessions }

func (s twoSnapshots) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	ctx = seam(ctx, s.between)
	for _, digest := range digests {
		// The family key follows from the index: this script declares only the index.
		row := newScript("row", noWrites, `
local family = redis.call('GET', KEYS[1])
if not family then return false end
local d = ARGV[2]
local f = redis.call('HMGET', ARGV[1] .. family, 'cur', 'pend', 'g:' .. d, 'c:' .. d, 'r:' .. d, 'x:' .. d)
return {family, f}`)
		v, err := row.run(ctx, s.client, []string{s.indexKey(digestText(digest))}, s.familyKey(""), digestText(digest))
		if err != nil || v == nil {
			continue
		}
		var d decoder
		l := d.list(v, 2)
		family := d.text("family", l[0])
		t, held := d.row(family, digest, d.list(l[1], rowLength))
		if !held {
			continue
		}
		r, err := s.Get(ctx, family)
		if err != nil {
			return session.Record{}, session.TokenRow{}, err
		}
		return r, t, d.err
	}
	return session.Record{}, session.TokenRow{}, store.ErrNotFound
}

func runTwoStepLookup(t *testing.T) {
	t.Helper()
	h := sessionHarness(t, raceClient(t))
	seamed := h.Seam
	broken := h
	broken.Seam = func(t *testing.T, between func()) session.Store {
		t.Helper()
		s, ok := seamed(t, between).(seamSessions)
		if !ok {
			t.Fatal("another store")
		}
		return twoSnapshots{s}
	}
	sessiontest.Suite(broken)(t)
}

// twoStepCreates looks for the tombstone in a script of its own.
type twoStepCreates struct{ seamSessions }

func (s twoStepCreates) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	ctx = seam(ctx, s.between)
	look := newScript("look", noWrites, `return redis.call('EXISTS', KEYS[1])`)
	v, err := look.run(ctx, s.client, []string{s.purgedKey(r.Subject)})
	switch {
	case err != nil:
		return err
	case v != int64(0):
		return session.ErrPurged
	}
	return s.SessionStore.Create(ctx, r, t, now)
}

func runTwoStepCreate(t *testing.T) {
	t.Helper()
	h := sessionHarness(t, raceClient(t))
	seamed := h.Seam
	broken := h
	broken.Seam = func(t *testing.T, between func()) session.Store {
		t.Helper()
		s, ok := seamed(t, between).(seamSessions)
		if !ok {
			t.Fatal("another store")
		}
		return twoStepCreates{s}
	}
	sessiontest.Suite(broken)(t)
}

// twoStepRotations asks for the pending token first and rotates by that answer.
type twoStepRotations struct{ seamSessions }

func (s twoStepRotations) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	ctx = seam(ctx, s.between)
	key := s.familyKey(r.Family)
	v, err := newScript("pending", noWrites, `return redis.call('HGET', KEYS[1], 'pend')`).run(ctx, s.client, []string{key})
	if err != nil {
		return session.RotateResult{}, err
	}
	var d decoder
	pending := d.optional("pend", v)
	var e encoder
	next := e.digest("next", r.Next.Digest)
	v, err = rotateScript.run(ctx, s.client, []string{key, s.indexKey(next), s.purgingKey()},
		e.instant("now", now), digestText(r.Presented), next, e.instant("created", r.Next.CreatedAt), r.Next.Generation, []byte(r.Successor),
		r.Grace.Microseconds(), r.Skew.Microseconds(), r.PendingFor.Microseconds(), r.Family, pending)
	if failed := errors.Join(err, e.err, d.err); failed != nil {
		return session.RotateResult{}, failed
	}
	return session.RotateResult{Outcome: session.RotateOutcome(d.integer(d.list(v, 1)[0]))}, d.err
}

func runTwoStepRotate(t *testing.T) {
	t.Helper()
	h := sessionHarness(t, raceClient(t))
	seamed := h.Seam
	broken := h
	broken.Atomic = without(h.Atomic, "Rotate")
	broken.Seam = func(t *testing.T, between func()) session.Store {
		t.Helper()
		s, ok := seamed(t, between).(seamSessions)
		if !ok {
			t.Fatal("another store")
		}
		return twoStepRotations{s}
	}
	sessiontest.Suite(broken)(t)
}
