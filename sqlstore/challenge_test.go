package sqlstore_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

func challengeRecord() challenge.Record {
	return challenge.Record{
		ID: "c", Token: sessionDigest, Subject: "s", Class: challenge.StepUp, Action: "act", Session: "f", Stage: "one",
		Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: []byte{0xff}}}, Since: "stamp", Facts: []byte{5}, Attempts: 2,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), HardExpiresAt: now.Add(2 * time.Hour),
	}
}

func challengeValues() []driver.Value {
	return []driver.Value{
		"c", []byte{1, 2}, "s", int64(3), "act", "f", "one", `["pwd"]`, `[{"k":1,"id":"_w"}]`, "stamp", []byte{5}, int64(2),
		sessionNow - sessionHour, sessionNow + sessionHour, sessionNow + 2*sessionHour,
	}
}

// Two counters of one subject: that of a session, and that of every one.
var (
	challengeCounters = []challenge.Counter{{Subject: "s", Class: challenge.StepUp, Session: "f"}, {Subject: "s", Class: challenge.StepUp}}
	challengeCharges  = []challenge.Charge{
		{Counter: challengeCounters[0], Limit: 5, Window: time.Hour}, {Counter: challengeCounters[1], Limit: 9, Window: 2 * time.Hour},
	}
	challengeReceipts = []challenge.Receipt{
		{Counter: challengeCounters[0], WindowEnds: now.Add(time.Hour)}, {Counter: challengeCounters[1], WindowEnds: now.Add(2 * time.Hour)},
	}
)

func challengeSpend() challenge.SpendRequest {
	return challenge.SpendRequest{ID: "c", Token: sessionDigest, PerChallenge: 4, Charges: challengeCharges}
}

func challengeStep() challenge.Advance {
	return challenge.Advance{
		ID: "c", Subject: "s", Session: "f", Class: challenge.Recovery, Token: sessionDigest, Next: keyring.Digest{7}, Stage: "two",
		Methods: []amr.Method{amr.OTP}, Facts: []byte{6}, ExpiresAt: now.Add(time.Hour), ResetAttempts: true, Refund: challengeReceipts,
	}
}

func newChallengeStore(t *testing.T, h sqlstore.Handle) *sqlstore.ChallengeStore {
	t.Helper()
	s, err := sqlstore.NewChallengeStore(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewChallengeStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewChallengeStore(sqlstore.Handle{})
	requireRefusal(t, "NewChallengeStore of the zero handle", err, "NewChallengeStore: the zero Handle")
	if s != nil {
		t.Error("NewChallengeStore returned a store beside its error")
	}
}

// challengeCalls is every method of s with what succeeds, at an instant.
func challengeCalls(ctx context.Context, s *sqlstore.ChallengeStore, at time.Time) map[string]func() ([]any, error) {
	return map[string]func() ([]any, error){
		"ChallengeStore.Create":  func() ([]any, error) { return nil, s.Create(ctx, challengeRecord(), at) },
		"ChallengeStore.Find":    func() ([]any, error) { r, err := s.Find(ctx, sessionDigests, at); return answers(r), err },
		"ChallengeStore.Spend":   func() ([]any, error) { r, err := s.Spend(ctx, challengeSpend(), at); return answers(r), err },
		"ChallengeStore.Advance": func() ([]any, error) { ok, err := s.Advance(ctx, challengeStep(), at); return answers(ok), err },
		"ChallengeStore.Consume": func() ([]any, error) {
			ok, err := s.Consume(ctx, "c", sessionDigest, challengeReceipts, at)
			return answers(ok), err
		},
		"ChallengeStore.Charge":  func() ([]any, error) { r, err := s.Charge(ctx, challengeCharges, at); return answers(r), err },
		"ChallengeStore.Refund":  func() ([]any, error) { return nil, s.Refund(ctx, challengeReceipts, at) },
		"ChallengeStore.Discard": func() ([]any, error) { return nil, s.Discard(ctx, "s", at) },
	}
}

func TestChallengeStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for _, s := range []*sqlstore.ChallengeStore{nil, {}} {
		requireNilStores(t, challengeCalls(t.Context(), s, time.Time{}))
	}
}

// A rollback of the caller's would forget a guess, or keep an attempt that was given back.
var durableChallengeCalls = []string{"ChallengeStore.Create", "ChallengeStore.Spend", "ChallengeStore.Charge", "ChallengeStore.Refund"}

func TestChallengeStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		bound, err := sqlstore.NewTx(new(sql.Tx), d)
		if err != nil {
			t.Fatal(err)
		}
		inTx := challengeCalls(ctx, newChallengeStore(t, bound), time.Time{})
		for _, name := range durableChallengeCalls {
			results, refusal := inTx[name]()
			requireRefusal(t, name+" in a transaction", refusal, name+": refused on a handle bound to a transaction")
			if !allZero(results) {
				t.Errorf("%s in a transaction: %+v beside the error", name, results)
			}
		}

		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s := newChallengeStore(t, h)
		var calls []refused
		add := func(method, what, want string, call func() ([]any, error)) {
			calls = append(calls, refused{method + ", " + what, call, "ChallengeStore." + method + ": " + want})
		}
		for at, want := range map[time.Time]string{{}: "now: zero instant", sessionTooFar: "now: instant out of range"} {
			for name, call := range challengeCalls(ctx, s, at) {
				add(strings.TrimPrefix(name, "ChallengeStore."), "an instant", want, call)
			}
		}
		charging := func(what, want string, at time.Time, charges ...challenge.Charge) {
			add("Charge", what, want, func() ([]any, error) { r, err := s.Charge(ctx, charges, at); return answers(r), err })
			add("Spend", what, want, func() ([]any, error) {
				r, err := s.Spend(ctx, challenge.SpendRequest{Charges: charges}, at)
				return answers(r), err
			})
		}
		refunding := func(what, want string, at time.Time, receipts ...challenge.Receipt) {
			add("Refund", what, want, func() ([]any, error) { return nil, s.Refund(ctx, receipts, at) })
			add("Consume", what, want, func() ([]any, error) { ok, err := s.Consume(ctx, "", nil, receipts, at); return answers(ok), err })
			add("Advance", what, want, func() ([]any, error) {
				a := challengeStep()
				a.Refund = receipts
				ok, err := s.Advance(ctx, a, at)
				return answers(ok), err
			})
		}
		charge := func(change func(c *challenge.Charge)) challenge.Charge {
			c := challengeCharges[0]
			change(&c)
			return c
		}
		receipt := func(change func(r *challenge.Receipt)) challenge.Receipt {
			r := challengeReceipts[0]
			change(&r)
			return r
		}
		create := func(what, want string, at time.Time, change func(r *challenge.Record)) {
			r := challengeRecord()
			change(&r)
			add("Create", what, want, func() ([]any, error) { return nil, s.Create(ctx, r, at) })
		}
		advance := func(what, want string, at time.Time, change func(a *challenge.Advance)) {
			a := challengeStep()
			change(&a)
			add("Advance", what, want, func() ([]any, error) { ok, err := s.Advance(ctx, a, at); return answers(ok), err })
		}
		create("the instant before all else", "now: zero instant", time.Time{}, func(r *challenge.Record) { *r = challenge.Record{} })
		advance("the instant before all else", "now: zero instant", time.Time{}, func(a *challenge.Advance) { *a = challenge.Advance{} })
		charging("the instant before all else", "now: zero instant", time.Time{}, challenge.Charge{})
		refunding("the instant before all else", "now: zero instant", time.Time{}, challenge.Receipt{})
		for subject, want := range badSubjectTexts {
			create("a bad subject before the rest", want, now, func(r *challenge.Record) { *r = challenge.Record{Subject: subject} })
			advance("a bad subject before the rest", want, now, func(a *challenge.Advance) { *a = challenge.Advance{Subject: subject} })
			add("Discard", "a bad subject", want, func() ([]any, error) { return nil, s.Discard(ctx, subject, now) })
			// Of the second one, which comes before a fault of the first one.
			charging("a bad subject in the second charge", want, now, challenge.Charge{Counter: challenge.Counter{Subject: "s", Session: "\xff"}},
				charge(func(c *challenge.Charge) { c.Counter.Subject = subject }))
			refunding("a bad subject in the second receipt", want, now, challenge.Receipt{Counter: challenge.Counter{Subject: "s", Session: "\xff"}},
				receipt(func(r *challenge.Receipt) { r.Counter.Subject = subject }))
		}
		for limit, want := range map[int]string{0: "a limit below 1", -1: "a limit below 1"} {
			charging("a limit", want, now, challengeCharges[0], charge(func(c *challenge.Charge) { c.Limit = limit }))
		}
		charging("a session", "session holds a NUL byte", now, charge(func(c *challenge.Charge) { c.Counter.Session = "\x00" }))
		add("Charge", "a window that leaves the range", "end of the window: instant out of range", func() ([]any, error) {
			r, err := s.Charge(ctx, challengeCharges, time.UnixMicro(1<<63-1).Add(-time.Minute))
			return answers(r), err
		})
		refunding("a session", "session is not valid UTF-8", now, receipt(func(r *challenge.Receipt) { r.Counter.Session = "\xff" }))
		refunding("no window", "end of the window: zero instant", now, receipt(func(r *challenge.Receipt) { r.WindowEnds = time.Time{} }))
		for what, tc := range map[string]struct {
			want   string
			change func(r *challenge.Record)
		}{
			"no id":              {"empty id", func(r *challenge.Record) { r.ID = "" }},
			"an id with a NUL":   {"id holds a NUL byte", func(r *challenge.Record) { r.ID = "\x00" }},
			"an action":          {"action is not valid UTF-8", func(r *challenge.Record) { r.Action = "\xff" }},
			"a session":          {"session holds a NUL byte", func(r *challenge.Record) { r.Session = "\x00" }},
			"a stage":            {"stage holds a NUL byte", func(r *challenge.Record) { r.Stage = "\x00" }},
			"a stamp":            {"since is not valid UTF-8", func(r *challenge.Record) { r.Since = "\xff" }},
			"a method":           {"method is not valid UTF-8", func(r *challenge.Record) { r.Methods = []amr.Method{"\xff"} }},
			"a count below 0":    {"attempts below 0", func(r *challenge.Record) { r.Attempts = -1 }},
			"no creation":        {"created at: zero instant", func(r *challenge.Record) { r.CreatedAt = time.Time{} }},
			"no expiry":          {"expires at: zero instant", func(r *challenge.Record) { r.ExpiresAt = time.Time{} }},
			"a hard end too far": {"hard expires at: instant out of range", func(r *challenge.Record) { r.HardExpiresAt = sessionTooFar }},
		} {
			create(what, tc.want, now, tc.change)
		}
		for what, tc := range map[string]struct {
			want   string
			change func(a *challenge.Advance)
		}{
			"a session": {"session is not valid UTF-8", func(a *challenge.Advance) { a.Session = "\xff" }},
			"a stage":   {"stage holds a NUL byte", func(a *challenge.Advance) { a.Stage = "\x00" }},
			"a method":  {"method is not valid UTF-8", func(a *challenge.Advance) { a.Methods = []amr.Method{"\xff"} }},
			"no expiry": {"expires at: zero instant", func(a *challenge.Advance) { a.ExpiresAt = time.Time{} }},
		} {
			advance(what, tc.want, now, tc.change)
		}
		requireRefused(t, u, calls)
		requireUnknownChallenges(t, s)
		if len(u.ran) != 0 {
			t.Errorf("a call that needs no statement ran %q", u.ran)
		}
	}
}

// requireUnknownChallenges calls every method with ids that no challenge can have, and
// with no digest, no charge and no receipt: each answers without a statement.
func requireUnknownChallenges(t *testing.T, s *sqlstore.ChallengeStore) {
	t.Helper()
	ctx := t.Context()
	for _, id := range badSessionIDs {
		r, a := challengeSpend(), challengeStep()
		r.ID, a.ID = id, id
		if got, err := s.Spend(ctx, r, now); err != nil || !allZero(answers(got)) {
			t.Errorf("Spend of the challenge %.10q = (%+v, %v), want refused", id, got, err)
		}
		if ok, err := s.Advance(ctx, a, now); ok || err != nil {
			t.Errorf("Advance of the challenge %.10q = (%v, %v), want false", id, ok, err)
		}
		if ok, err := s.Consume(ctx, id, sessionDigest, challengeReceipts, now); ok || err != nil {
			t.Errorf("Consume of the challenge %.10q = (%v, %v), want false", id, ok, err)
		}
	}
	for _, none := range [][]keyring.Digest{nil, {}} {
		if r, err := s.Find(ctx, none, now); !errors.Is(err, store.ErrNotFound) || !allZero(answers(r)) {
			t.Errorf("Find of no digest = (%+v, %v), want store.ErrNotFound", r, err)
		}
	}
	if got, err := s.Charge(ctx, nil, now); err != nil || got.Outcome != challenge.OutcomeSpent || got.Receipts != nil {
		t.Errorf("Charge of nothing = (%+v, %v), want spent without a receipt", got, err)
	}
	if err := s.Refund(ctx, []challenge.Receipt{}, now); err != nil {
		t.Errorf("Refund of nothing = %v", err)
	}
}

func TestChallengeStore_ArgumentsOfEachStatement(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	call := func(name string) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) {
			return challengeCalls(ctx, newChallengeStore(t, h), now.Add(999*time.Nanosecond))["ChallengeStore."+name]()
		}
	}
	lock := ran{"INSERT INTO goauth_subjects (subject, rev) VALUES", []driver.Value{"s"}}
	put := ran{"INSERT INTO goauth_challenges", challengeValues()}
	bare := challengeRecord()
	bare.Token, bare.Methods, bare.Proofs, bare.Facts, bare.Attempts, bare.Session = nil, []amr.Method{}, []amr.Proof{}, []byte{}, 0, ""
	bareValues := challengeValues()
	bare.Class, bareValues[3] = challenge.Recovery, int64(4) // the last one there is
	bareValues[1], bareValues[5], bareValues[7], bareValues[8], bareValues[10], bareValues[11] = []byte{}, "", `[]`, `[]`, nil, int64(0)
	read := bare
	read.Methods, read.Proofs, read.Facts = nil, nil, nil
	spend := ran{"UPDATE goauth_challenges SET attempts = attempts + 1", []driver.Value{"c", []byte{1, 2}, sessionNow, int64(4)}}
	take := func(session string, hours, limit int64) ran {
		return ran{"INSERT INTO goauth_challenge_counters", []driver.Value{"s", int64(3), session, sessionNow + hours*sessionHour, sessionNow, sessionNow, sessionNow, limit}}
	}
	first, second := take("f", 1, 5), take("", 2, 9)
	attempts := ran{"SELECT attempts", []driver.Value{"c", []byte{1, 2}, sessionNow}}
	full := func(session string, limit int64) ran {
		return ran{"SELECT window_ends", []driver.Value{"s", int64(3), session, sessionNow, limit}}
	}
	give := func(session string, hours int64) ran {
		return ran{"UPDATE goauth_challenge_counters SET used = used - 1", []driver.Value{"s", int64(3), session, sessionNow + hours*sessionHour}}
	}
	clearSlot := ran{"DELETE FROM goauth_challenges WHERE subject = ", []driver.Value{"s", int64(4), "f", "c"}}
	step := ran{"UPDATE goauth_challenges SET token", []driver.Value{
		[]byte{7}, int64(4), "two", `["otp"]`, `[]`, []byte{6}, sessionNow + sessionHour, int64(1), "c", []byte{1, 2}, sessionNow, sessionNow + sessionHour, "s", "f",
	}}
	end := ran{"DELETE FROM goauth_challenges WHERE id", []driver.Value{"c", []byte{1, 2}, sessionNow}}
	ends := func(hours int64) reply { return row(sessionNow + hours*sessionHour) }
	stored := row(challengeValues()...)
	spent := challenge.SpendResult{Outcome: challenge.OutcomeSpent, Record: challengeRecord(), Receipts: challengeReceipts}
	lockedUntil := func(hours time.Duration) challenge.SpendResult {
		return challenge.SpendResult{Outcome: challenge.OutcomeLocked, RetryAt: now.Add(hours * time.Hour)}
	}

	requireStatements(t, []statements{
		{name: "Create", replies: []reply{locked, oneRow}, call: call("Create"), want: []ran{lock, put}, units: "BEGIN COMMIT"},
		{
			name: "Create of the least", replies: []reply{locked, oneRow}, want: []ran{lock, {put.text, bareValues}}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newChallengeStore(t, h).Create(ctx, bare, now) },
		},
		{name: "Find", replies: []reply{stored}, call: call("Find"), want: []ran{{"SELECT id", []driver.Value{[]byte{9}, []byte{1, 2}, sessionNow}}}, answer: answers(challengeRecord())},
		{name: "Find of the least", replies: []reply{row(bareValues...)}, call: call("Find"), want: []ran{{"SELECT id", []driver.Value{[]byte{9}, []byte{1, 2}, sessionNow}}}, answer: answers(read)},
		{name: "Find of none", replies: []reply{nothing}, call: call("Find"), want: []ran{{"SELECT id", []driver.Value{[]byte{9}, []byte{1, 2}, sessionNow}}}, err: store.ErrNotFound},

		{name: "Spend", replies: []reply{stored, ends(1), ends(2)}, call: call("Spend"), want: []ran{spend, first, second}, units: "BEGIN COMMIT", answer: answers(spent)},
		{
			name: "Spend of a challenge without attempts", replies: []reply{nothing, row(int64(4))}, call: call("Spend"), want: []ran{spend, attempts}, units: "BEGIN ROLLBACK",
			answer: answers(challenge.SpendResult{Outcome: challenge.OutcomeExhausted}),
		},
		{name: "Spend of an unknown one", replies: []reply{nothing, nothing}, call: call("Spend"), want: []ran{spend, attempts}, units: "BEGIN ROLLBACK", answer: answers(challenge.SpendResult{})},
		{
			name: "Spend with a full counter", replies: []reply{stored, ends(1), nothing, row(int64(3)), nothing, ends(2)}, call: call("Spend"), units: "BEGIN ROLLBACK",
			want: []ran{spend, first, second, attempts, full("f", 5), full("", 9)}, answer: answers(lockedUntil(2)),
		},
		{
			name: "Spend with two full counters", replies: []reply{stored, nothing, row(int64(3)), ends(5), ends(2)}, call: call("Spend"), units: "BEGIN ROLLBACK",
			want: []ran{spend, first, attempts, full("f", 5), full("", 9)}, answer: answers(lockedUntil(5)),
		},
		{
			name: "Spend with a counter that is free again", replies: []reply{stored, nothing, row(int64(3)), nothing, nothing}, call: call("Spend"), units: "BEGIN ROLLBACK",
			want: []ran{spend, first, attempts, full("f", 5), full("", 9)}, answer: answers(challenge.SpendResult{}),
		},
		{
			name: "Charge", replies: []reply{ends(1), ends(2)}, call: call("Charge"), want: []ran{first, second}, units: "BEGIN COMMIT",
			answer: answers(challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: challengeReceipts}),
		},
		{
			name: "Charge of a full counter", replies: []reply{ends(1), nothing, ends(1), ends(2)}, call: call("Charge"), units: "BEGIN ROLLBACK",
			want: []ran{first, second, full("f", 5), full("", 9)}, answer: answers(lockedUntil(2)),
		},
		{
			name: "Charge of one that is free again", replies: []reply{nothing, nothing, nothing}, call: call("Charge"), units: "BEGIN ROLLBACK",
			want: []ran{first, full("f", 5), full("", 9)}, answer: answers(challenge.SpendResult{}),
		},
		{
			name: "Charge of the only place", replies: []reply{ends(1)}, want: []ran{take("f", 1, 1)}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) {
				r, err := newChallengeStore(t, h).Charge(ctx, []challenge.Charge{{Counter: challengeCounters[0], Limit: 1, Window: time.Hour}}, now)
				return answers(r), err
			},
			answer: answers(challenge.SpendResult{Outcome: challenge.OutcomeSpent, Receipts: challengeReceipts[:1]}),
		},
		{name: "Refund", replies: []reply{nothing, oneRow}, call: call("Refund"), want: []ran{give("f", 1), give("", 2)}, units: "BEGIN COMMIT"},
		{
			name: "Advance", replies: []reply{locked, nothing, oneRow, oneRow, nothing}, call: call("Advance"), want: []ran{lock, clearSlot, step, give("f", 1), give("", 2)},
			units: "BEGIN COMMIT", answer: answers(true),
		},
		{
			name: "Advance to nothing", replies: []reply{locked, oneRow, oneRow}, units: "BEGIN COMMIT", answer: answers(true),
			call: func(h sqlstore.Handle) ([]any, error) {
				a := challengeStep()
				a.Next, a.Stage, a.Methods, a.Facts, a.ResetAttempts, a.Refund = nil, "", nil, []byte{}, false, nil
				ok, err := newChallengeStore(t, h).Advance(ctx, a, now)
				return answers(ok), err
			},
			want: []ran{lock, clearSlot, {step.text, []driver.Value{
				[]byte{}, int64(4), "", `[]`, `[]`, nil, sessionNow + sessionHour, int64(0), "c", []byte{1, 2}, sessionNow, sessionNow + sessionHour, "s", "f",
			}}},
		},
		{name: "Advance of a stale digest", replies: []reply{locked, oneRow, nothing}, call: call("Advance"), want: []ran{lock, clearSlot, step}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{
			name: "Advance of a stale digest in a transaction", bound: true, replies: []reply{locked, oneRow, nothing}, call: call("Advance"), want: []ran{lock, clearSlot, step},
			units: "SAVEPOINT ROLLBACK RELEASE", answer: answers(false),
		},
		{name: "Consume", replies: []reply{oneRow, oneRow, nothing}, call: call("Consume"), want: []ran{end, give("f", 1), give("", 2)}, units: "BEGIN COMMIT", answer: answers(true)},
		{name: "Consume of none", replies: []reply{nothing}, call: call("Consume"), want: []ran{end}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{name: "Discard", replies: []reply{locked, {affected: 3}}, call: call("Discard"), want: []ran{lock, {"DELETE FROM goauth_challenges WHERE subject", []driver.Value{"s"}}}, units: "BEGIN COMMIT"},
	})
}

// The first class and the last are read as every other one, and not as unknown.
func TestChallengeStore_ReadsEveryClass(t *testing.T) {
	t.Parallel()
	for _, want := range []challenge.Class{challenge.SignIn, challenge.FederatedSignIn, challenge.StepUp, challenge.Recovery} {
		s := &scripted{replies: []reply{changed(row(challengeValues()...), 3, int64(want))}}
		got, err := newChallengeStore(t, s.handle(t, sqlstore.SQLite)).Find(soon(t), []keyring.Digest{{1, 2}}, now)
		if err != nil || got.Class != want {
			t.Errorf("Find of a stored class %d = (class %d, %v), want it", want, got.Class, err)
		}
	}
}

func TestChallengeStore_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	call := func(name string) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) {
			return challengeCalls(ctx, newChallengeStore(t, h), now)["ChallengeStore."+name]()
		}
	}
	failing, stored, until := reply{err: errScripted}, row(challengeValues()...), row(sessionNow+sessionHour)
	record := func(after ...reply) []fault {
		faults := broken(nil, stored, after)
		for column, values := range map[int][]driver.Value{3: {int64(0), int64(5)}, 7: {`null`}, 8: {`[{"k":256,"id":""}]`}, 11: {int64(-1)}, 12: {"7"}} {
			for _, value := range values {
				faults = append(faults, fault{fmt.Sprintf("column %d holds %v", column, value), []reply{changed(stored, column, value)}})
			}
		}
		return faults
	}
	requireFaults(t, "ChallengeStore.Find", record(), call("Find"))
	full := []reply{stored, nothing}
	spend := slices.Concat(record(), broken([]reply{stored}, until, nil), broken([]reply{stored, until}, until, nil),
		broken(full, row(int64(3)), nil), broken(append(full, row(int64(3))), until, nil), broken(append(full, row(int64(3)), nothing), until, nil))
	requireFaults(t, "ChallengeStore.Spend", spend, call("Spend"))
	requireFaults(t, "ChallengeStore.Charge", slices.Concat(broken(nil, until, nil), broken([]reply{until}, until, nil), broken([]reply{nothing}, until, nil), broken([]reply{until, nothing, until}, until, nil)), call("Charge"))
	requireFaults(t, "ChallengeStore.Create", []fault{
		{"the lock", []reply{failing}}, {"the record", []reply{locked, failing}}, {"no record", []reply{locked, nothing}}, {"two records", []reply{locked, {affected: 2}}},
	}, call("Create"))
	requireFaults(t, "ChallengeStore.Refund", []fault{{"the first", []reply{failing}}, {"the second", []reply{oneRow, failing}}, {"two counters", []reply{{affected: 2}}}}, call("Refund"))
	requireFaults(t, "ChallengeStore.Advance", []fault{
		{"the lock", []reply{failing}}, {"the slot", []reply{locked, failing}}, {"two in the slot", []reply{locked, {affected: 2}}}, {"the step", []reply{locked, nothing, failing}},
		{"two steps", []reply{locked, nothing, {affected: 2}}}, {"a refund", []reply{locked, nothing, oneRow, failing}},
	}, call("Advance"))
	requireFaults(t, "ChallengeStore.Consume", []fault{{"the record", []reply{failing}}, {"two records", []reply{{affected: 2}}}, {"a refund", []reply{oneRow, failing}}}, call("Consume"))
	requireFaults(t, "ChallengeStore.Discard", []fault{{"the lock", []reply{failing}}, {"the records", []reply{locked, failing}}}, call("Discard"))
}
