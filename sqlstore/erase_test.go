package sqlstore_test

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
)

func TestDeleteSubject_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	requireRefusal(t, "DeleteSubject on the zero handle", sqlstore.DeleteSubject(ctx, sqlstore.Handle{}, ""), "DeleteSubject: the zero Handle")
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		none := h.Wrap(func(sqlstore.DBTX) sqlstore.DBTX { return nil })
		requireRefusal(t, "DeleteSubject through a wrapper that returns nil", sqlstore.DeleteSubject(ctx, none, "s"), "DeleteSubject: a nil wrapper")
		for subject, want := range badSubjectTexts {
			requireRefusal(t, "DeleteSubject", sqlstore.DeleteSubject(ctx, h, subject), "DeleteSubject: "+want)
		}
		if len(u.ran) != 0 {
			t.Errorf("a refused call ran %q", u.ran)
		}
	}
}

func TestDeleteSubject_ArgumentsOfEachStatement(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	call := func(h sqlstore.Handle) ([]any, error) { return nil, sqlstore.DeleteSubject(ctx, h, "s") }
	tables := []string{"tokens", "challenges", "challenge_counters", "totp", "recovery_codes", "recovery_sheets", "webauthn_credentials", "webauthn_handles"}
	want, replies, faults := make([]ran, 0, len(tables)+1), make([]reply, 0, len(tables)+1), make([]fault, 0, len(tables)+1)
	want, replies = append(want, ran{"INSERT INTO goauth_subjects (subject, rev) VALUES", []driver.Value{"s"}}), append(replies, locked)
	for _, table := range tables {
		faults = append(faults, fault{table, append(slices.Clone(replies), reply{err: errScripted})})
		want, replies = append(want, ran{"DELETE FROM goauth_" + table + " WHERE subject = ", []driver.Value{"s"}}), append(replies, reply{affected: 2})
	}
	requireStatements(t, []statements{
		{name: "DeleteSubject", replies: replies, call: call, want: want, units: "BEGIN COMMIT"},
		{name: "DeleteSubject in a transaction", bound: true, replies: replies, call: call, want: want, units: "SAVEPOINT RELEASE"},
	})
	requireFaults(t, "DeleteSubject", append(faults, fault{"the lock", []reply{{err: errScripted}}}), call)
}

// The attack is a mistake: a limit that SQLite reads as none, or an instant that every
// record is older than, empties the tables, and a consumed flow can be used again.
func TestSweep_RefusesZeroLimitZeroInstantAndBoundHandle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	sweep := func(h sqlstore.Handle, before time.Time, limit int) func() ([]any, error) {
		return func() ([]any, error) { swept, err := sqlstore.Sweep(ctx, h, before, limit); return answers(swept), err }
	}
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := sqlstore.NewTx(new(sql.Tx), d)
		if err != nil {
			t.Fatal(err)
		}
		requireRefused(t, u, []refused{
			{"the zero handle", sweep(sqlstore.Handle{}, time.Time{}, 0), "Sweep: the zero Handle"},
			{"a transaction", sweep(bound, time.Time{}, 0), "Sweep: refused on a handle bound to a transaction"},
			{"a zero instant", sweep(h, time.Time{}, 0), "Sweep: before: zero instant"},
			{"an instant out of range", sweep(h, sessionTooFar, 1), "Sweep: before: instant out of range"},
			{"a limit of 0", sweep(h, now, 0), "Sweep: a limit below 1"},
			{"a limit of -1", sweep(h, now, -1), "Sweep: a limit below 1"},
			{"the lowest limit", sweep(h, now, math.MinInt), "Sweep: a limit below 1"},
		})
	}
}

// What it deletes, in the order of the fields of Swept, and what it says beside an error:
// what was gone before it.
func TestSweep_StatementsAndCounts(t *testing.T) {
	t.Parallel()
	type step struct {
		reply reply
		text  string
		args  []driver.Value
		swept sqlstore.Swept // when this step fails
	}
	due := func(d sqlstore.Dialect, table, key, at string) string {
		of := key
		if strings.Contains(key, ",") {
			of = "(" + key + ")"
		}
		chosen := "SELECT " + key + " FROM goauth_" + table + " WHERE " + at + " <= ? LIMIT ?"
		text := "DELETE FROM goauth_" + table + " WHERE " + of + " IN (" + chosen + ") AND " + at + " <= ?"
		if d == sqlstore.Postgres {
			text = "WITH due AS MATERIALIZED (" + chosen + " FOR UPDATE SKIP LOCKED) DELETE FROM goauth_" + table + " WHERE " + of + " IN (SELECT " + key + " FROM due) AND " + at + " <= ?"
			for _, number := range []string{"$1", "$2", "$3"} {
				text = strings.Replace(text, "?", number, 1)
			}
		}
		return text
	}
	bounds := []driver.Value{sessionNow, int64(9), sessionNow}
	for _, d := range dialects {
		steps := []step{
			{reply{affected: 1}, due(d, "flows", "id", "expires_at"), bounds, sqlstore.Swept{}},
			{reply{rows: [][]driver.Value{{"f"}, {"g"}}}, "SELECT family FROM goauth_families WHERE expires_at <= ", bounds[:2], sqlstore.Swept{Flows: 1}},
			{oneRow, "UPDATE goauth_families SET generation = generation WHERE family = ", []driver.Value{"f", sessionNow}, sqlstore.Swept{Flows: 1}},
			{reply{affected: 5}, "DELETE FROM goauth_session_tokens WHERE family = ", []driver.Value{"f"}, sqlstore.Swept{Flows: 1}},
			{oneRow, "DELETE FROM goauth_families WHERE family = ", []driver.Value{"f"}, sqlstore.Swept{Flows: 1}},
			// The second one is gone by the time it is locked, and is not counted.
			{nothing, "UPDATE goauth_families SET generation = generation WHERE family = ", []driver.Value{"g", sessionNow}, sqlstore.Swept{Flows: 1, Sessions: 1}},
			{reply{affected: 3}, due(d, "tokens", "digest", "expires_at"), bounds, sqlstore.Swept{Flows: 1, Sessions: 1}},
			{reply{affected: 4}, due(d, "challenges", "id", "hard_expires_at"), bounds, sqlstore.Swept{Flows: 1, Sessions: 1, Tokens: 3}},
			{reply{affected: 5}, due(d, "challenge_counters", "subject, class, session", "window_ends"), bounds, sqlstore.Swept{Flows: 1, Sessions: 1, Tokens: 3, Challenges: 4}},
			{reply{affected: 6}, due(d, "attempts", "k", "reset_at"), bounds, sqlstore.Swept{Flows: 1, Sessions: 1, Tokens: 3, Challenges: 4, ChallengeCounters: 5}},
			{
				reply{affected: 7}, due(d, "totp", "subject, slot", "slot = 1 AND expires_at"), bounds,
				sqlstore.Swept{Flows: 1, Sessions: 1, Tokens: 3, Challenges: 4, ChallengeCounters: 5, Attempts: 6},
			},
		}
		for failing := range len(steps) + 1 {
			s, want := &scripted{}, sqlstore.Swept{Flows: 1, Sessions: 1, Tokens: 3, Challenges: 4, ChallengeCounters: 5, Attempts: 6, PendingTOTP: 7}
			for i, step := range steps {
				if i == failing {
					s.replies, want = append(s.replies, reply{err: errScripted}), step.swept
					break
				}
				s.replies = append(s.replies, step.reply)
			}
			swept, err := sqlstore.Sweep(soon(t), s.handle(t, d), now.Add(999*time.Nanosecond), 9)
			if fails := failing < len(steps); swept != want || (err != nil) != fails || fails && (!errors.Is(err, errScripted) || !strings.HasPrefix(err.Error(), "sqlstore: Sweep: ")) {
				t.Errorf("dialect %d, step %d fails: Sweep = (%+v, %v), want %+v", d, failing, swept, err, want)
			}
			for i, r := range s.ran {
				if text := strings.Join(strings.Fields(r.text), " "); !strings.HasPrefix(text, steps[i].text) || !reflect.DeepEqual(r.args, steps[i].args) {
					t.Errorf("dialect %d, statement %d is %s with %v, want %s with %v", d, i+1, text, r.args, steps[i].text, steps[i].args)
				}
				requirePlaceholders(t, d, r)
			}
		}
		one := &scripted{replies: []reply{nothing, nothing, nothing, nothing, nothing, nothing, nothing}}
		if swept, err := sqlstore.Sweep(soon(t), one.handle(t, d), now, 1); err != nil || swept != (sqlstore.Swept{}) || one.ran[0].args[1] != int64(1) {
			t.Errorf("dialect %d: Sweep with a limit of 1 = (%+v, %v)", d, swept, err)
		}
		gone := &scripted{replies: []reply{nothing, row("f"), oneRow, nothing, nothing}}
		if swept, err := sqlstore.Sweep(soon(t), gone.handle(t, d), now, 9); err == nil || swept != (sqlstore.Swept{}) {
			t.Errorf("dialect %d: a family that vanished from under its lock: (%+v, %v), want an error", d, swept, err)
		}
	}
}
