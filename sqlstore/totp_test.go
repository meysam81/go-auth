package sqlstore_test

import (
	"database/sql/driver"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/totp"
)

var (
	sealedA = keyring.Sealed{1, 2}
	sealedB = keyring.Sealed{3, 4}
)

func pendingRecord() totp.Record {
	return totp.Record{
		Subject: "s", ID: "p", Secret: sealedA, State: totp.Pending, LastStep: 4, Failures: 3, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
}

func currentRecord() totp.Record {
	return totp.Record{
		Subject: "s", ID: "c", Secret: sealedA, State: totp.Enabled, LastStep: math.MaxInt64, Failures: 3, CreatedAt: now.Add(-time.Hour), ConfirmedAt: now,
	}
}

func newTOTPStore(t *testing.T, h sqlstore.Handle) *sqlstore.TOTPStore {
	t.Helper()
	s, err := sqlstore.NewTOTPStore(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewTOTPStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewTOTPStore(sqlstore.Handle{})
	requireRefusal(t, "NewTOTPStore of the zero handle", err, "NewTOTPStore: the zero Handle")
	if s != nil {
		t.Error("NewTOTPStore returned a store beside its error")
	}
}

func TestTOTPStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, s := range []*sqlstore.TOTPStore{nil, {}} {
		requireNilStores(t, map[string]func() ([]any, error){
			"TOTPStore.PutPending": func() ([]any, error) { return nil, s.PutPending(ctx, pendingRecord(), now) },
			"TOTPStore.Insert":     func() ([]any, error) { return nil, s.Insert(ctx, currentRecord(), now) },
			"TOTPStore.Pending":    func() ([]any, error) { got, err := s.Pending(ctx, "s", now); return answers(got), err },
			"TOTPStore.Current":    func() ([]any, error) { got, err := s.Current(ctx, "s"); return answers(got), err },
			"TOTPStore.CountAttempt": func() ([]any, error) {
				n, ok, err := s.CountAttempt(ctx, "s", "c", 5, now)
				return answers(n, ok), err
			},
			"TOTPStore.AdvanceStep": func() ([]any, error) {
				ok, err := s.AdvanceStep(ctx, "s", "c", 9, now)
				return answers(ok), err
			},
			"TOTPStore.Enable": func() ([]any, error) {
				ok, err := s.Enable(ctx, "s", "p", sealedB, 9, now)
				return answers(ok), err
			},
			"TOTPStore.Reseal": func() ([]any, error) {
				ok, err := s.Reseal(ctx, "s", "c", sealedA, sealedB, now)
				return answers(ok), err
			},
			"TOTPStore.Delete": func() ([]any, error) { return nil, s.Delete(ctx, "s", now) },
		})
	}
}

func TestTOTPStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const tooHigh = uint64(math.MaxInt64) + 1
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s := newTOTPStore(t, h)
		var calls []refused
		add := func(name, want string, call func() ([]any, error)) {
			calls = append(calls, refused{name, call, "TOTPStore." + name + ": " + want})
		}
		for name, tc := range map[string]struct {
			good   func() totp.Record
			states []totp.State // that have no place in its slot
			write  func(r totp.Record, at time.Time) error
		}{
			"PutPending": {
				pendingRecord, []totp.State{totp.StateUnset, totp.Enabled, totp.Disabled, 4, 255},
				func(r totp.Record, at time.Time) error { return s.PutPending(ctx, r, at) },
			},
			"Insert": {
				currentRecord, []totp.State{totp.StateUnset, totp.Pending, 4, 255},
				func(r totp.Record, at time.Time) error { return s.Insert(ctx, r, at) },
			},
		} {
			record := func(want string, at time.Time, change func(r *totp.Record)) {
				r := tc.good()
				change(&r)
				add(name, want, func() ([]any, error) { return nil, tc.write(r, at) })
			}
			record("now: zero instant", time.Time{}, func(r *totp.Record) { *r = totp.Record{} })
			record("now: instant out of range", outOfRange, func(*totp.Record) {})
			for subject, want := range badSubjects {
				record(want, now, func(r *totp.Record) { *r = totp.Record{Subject: subject} })
			}
			record("id is not valid UTF-8", now, func(r *totp.Record) { r.ID = "\xff" })
			record("id holds a NUL byte", now, func(r *totp.Record) { r.ID = "\x00" })
			record("empty sealed secret", now, func(r *totp.Record) { r.Secret = nil })
			for _, state := range tc.states {
				record("a state that has no place in its slot", now, func(r *totp.Record) { r.State = state })
			}
			record("last step: number above", now, func(r *totp.Record) { r.LastStep = tooHigh })
			record("negative failures", now, func(r *totp.Record) { r.Failures = -1 })
			record("created at: zero instant", now, func(r *totp.Record) { r.CreatedAt = time.Time{} })
			record("confirmed at: instant out of range", now, func(r *totp.Record) { r.ConfirmedAt = outOfRange })
			record("expiry: instant out of range", now, func(r *totp.Record) { r.ExpiresAt = outOfRange })
		}
		// The methods on one record: what they are given beside the subject, the id and now
		// is wrong too, so that the order shows.
		for name, call := range map[string]func(subject, id string, at time.Time) ([]any, error){
			"CountAttempt": func(subject, id string, at time.Time) ([]any, error) {
				n, ok, err := s.CountAttempt(ctx, subject, id, 0, at)
				return answers(n, ok), err
			},
			"AdvanceStep": func(subject, id string, at time.Time) ([]any, error) {
				ok, err := s.AdvanceStep(ctx, subject, id, tooHigh, at)
				return answers(ok), err
			},
			"Enable": func(subject, id string, at time.Time) ([]any, error) {
				ok, err := s.Enable(ctx, subject, id, nil, tooHigh, at)
				return answers(ok), err
			},
			"Reseal": func(subject, id string, at time.Time) ([]any, error) {
				ok, err := s.Reseal(ctx, subject, id, nil, nil, at)
				return answers(ok), err
			},
			"Pending": func(subject, _ string, at time.Time) ([]any, error) {
				got, err := s.Pending(ctx, subject, at)
				return answers(got), err
			},
			"Delete": func(subject, _ string, at time.Time) ([]any, error) { return nil, s.Delete(ctx, subject, at) },
		} {
			add(name, "now: zero instant", func() ([]any, error) { return call("", "\xff", time.Time{}) })
			add(name, "now: instant out of range", func() ([]any, error) { return call("s", "c", outOfRange) })
			for subject, want := range badSubjects {
				add(name, want, func() ([]any, error) { return call(subject, "\xff", now) })
			}
			if name != "Pending" && name != "Delete" {
				add(name, "id is not valid UTF-8", func() ([]any, error) { return call("s", "\xff", now) })
				add(name, "id holds a NUL byte", func() ([]any, error) { return call("s", "\x00", now) })
			}
		}
		for subject, want := range badSubjects {
			add("Current", want, func() ([]any, error) { got, err := s.Current(ctx, subject); return answers(got), err })
		}
		add("AdvanceStep", "step: number above", func() ([]any, error) {
			ok, err := s.AdvanceStep(ctx, "s", "c", tooHigh, now)
			return answers(ok), err
		})
		add("Enable", "empty sealed secret", func() ([]any, error) {
			ok, err := s.Enable(ctx, "s", "p", keyring.Sealed{}, tooHigh, now)
			return answers(ok), err
		})
		add("Enable", "step: number above", func() ([]any, error) {
			ok, err := s.Enable(ctx, "s", "p", sealedB, tooHigh, now)
			return answers(ok), err
		})
		add("Reseal", "empty sealed secret", func() ([]any, error) {
			ok, err := s.Reseal(ctx, "s", "c", sealedA, keyring.Sealed{}, now)
			return answers(ok), err
		})
		requireRefused(t, u, calls)

		bound := &scripted{}
		ok, boundErr := newTOTPStore(t, bound.boundHandle(t, d)).AdvanceStep(ctx, "", "\xff", tooHigh, time.Time{})
		requireRefusal(t, "AdvanceStep in a transaction", boundErr, "TOTPStore.AdvanceStep: refused on a handle bound to a transaction")
		if ok || len(bound.ran) != 0 {
			t.Errorf("AdvanceStep in a transaction = %v, and %+v ran", ok, bound.ran)
		}
	}
}

func TestTOTPStore_StatementsOfTheDialect(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	type args = []driver.Value
	put := func(r totp.Record) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) { return nil, newTOTPStore(t, h).PutPending(ctx, r, now) }
	}
	insert := func(r totp.Record) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) { return nil, newTOTPStore(t, h).Insert(ctx, r, now) }
	}
	disabled := currentRecord()
	disabled.State = totp.Disabled
	fresh := pendingRecord()
	fresh.LastStep, fresh.Failures = 0, 0
	pending := func(h sqlstore.Handle) ([]any, error) {
		got, err := newTOTPStore(t, h).Pending(ctx, "s", now)
		return answers(got), err
	}
	current := func(h sqlstore.Handle) ([]any, error) {
		got, err := newTOTPStore(t, h).Current(ctx, "s")
		return answers(got), err
	}
	count := func(h sqlstore.Handle) ([]any, error) {
		n, ok, err := newTOTPStore(t, h).CountAttempt(ctx, "s", "c", 5, now)
		return answers(n, ok), err
	}
	advance := func(h sqlstore.Handle) ([]any, error) {
		ok, err := newTOTPStore(t, h).AdvanceStep(ctx, "s", "c", math.MaxInt64, now)
		return answers(ok), err
	}
	enable := func(h sqlstore.Handle) ([]any, error) {
		ok, err := newTOTPStore(t, h).Enable(ctx, "s", "p", sealedB, 9, now)
		return answers(ok), err
	}
	reseal := func(h sqlstore.Handle) ([]any, error) {
		ok, err := newTOTPStore(t, h).Reseal(ctx, "s", "c", sealedA, sealedB, now)
		return answers(ok), err
	}
	const fill = "INSERT INTO goauth_totp (subject, slot, id, secret, state, last_step, failures, created_at, confirmed_at, expires_at)"
	filled := func(values ...driver.Value) ran { return ran{fill, append(args{"s"}, values...)} }
	putArgs := filled(int64(1), "p", []byte{1, 2}, int64(1), int64(4), int64(3), micros-hour, nil, micros+hour)
	insertArgs := func(state int64) ran {
		return filled(int64(2), "c", []byte{1, 2}, state, int64(math.MaxInt64), int64(3), micros-hour, micros, nil)
	}
	counted := ran{"UPDATE goauth_totp SET failures = failures + 1", args{int64(5), "s", "c", int64(5), micros}}
	state := ran{"SELECT state FROM goauth_totp", args{"s", "c"}}
	take := ran{"DELETE FROM goauth_totp WHERE subject = ", args{"s", "p", micros}}
	step := ran{"UPDATE goauth_totp SET last_step", args{int64(math.MaxInt64), "s", "c", int64(math.MaxInt64)}}
	swap := ran{"UPDATE goauth_totp SET secret", args{[]byte{3, 4}, "s", "c", []byte{1, 2}}}
	remove := ran{"DELETE FROM goauth_totp WHERE subject = ", args{"s"}}
	pendingRow := row("p", []byte{1, 2}, int64(1), int64(4), int64(3), micros-hour, nil, micros+hour)
	currentRow := func(state int64) reply {
		return row("c", []byte{1, 2}, state, int64(math.MaxInt64), int64(3), micros-hour, micros, nil)
	}
	requireStatements(t, []statements{
		{name: "PutPending", replies: []reply{locked, oneRow}, call: put(pendingRecord()), want: []ran{lockOf, putArgs}, units: "BEGIN COMMIT"},
		{
			name: "PutPending of a fresh one", replies: []reply{locked, oneRow}, call: put(fresh), units: "BEGIN COMMIT",
			want: []ran{lockOf, filled(int64(1), "p", []byte{1, 2}, int64(1), int64(0), int64(0), micros-hour, nil, micros+hour)},
		},
		{name: "Insert", replies: []reply{locked, oneRow}, call: insert(currentRecord()), want: []ran{lockOf, insertArgs(2)}, units: "BEGIN COMMIT"},
		{name: "Insert of a disabled one", replies: []reply{locked, oneRow}, call: insert(disabled), want: []ran{lockOf, insertArgs(3)}, units: "BEGIN COMMIT"},
		{
			name: "Insert beside a current one", replies: []reply{locked, nothing}, call: insert(currentRecord()), want: []ran{lockOf, insertArgs(2)},
			units: "BEGIN ROLLBACK", err: store.ErrDuplicate,
		},
		{name: "Pending", replies: []reply{pendingRow}, call: pending, want: []ran{{"SELECT id, secret", args{"s", micros}}}, answer: answers(pendingRecord())},
		{name: "Pending of none", replies: []reply{nothing}, call: pending, want: []ran{{"SELECT id, secret", args{"s", micros}}}, err: store.ErrNotFound},
		{name: "Current", replies: []reply{currentRow(2)}, call: current, want: []ran{{"SELECT id, secret", args{"s"}}}, answer: answers(currentRecord())},
		{name: "Current that is disabled", replies: []reply{currentRow(3)}, call: current, want: []ran{{"SELECT id, secret", args{"s"}}}, answer: answers(disabled)},
		{name: "Current of none", replies: []reply{nothing}, call: current, want: []ran{{"SELECT id, secret", args{"s"}}}, err: store.ErrNotFound},
		{name: "CountAttempt", replies: []reply{row(int64(4))}, call: count, want: []ran{counted}, answer: answers(4, true)},
		{name: "CountAttempt that counts nothing", replies: []reply{nothing}, call: count, want: []ran{counted}, answer: answers(0, false)},
		{name: "CountAttempt in a transaction", bound: true, replies: []reply{row(int64(4))}, call: count, want: []ran{counted}, answer: answers(4, true)},
		{
			name: "CountAttempt in a transaction on a disabled record", bound: true, replies: []reply{nothing, row(int64(3))}, call: count,
			want: []ran{counted, state}, answer: answers(0, false),
		},
		{
			name: "CountAttempt in a transaction on a full pending record", bound: true, replies: []reply{nothing, row(int64(1))}, call: count,
			want: []ran{counted, state}, answer: answers(0, false),
		},
		{
			name: "CountAttempt in a transaction on no record", bound: true, replies: []reply{nothing, nothing}, call: count,
			want: []ran{counted, state}, answer: answers(0, false),
		},
		{name: "AdvanceStep", replies: []reply{oneRow}, call: advance, want: []ran{step}, answer: answers(true)},
		{name: "AdvanceStep refused", replies: []reply{nothing}, call: advance, want: []ran{step}, answer: answers(false)},
		{
			// The bytes that Enable is given are stored, and the record keeps when it was made.
			name: "Enable", replies: []reply{locked, row(micros - 7), oneRow}, call: enable, units: "BEGIN COMMIT", answer: answers(true),
			want: []ran{lockOf, take, filled(int64(2), "p", []byte{3, 4}, int64(2), int64(9), int64(0), micros-7, micros, nil)},
		},
		{name: "Enable of none", replies: []reply{locked, nothing}, call: enable, want: []ran{lockOf, take}, units: "BEGIN ROLLBACK", answer: answers(false)},
		{
			name: "Enable of none in a transaction", bound: true, replies: []reply{locked, nothing}, call: enable, want: []ran{lockOf, take},
			units: "SAVEPOINT ROLLBACK RELEASE", answer: answers(false),
		},
		{name: "Reseal", replies: []reply{oneRow}, call: reseal, want: []ran{swap}, answer: answers(true)},
		{name: "Reseal of other bytes", replies: []reply{nothing}, call: reseal, want: []ran{swap}, answer: answers(false)},
		{
			name: "Delete", replies: []reply{locked, nothing, {affected: 2}}, want: []ran{lockOf, remove, remove}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newTOTPStore(t, h).Delete(ctx, "s", now) },
		},
	})
	// A rollback of the caller's would forget the failures of an enabled secret (CWE-307).
	for _, d := range dialects {
		s := &scripted{replies: []reply{nothing, row(int64(2))}}
		results, err := count(s.boundHandle(t, d))
		requireRefusal(t, "CountAttempt in a transaction on an enabled record", err, "TOTPStore.CountAttempt: refused on a handle bound to a transaction")
		if !allZero(results) {
			t.Errorf("dialect %d: %+v beside the refusal", d, results)
		}
	}
}

// What does not decode is a fault, never a subject without an authenticator: that one
// signs in with a password alone (CWE-636).
func TestTOTPStore_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	pendingRow := row("p", []byte{1, 2}, int64(1), int64(4), int64(3), micros-hour, nil, micros+hour)
	currentRow := row("c", []byte{1, 2}, int64(2), int64(4), int64(3), micros-hour, micros, nil)
	of := func(good reply, states ...int64) []fault {
		faults := append(broken(nil, good, nil),
			fault{"a negative last step", []reply{changed(good, 3, int64(-1))}}, fault{"negative failures", []reply{changed(good, 4, int64(-1))}},
			fault{"confirmed at is text", []reply{changed(good, 6, "7")}}, fault{"expires at is bytes", []reply{changed(good, 7, []byte("7"))}})
		for _, state := range states {
			faults = append(faults, fault{"a state of another slot, or of none", []reply{changed(good, 2, state)}})
		}
		return faults
	}
	// 257, 258 and 259 are 1, 2 and 3 when they are cut to eight bits.
	requireFaults(t, "TOTPStore.Pending", of(pendingRow, 0, 2, 3, 4, 255, 257, -255), func(h sqlstore.Handle) ([]any, error) {
		got, err := newTOTPStore(t, h).Pending(ctx, "s", now)
		return answers(got), err
	})
	requireFaults(t, "TOTPStore.Current", of(currentRow, 0, 1, 4, 255, 258, 259, -254), func(h sqlstore.Handle) ([]any, error) {
		got, err := newTOTPStore(t, h).Current(ctx, "s")
		return answers(got), err
	})
	count := func(h sqlstore.Handle) ([]any, error) {
		n, ok, err := newTOTPStore(t, h).CountAttempt(ctx, "s", "c", 5, now)
		return answers(n, ok), err
	}
	requireFaults(t, "TOTPStore.CountAttempt", append(broken(nil, row(int64(1)), nil), fault{"a negative count", []reply{row(int64(-1))}}), count)
	for _, f := range broken([]reply{nothing}, row(int64(2)), nil) {
		for _, d := range dialects {
			results, err := count((&scripted{replies: f.replies}).boundHandle(t, d))
			if err == nil || !allZero(results) || errors.Is(err, store.ErrNotFound) {
				t.Errorf("dialect %d, CountAttempt in a transaction, %s = (%+v, %v), want an error", d, f.name, results, err)
			}
		}
	}
	failing := fault{"the statement fails", []reply{{err: errScripted}}}
	two := fault{"two rows are written", []reply{{affected: 2}}}
	requireFaults(t, "TOTPStore.AdvanceStep", []fault{failing, two}, func(h sqlstore.Handle) ([]any, error) {
		ok, err := newTOTPStore(t, h).AdvanceStep(ctx, "s", "c", 9, now)
		return answers(ok), err
	})
	requireFaults(t, "TOTPStore.Reseal", []fault{failing, two}, func(h sqlstore.Handle) ([]any, error) {
		ok, err := newTOTPStore(t, h).Reseal(ctx, "s", "c", sealedA, sealedB, now)
		return answers(ok), err
	})
	write := fault{"the write fails", []reply{locked, {err: errScripted}}}
	requireFaults(t, "TOTPStore.PutPending", []fault{failing, write}, func(h sqlstore.Handle) ([]any, error) {
		return nil, newTOTPStore(t, h).PutPending(ctx, pendingRecord(), now)
	})
	requireFaults(t, "TOTPStore.Insert", []fault{failing, write, {"two rows are written", []reply{locked, {affected: 2}}}}, func(h sqlstore.Handle) ([]any, error) {
		return nil, newTOTPStore(t, h).Insert(ctx, currentRecord(), now)
	})
	requireFaults(t, "TOTPStore.Delete", []fault{failing, write, {"the second one fails", []reply{locked, nothing, {err: errScripted}}}}, func(h sqlstore.Handle) ([]any, error) {
		return nil, newTOTPStore(t, h).Delete(ctx, "s", now)
	})
	requireFaults(t, "TOTPStore.Enable", append(broken([]reply{locked}, row(micros), nil), failing, fault{"the current record is not written", []reply{locked, row(micros), {err: errScripted}}}),
		func(h sqlstore.Handle) ([]any, error) {
			ok, err := newTOTPStore(t, h).Enable(ctx, "s", "p", sealedB, 9, now)
			return answers(ok), err
		})
}
