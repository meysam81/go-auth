package sqlstore_test

import (
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

func recoverySheet() recovery.Sheet {
	return recovery.Sheet{Subject: "s", ID: "sheet", Digests: twoKinds, CreatedAt: now.Add(-time.Hour)}
}

func newRecoveryStore(t *testing.T, h sqlstore.Handle) *sqlstore.RecoveryStore {
	t.Helper()
	s, err := sqlstore.NewRecoveryStore(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewRecoveryStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewRecoveryStore(sqlstore.Handle{})
	requireRefusal(t, "NewRecoveryStore of the zero handle", err, "NewRecoveryStore: the zero Handle")
	if s != nil {
		t.Error("NewRecoveryStore returned a store beside its error")
	}
}

func TestRecoveryStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, s := range []*sqlstore.RecoveryStore{nil, {}} {
		requireNilStores(t, map[string]func() ([]any, error){
			"RecoveryStore.Replace": func() ([]any, error) { return nil, s.Replace(ctx, recoverySheet(), now) },
			"RecoveryStore.Status":  func() ([]any, error) { got, err := s.Status(ctx, "s"); return answers(got), err },
			"RecoveryStore.Find":    func() ([]any, error) { got, err := s.Find(ctx, "s", twoKinds, now); return answers(got), err },
			"RecoveryStore.Spend":   func() ([]any, error) { got, err := s.Spend(ctx, "s", twoKinds, now); return answers(got), err },
			"RecoveryStore.Delete":  func() ([]any, error) { return nil, s.Delete(ctx, "s", now) },
		})
	}
}

func TestRecoveryStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s := newRecoveryStore(t, h)
		var calls []refused
		add := func(name, want string, call func() ([]any, error)) {
			calls = append(calls, refused{name, call, "RecoveryStore." + name + ": " + want})
		}
		sheet := func(want string, at time.Time, change func(s *recovery.Sheet)) {
			given := recoverySheet()
			change(&given)
			add("Replace", want, func() ([]any, error) { return nil, s.Replace(ctx, given, at) })
		}
		empty := []keyring.Digest{nil}
		sheet("now: zero instant", time.Time{}, func(s *recovery.Sheet) { *s = recovery.Sheet{ID: "\xff", Digests: empty} })
		sheet("now: instant out of range", outOfRange, func(*recovery.Sheet) {})
		for subject, want := range badSubjects {
			sheet(want, now, func(s *recovery.Sheet) { *s = recovery.Sheet{Subject: subject, ID: "\xff", Digests: empty} })
		}
		sheet("sheet id is not valid UTF-8", now, func(s *recovery.Sheet) { s.ID, s.Digests = "\xff", empty })
		sheet("sheet id holds a NUL byte", now, func(s *recovery.Sheet) { s.ID = "\x00" })
		sheet("empty digest", now, func(s *recovery.Sheet) { s.Digests, s.CreatedAt = []keyring.Digest{digestA, {}}, time.Time{} })
		sheet("created at: zero instant", now, func(s *recovery.Sheet) { s.CreatedAt = time.Time{} })
		for name, call := range map[string]func(subject string, at time.Time) ([]any, error){
			"Find": func(subject string, at time.Time) ([]any, error) {
				got, err := s.Find(ctx, subject, nil, at)
				return answers(got), err
			},
			"Spend": func(subject string, at time.Time) ([]any, error) {
				got, err := s.Spend(ctx, subject, nil, at)
				return answers(got), err
			},
			"Delete": func(subject string, at time.Time) ([]any, error) { return nil, s.Delete(ctx, subject, at) },
		} {
			add(name, "now: zero instant", func() ([]any, error) { return call("", time.Time{}) })
			add(name, "now: instant out of range", func() ([]any, error) { return call("s", outOfRange) })
			for subject, want := range badSubjects {
				add(name, want, func() ([]any, error) { return call(subject, now) })
			}
			if name == "Delete" {
				continue
			}
			if results, err := call("s", now); !errors.Is(err, store.ErrNotFound) || !allZero(results) {
				t.Errorf("%s of no digests = (%+v, %v), want store.ErrNotFound", name, results, err)
			}
		}
		for subject, want := range badSubjects {
			add("Status", want, func() ([]any, error) { got, err := s.Status(ctx, subject); return answers(got), err })
		}
		requireRefused(t, u, calls)
	}
}

func TestRecoveryStore_StatementsOfTheDialect(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	type args = []driver.Value
	status := func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Status(ctx, "s")
		return answers(got), err
	}
	find := func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Find(ctx, "s", twoKinds, now)
		return answers(got), err
	}
	spend := func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Spend(ctx, "s", twoKinds, now)
		return answers(got), err
	}
	want := recovery.Status{SheetID: "sheet", Remaining: 9, CreatedAt: now}
	hold := ran{"UPDATE goauth_recovery_sheets SET id = id", args{"s"}}
	mark := ran{"UPDATE goauth_recovery_codes SET used_at", args{micros, "s", []byte{1, 2, 3}, []byte{4, 5}}}
	rest := ran{"SELECT count(*) FROM goauth_recovery_codes", args{"s"}}
	forget := ran{"DELETE FROM goauth_recovery_codes", args{"s"}}
	look := ran{"SELECT s.id, s.created_at", args{"s", []byte{1, 2, 3}, []byte{4, 5}}}
	requireStatements(t, []statements{
		{
			name: "Replace", replies: []reply{locked, oneRow, {affected: 8}, oneRow, oneRow}, units: "BEGIN COMMIT",
			call: func(h sqlstore.Handle) ([]any, error) {
				return nil, newRecoveryStore(t, h).Replace(ctx, recoverySheet(), now)
			},
			want: []ran{
				lockOf, {"INSERT INTO goauth_recovery_sheets", args{"s", "sheet", micros - hour}}, forget,
				{"INSERT INTO goauth_recovery_codes", args{"s", []byte{1, 2, 3}}}, {"INSERT INTO goauth_recovery_codes", args{"s", []byte{4, 5}}},
			},
		},
		{name: "Status", replies: []reply{row("sheet", micros, int64(9))}, call: status, want: []ran{{"SELECT s.id, s.created_at", args{"s"}}}, answer: answers(want)},
		{name: "Status of none", replies: []reply{nothing}, call: status, want: []ran{{"SELECT s.id, s.created_at", args{"s"}}}, err: store.ErrNotFound},
		{name: "Find", replies: []reply{row("sheet", micros, int64(9))}, call: find, want: []ran{look}, answer: answers(want)},
		{name: "Find of none", replies: []reply{nothing}, call: find, want: []ran{look}, err: store.ErrNotFound},
		{
			name: "Spend", replies: []reply{locked, row("sheet", micros), oneRow, row(int64(9))}, call: spend, want: []ran{lockOf, hold, mark, rest},
			units: "BEGIN COMMIT", answer: answers(want),
		},
		{name: "Spend without a sheet", replies: []reply{locked, nothing}, call: spend, want: []ran{lockOf, hold}, units: "BEGIN ROLLBACK", err: store.ErrNotFound},
		{
			name: "Spend of no code", replies: []reply{locked, row("sheet", micros), nothing}, call: spend, want: []ran{lockOf, hold, mark},
			units: "BEGIN ROLLBACK", err: store.ErrNotFound,
		},
		{
			name: "Delete", replies: []reply{locked, nothing, {affected: 8}, oneRow}, units: "BEGIN COMMIT",
			want: []ran{lockOf, hold, forget, {"DELETE FROM goauth_recovery_sheets", args{"s"}}},
			call: func(h sqlstore.Handle) ([]any, error) { return nil, newRecoveryStore(t, h).Delete(ctx, "s", now) },
		},
	})
}

func TestRecoveryStore_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx, stored := soon(t), row("sheet", micros, int64(9))
	status := append(broken(nil, stored, nil), fault{"a negative count", []reply{changed(stored, 2, int64(-1))}})
	requireFaults(t, "RecoveryStore.Status", status, func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Status(ctx, "s")
		return answers(got), err
	})
	requireFaults(t, "RecoveryStore.Find", status, func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Find(ctx, "s", twoKinds, now)
		return answers(got), err
	})
	held := row("sheet", micros)
	failing, failed := fault{"the lock fails", []reply{{err: errScripted}}}, reply{err: errScripted}
	spends := append(broken([]reply{locked}, held, nil), broken([]reply{locked, held, oneRow}, row(int64(9)), nil)...)
	requireFaults(t, "RecoveryStore.Spend", append(spends, failing,
		fault{"the code is not marked", []reply{locked, held, failed}}, fault{"two codes are marked", []reply{locked, held, {affected: 2}}},
		fault{"a negative count", []reply{locked, held, oneRow, row(int64(-1))}},
	), func(h sqlstore.Handle) ([]any, error) {
		got, err := newRecoveryStore(t, h).Spend(ctx, "s", twoKinds, now)
		return answers(got), err
	})
	requireFaults(t, "RecoveryStore.Replace", []fault{
		failing, {"the sheet is not written", []reply{locked, failed}}, {"the codes stay", []reply{locked, oneRow, failed}},
		{"the last code is not written", []reply{locked, oneRow, nothing, oneRow, failed}},
	}, func(h sqlstore.Handle) ([]any, error) {
		return nil, newRecoveryStore(t, h).Replace(ctx, recoverySheet(), now)
	})
	requireFaults(t, "RecoveryStore.Delete", []fault{
		failing, {"the sheet is not held", []reply{locked, failed}}, {"the codes stay", []reply{locked, nothing, failed}},
		{"the sheet stays", []reply{locked, nothing, nothing, failed}},
	}, func(h sqlstore.Handle) ([]any, error) { return nil, newRecoveryStore(t, h).Delete(ctx, "s", now) })
}
