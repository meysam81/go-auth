package sqlstore_test

import (
	"database/sql/driver"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

var (
	outOfRange = time.Unix(math.MaxInt64, 0)
	micros     = now.UnixMicro()
	hour       = time.Hour.Microseconds()
	digestA    = keyring.Digest{1, 2, 3}
	digestB    = keyring.Digest{4, 5}
	twoKinds   = []keyring.Digest{digestA, digestB}

	badSubjects = map[string]string{
		"": "empty subject", strings.Repeat("a", 256): "subject longer than 255 bytes", "a\xff": "subject is not valid UTF-8", "a\x00b": "subject holds a NUL byte",
	}
)

func tokenRecord() token.Record {
	return token.Record{
		Digest: digestA, Purpose: "reset", Subject: "s", Binding: []byte{7}, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
}

func newTokenStore(t *testing.T, h sqlstore.Handle) *sqlstore.TokenStore {
	t.Helper()
	s, err := sqlstore.NewTokenStore(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewTokenStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewTokenStore(sqlstore.Handle{})
	requireRefusal(t, "NewTokenStore of the zero handle", err, "NewTokenStore: the zero Handle")
	if s != nil {
		t.Error("NewTokenStore returned a store beside its error")
	}
}

func TestTokenStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	ctx, r := t.Context(), tokenRecord()
	for _, s := range []*sqlstore.TokenStore{nil, {}} {
		requireNilStores(t, map[string]func() ([]any, error){
			"TokenStore.Insert":  func() ([]any, error) { return nil, s.Insert(ctx, r, now) },
			"TokenStore.Replace": func() ([]any, error) { return nil, s.Replace(ctx, r, now) },
			"TokenStore.Import":  func() ([]any, error) { return nil, s.Import(ctx, r, twoKinds, now) },
			"TokenStore.Consume": func() ([]any, error) { got, err := s.Consume(ctx, "reset", twoKinds, now); return answers(got), err },
			"TokenStore.Find":    func() ([]any, error) { got, err := s.Find(ctx, "reset", twoKinds, now); return answers(got), err },
			"TokenStore.Invalidate": func() ([]any, error) {
				n, err := s.Invalidate(ctx, "reset", "s", now)
				return answers(n), err
			},
		})
	}
}

// Every refusal answers before a statement, in one order: the instant, the subject, the
// rest.
func TestTokenStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s := newTokenStore(t, h)
		var calls []refused
		add := func(name, want string, call func() ([]any, error)) {
			calls = append(calls, refused{name, call, want})
		}
		writes := map[string]func(r token.Record, at time.Time) error{
			"Insert":  func(r token.Record, at time.Time) error { return s.Insert(ctx, r, at) },
			"Replace": func(r token.Record, at time.Time) error { return s.Replace(ctx, r, at) },
			"Import":  func(r token.Record, at time.Time) error { return s.Import(ctx, r, twoKinds, at) },
		}
		for name, write := range writes {
			record := func(what, want string, at time.Time, change func(r *token.Record)) {
				r := tokenRecord()
				change(&r)
				add(name+", "+what, "TokenStore."+name+": "+want, func() ([]any, error) { return nil, write(r, at) })
			}
			record("zero now before all else", "now: zero instant", time.Time{}, func(r *token.Record) { *r = token.Record{} })
			record("now that does not fit", "now: instant out of range", outOfRange, func(*token.Record) {})
			for subject, want := range badSubjects {
				record("a bad subject before the rest", want, now, func(r *token.Record) { *r = token.Record{Subject: subject} })
			}
			record("no digest", "empty digest", now, func(r *token.Record) { r.Digest = nil })
			record("an empty digest", "empty digest", now, func(r *token.Record) { r.Digest = keyring.Digest{} })
			record("a purpose that is not UTF-8", "purpose is not valid UTF-8", now, func(r *token.Record) { r.Purpose = "a\xff" })
			record("a purpose with a NUL", "purpose holds a NUL byte", now, func(r *token.Record) { r.Purpose = "a\x00" })
			record("zero issue", "issued at: zero instant", now, func(r *token.Record) { r.IssuedAt = time.Time{} })
			record("zero expiry", "expiry: zero instant", now, func(r *token.Record) { r.ExpiresAt = time.Time{} })
			record("an expiry that does not fit", "expiry: instant out of range", now, func(r *token.Record) { r.ExpiresAt = outOfRange })
			record("a use that does not fit", "used at: instant out of range", now, func(r *token.Record) { r.UsedAt = outOfRange })
		}
		add("Import of no digests", "TokenStore.Import: no digests", func() ([]any, error) { return nil, s.Import(ctx, tokenRecord(), nil, now) })
		for name, look := range map[string]func(p token.Purpose, digests []keyring.Digest, at time.Time) (token.Record, error){
			"Consume": func(p token.Purpose, digests []keyring.Digest, at time.Time) (token.Record, error) {
				return s.Consume(ctx, p, digests, at)
			},
			"Find": func(p token.Purpose, digests []keyring.Digest, at time.Time) (token.Record, error) {
				return s.Find(ctx, p, digests, at)
			},
		} {
			for _, tc := range []struct {
				purpose token.Purpose
				digests []keyring.Digest
				at      time.Time
				want    string
			}{
				{"\xff", nil, time.Time{}, "now: zero instant"},
				{"reset", twoKinds, outOfRange, "now: instant out of range"},
				{"\xff", nil, now, "purpose is not valid UTF-8"},
				{"\x00", twoKinds, now, "purpose holds a NUL byte"},
			} {
				add(name, "TokenStore."+name+": "+tc.want, func() ([]any, error) {
					got, err := look(tc.purpose, tc.digests, tc.at)
					return answers(got), err
				})
			}
			if got, err := look("reset", nil, now); !errors.Is(err, store.ErrNotFound) || !allZero(answers(got)) {
				t.Errorf("%s of no digests = (%+v, %v), want store.ErrNotFound", name, got, err)
			}
		}
		invalidate := func(want string, p token.Purpose, subject string, at time.Time) {
			add("Invalidate", "TokenStore.Invalidate: "+want, func() ([]any, error) {
				n, err := s.Invalidate(ctx, p, subject, at)
				return answers(n), err
			})
		}
		invalidate("now: zero instant", "\xff", "", time.Time{})
		invalidate("now: instant out of range", "reset", "s", outOfRange)
		for subject, want := range badSubjects {
			invalidate(want, "\xff", subject, now)
		}
		invalidate("purpose is not valid UTF-8", "\xff", "s", now)
		requireRefused(t, u, calls)
	}
}

var (
	lockOf     = ran{"INSERT INTO goauth_subjects (subject, rev) VALUES", []driver.Value{"s"}}
	storedRow  = row([]byte{1, 2, 3}, "reset", "s", []byte{7}, micros-hour, micros+hour, nil)
	storedUsed = row([]byte{1, 2, 3}, "reset", "s", nil, micros-hour, micros+hour, micros)
	putRow     = ran{"INSERT INTO goauth_tokens", []driver.Value{[]byte{1, 2, 3}, "reset", "s", []byte{7}, micros - hour, micros + hour, nil}}
)

func TestTokenStore_StatementsOfTheDialect(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	insert := func(change func(r *token.Record)) func(h sqlstore.Handle) ([]any, error) {
		return func(h sqlstore.Handle) ([]any, error) {
			r := tokenRecord()
			change(&r)
			return nil, newTokenStore(t, h).Insert(ctx, r, now)
		}
	}
	same := func(*token.Record) {}
	replace := func(h sqlstore.Handle) ([]any, error) {
		return nil, newTokenStore(t, h).Replace(ctx, tokenRecord(), now)
	}
	imports := func(h sqlstore.Handle) ([]any, error) {
		return nil, newTokenStore(t, h).Import(ctx, tokenRecord(), twoKinds, now)
	}
	consume := func(h sqlstore.Handle) ([]any, error) {
		got, err := newTokenStore(t, h).Consume(ctx, "reset", twoKinds, now)
		return answers(got), err
	}
	find := func(h sqlstore.Handle) ([]any, error) {
		got, err := newTokenStore(t, h).Find(ctx, "reset", twoKinds, now)
		return answers(got), err
	}
	invalidate := func(h sqlstore.Handle) ([]any, error) {
		n, err := newTokenStore(t, h).Invalidate(ctx, "reset", "s", now)
		return answers(n), err
	}
	withoutBinding := ran{putRow.text, []driver.Value{[]byte{1, 2, 3}, "reset", "s", nil, micros - hour, micros + hour, micros}}
	end := ran{"UPDATE goauth_tokens SET used_at", []driver.Value{micros, "reset", "s"}}
	held := ran{"SELECT 1 FROM goauth_tokens", []driver.Value{[]byte{1, 2, 3}, []byte{4, 5}}}
	owners := ran{"INSERT INTO goauth_subjects (subject, rev) SELECT DISTINCT", []driver.Value{[]byte{1, 2, 3}, []byte{4, 5}, "reset"}}
	mark := ran{"UPDATE goauth_tokens SET used_at", []driver.Value{micros, []byte{1, 2, 3}, []byte{4, 5}, "reset", micros}}
	look := ran{"SELECT digest", []driver.Value{[]byte{1, 2, 3}, []byte{4, 5}, "reset", micros}}
	stored, used := tokenRecord(), tokenRecord()
	used.Binding, used.UsedAt = nil, now
	two := reply{rows: [][]driver.Value{storedRow.rows[0], storedUsed.rows[0]}}
	requireStatements(t, []statements{
		{name: "Insert", replies: []reply{locked, oneRow}, call: insert(same), want: []ran{lockOf, putRow}, units: "BEGIN COMMIT"},
		{
			name: "Insert of a used one, nil binding", replies: []reply{locked, oneRow}, want: []ran{lockOf, withoutBinding}, units: "BEGIN COMMIT",
			call: insert(func(r *token.Record) { r.Binding, r.UsedAt = nil, now }),
		},
		{
			name: "Insert of a used one, empty binding", replies: []reply{locked, oneRow}, want: []ran{lockOf, withoutBinding}, units: "BEGIN COMMIT",
			call: insert(func(r *token.Record) { r.Binding, r.UsedAt = []byte{}, now }),
		},
		{name: "Insert of a held one", replies: []reply{locked, nothing}, call: insert(same), want: []ran{lockOf, putRow}, units: "BEGIN ROLLBACK", err: store.ErrDuplicate},
		{name: "Replace", replies: []reply{locked, {affected: 3}, oneRow}, call: replace, want: []ran{lockOf, end, putRow}, units: "BEGIN COMMIT"},
		{
			name: "Replace by a held one", replies: []reply{locked, nothing, nothing}, call: replace, want: []ran{lockOf, end, putRow},
			units: "BEGIN ROLLBACK", err: store.ErrDuplicate,
		},
		{name: "Import", replies: []reply{locked, nothing, oneRow}, call: imports, want: []ran{lockOf, held, putRow}, units: "BEGIN COMMIT"},
		{name: "Import of a held one", replies: []reply{locked, row(int64(1))}, call: imports, want: []ran{lockOf, held}, units: "BEGIN ROLLBACK", err: store.ErrDuplicate},
		{
			name: "Import that lost to another", replies: []reply{locked, nothing, nothing}, call: imports, want: []ran{lockOf, held, putRow},
			units: "BEGIN ROLLBACK", err: store.ErrDuplicate,
		},
		{name: "Consume", replies: []reply{oneRow, storedUsed}, call: consume, want: []ran{owners, mark}, units: "BEGIN COMMIT", answer: answers(used)},
		{name: "Consume of none", replies: []reply{nothing, nothing}, call: consume, want: []ran{owners, mark}, units: "BEGIN ROLLBACK", err: store.ErrNotFound},
		// The marks of two rows for one secret stay (CWE-441).
		{name: "Consume of two", replies: []reply{oneRow, two}, call: consume, want: []ran{owners, mark}, units: "BEGIN COMMIT", err: store.ErrNotFound},
		{name: "Consume of two in a transaction", bound: true, replies: []reply{oneRow, two}, call: consume, want: []ran{owners, mark}, units: "SAVEPOINT RELEASE", err: store.ErrNotFound},
		{name: "Consume of none in a transaction", bound: true, replies: []reply{nothing, nothing}, call: consume, want: []ran{owners, mark}, units: "SAVEPOINT ROLLBACK RELEASE", err: store.ErrNotFound},
		{name: "Find", replies: []reply{storedRow}, call: find, want: []ran{look}, answer: answers(stored)},
		{
			// An empty binding and none are the same value, also in a row that this store did not write.
			name: "Find of an empty binding", replies: []reply{changed(storedUsed, 3, []byte{})}, call: find, want: []ran{look}, answer: answers(used),
		},
		{name: "Find of none", replies: []reply{nothing}, call: find, want: []ran{look}, err: store.ErrNotFound},
		{name: "Find of two", replies: []reply{two}, call: find, want: []ran{look}, err: store.ErrNotFound},
		{
			// An expired row is ended and not counted; one that ends at now has expired.
			name: "Invalidate", replies: []reply{locked, {rows: [][]driver.Value{{micros + 1}, {micros}, {micros - 1}, {micros - hour}, {micros + hour}}}}, call: invalidate,
			want: []ran{lockOf, end}, units: "BEGIN COMMIT", answer: answers(2),
		},
		{name: "Invalidate of none", replies: []reply{locked, nothing}, call: invalidate, want: []ran{lockOf, end}, units: "BEGIN COMMIT", answer: answers(0)},
	})
}

// A row that does not decode, or that ends in an error, is a fault of the store: nothing
// of it comes back, and a unit is taken back.
func TestTokenStore_DecodesOrFails(t *testing.T) {
	t.Parallel()
	ctx := soon(t)
	cut := func(r reply) reply { r.last = errScripted; return r }
	failing := []reply{{err: errScripted}}
	requireFaults(t, "TokenStore.Consume", append(broken([]reply{oneRow}, storedUsed, nil),
		fault{"the lock fails", failing}, fault{"the rows end in an error", []reply{oneRow, cut(storedUsed)}},
		fault{"the second row is broken", []reply{oneRow, {rows: [][]driver.Value{storedUsed.rows[0], changed(storedUsed, 4, "x").rows[0]}}}},
		fault{"used at is text", []reply{oneRow, changed(storedUsed, 6, "7")}},
	), func(h sqlstore.Handle) ([]any, error) {
		got, err := newTokenStore(t, h).Consume(ctx, "reset", twoKinds, now)
		return answers(got), err
	})
	requireFaults(t, "TokenStore.Find", append(broken(nil, storedRow, nil), fault{"the rows end in an error", []reply{cut(storedRow)}}),
		func(h sqlstore.Handle) ([]any, error) {
			got, err := newTokenStore(t, h).Find(ctx, "reset", twoKinds, now)
			return answers(got), err
		})
	requireFaults(t, "TokenStore.Invalidate", append(broken([]reply{locked}, row(micros+hour), nil),
		fault{"the lock fails", failing}, fault{"the rows end in an error", []reply{locked, cut(row(micros + hour))}},
	), func(h sqlstore.Handle) ([]any, error) {
		n, err := newTokenStore(t, h).Invalidate(ctx, "reset", "s", now)
		return answers(n), err
	})
	writes := []fault{{"the lock fails", failing}, {"the write fails", []reply{locked, {err: errScripted}}}, {"two rows are written", []reply{locked, {affected: 2}}}}
	requireFaults(t, "TokenStore.Insert", writes, func(h sqlstore.Handle) ([]any, error) {
		return nil, newTokenStore(t, h).Insert(ctx, tokenRecord(), now)
	})
	requireFaults(t, "TokenStore.Replace", append(writes[:2:2], fault{"the insert fails", []reply{locked, nothing, {err: errScripted}}}, fault{"two rows are written", []reply{locked, nothing, {affected: 2}}}),
		func(h sqlstore.Handle) ([]any, error) {
			return nil, newTokenStore(t, h).Replace(ctx, tokenRecord(), now)
		})
	requireFaults(t, "TokenStore.Import", append(broken([]reply{locked}, row(int64(1)), nil), writes[0], fault{"the insert fails", []reply{locked, nothing, {err: errScripted}}}),
		func(h sqlstore.Handle) ([]any, error) {
			return nil, newTokenStore(t, h).Import(ctx, tokenRecord(), twoKinds, now)
		})
}
