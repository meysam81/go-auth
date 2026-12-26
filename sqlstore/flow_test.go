package sqlstore_test

import (
	"bytes"
	"database/sql/driver"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func TestNewFlowStore_RefusesZeroHandle(t *testing.T) {
	t.Parallel()
	s, err := sqlstore.NewFlowStore(sqlstore.Handle{})
	requireRefusal(t, "NewFlowStore of the zero handle", err, "zero Handle")
	if s != nil {
		t.Error("NewFlowStore returned a store beside its error")
	}
}

func TestFlowStore_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]*sqlstore.FlowStore{"nil": nil, "zero": {}} {
		requireRefusal(t, name+": Put", s.Put(t.Context(), "id", store.Flow{Kind: "k", ExpiresAt: now}, now), "FlowStore")
		f, err := s.Take(t.Context(), "id", "k", now)
		requireRefusal(t, name+": Take", err, "FlowStore")
		if field := roundtrip.Diff(f, store.Flow{}); field != "" {
			t.Errorf("%s: Take returned a flow with its %s set beside its error", name, field)
		}
	}
}

// Every refusal answers before a statement: no database is reached.
func TestFlowStore_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	tooFar := time.Unix(math.MaxInt64, 0)
	good := store.Flow{Kind: "k", Payload: []byte("p"), ExpiresAt: now.Add(time.Hour)}
	with := func(change func(*store.Flow)) store.Flow {
		f := good
		change(&f)
		return f
	}
	for _, d := range dialects {
		s, err := sqlstore.NewFlowStore(newHandle(t, d))
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, id string
			flow     store.Flow
			now      time.Time
			want     string
		}{
			{"zero now", "id", good, time.Time{}, "now: zero instant"},
			{"now that rounds to zero", "id", good, time.Time{}.Add(999), "now: zero instant"},
			{"now that does not fit", "id", good, tooFar, "now: instant out of range"},
			{"zero now before a bad id", "", good, time.Time{}, "now: zero instant"},
			{"empty id", "", good, now, "empty id"},
			{"id of 256 bytes", strings.Repeat("a", 256), good, now, "id longer than 255 bytes"},
			{"id that is not UTF-8", "a\xffb", good, now, "id is not valid UTF-8"},
			{"id with a NUL", "a\x00b", good, now, "id holds a NUL byte"},
			{"empty kind", "id", with(func(f *store.Flow) { f.Kind = "" }), now, "empty kind"},
			{"kind that is not UTF-8", "id", with(func(f *store.Flow) { f.Kind = "\xff" }), now, "kind is not valid UTF-8"},
			{"kind with a NUL", "id", with(func(f *store.Flow) { f.Kind = "\x00" }), now, "kind holds a NUL byte"},
			{"zero expiry", "id", with(func(f *store.Flow) { f.ExpiresAt = time.Time{} }), now, "expiry: zero instant"},
			{"expiry that does not fit", "id", with(func(f *store.Flow) { f.ExpiresAt = tooFar }), now, "expiry: instant out of range"},
		} {
			requireRefusal(t, "Put, "+tc.name, s.Put(t.Context(), tc.id, tc.flow, tc.now), tc.want)
		}
		for _, tc := range []struct {
			name string
			now  time.Time
			want string
		}{
			{"zero now", time.Time{}, "now: zero instant"},
			{"now that does not fit", tooFar, "now: instant out of range"},
		} {
			_, err = s.Take(t.Context(), "id", "k", tc.now)
			requireRefusal(t, "Take, "+tc.name, err, tc.want)
		}
		for _, tc := range [][2]string{{"", "k"}, {strings.Repeat("a", 256), "k"}, {"\xff", "k"}, {"\x00", "k"}, {"id", "\xff"}, {"id", "\x00"}} {
			if _, err = s.Take(t.Context(), tc[0], tc[1], now); !errors.Is(err, store.ErrNotFound) || errors.Is(err, errReached) {
				t.Errorf("Take(%.10q, %q) = %v, want store.ErrNotFound without a statement", tc[0], tc[1], err)
			}
		}
	}
}

// What is not refused reaches the database, in the placeholders it reads, and its error
// matches no sentinel.
func TestFlowStore_StatementsOfTheDialect(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		db, u := newUnreachable(t)
		h, err := sqlstore.New(db, d)
		if err != nil {
			t.Fatal(err)
		}
		s, err := sqlstore.NewFlowStore(h)
		if err != nil {
			t.Fatal(err)
		}
		for name, payload := range map[string][]byte{"nil": nil, "empty": {}, "some": {1, 2}} {
			if err = s.Put(t.Context(), "id", store.Flow{Kind: "k", Payload: payload, ExpiresAt: now}, now); !errors.Is(err, errReached) || errors.Is(err, store.ErrDuplicate) {
				t.Errorf("Put = %v, want the database's error", err)
			}
			// A nil []byte is NULL to a driver, which the column refuses.
			if got, ok := u.args[2].Value.([]byte); !ok || got == nil || !bytes.Equal(got, payload) {
				t.Errorf("the %s payload is sent as %#v", name, u.args[2].Value)
			}
		}
		if _, err = s.Take(t.Context(), "id", "k", now); !errors.Is(err, errReached) || errors.Is(err, store.ErrNotFound) {
			t.Errorf("Take = %v, want the database's error", err)
		}
		for _, text := range u.ran {
			if numbered := strings.Contains(text, "$1"); numbered != (d == sqlstore.Postgres) || numbered == strings.Contains(text, "?") {
				t.Errorf("dialect %d runs %s", d, text)
			}
		}
	}
}

// An expiry that is no integer is a fault, and no flow comes back beside it: database/sql
// would take the bytes of a number for the number (CWE-704).
func TestFlowStore_ReadsAnIntegerExpiryAlone(t *testing.T) {
	t.Parallel()
	for _, stored := range []driver.Value{[]byte("7"), "7", 7.0, true, nil, int64(7)} {
		s := &scripted{replies: []reply{row("k", []byte{1}, stored)}}
		flows, err := sqlstore.NewFlowStore(s.handle(t, sqlstore.SQLite))
		if err != nil {
			t.Fatal(err)
		}
		got, err := flows.Take(t.Context(), "id", "k", now)
		if stored == int64(7) {
			if err != nil || got.Kind != "k" || !bytes.Equal(got.Payload, []byte{1}) || !got.ExpiresAt.Equal(time.UnixMicro(7)) {
				t.Errorf("Take of a whole row = (%+v, %v)", got, err)
			}
		} else if field := roundtrip.Diff(got, store.Flow{}); err == nil || field != "" || errors.Is(err, store.ErrNotFound) {
			t.Errorf("Take with the expiry %T(%v) = (%+v, %v), want a fault of the store alone", stored, stored, got, err)
		}
	}
}
