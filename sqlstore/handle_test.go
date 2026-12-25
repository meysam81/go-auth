package sqlstore_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

var errReached = errors.New("reached the database")

// unreachable is a database that notes each statement and answers errReached to it, so
// a refusal that comes too late shows.
type unreachable struct {
	driver.Conn
	ran  []string
	args []driver.NamedValue // of the last statement
}

func (u *unreachable) Connect(context.Context) (driver.Conn, error) { return u, nil }
func (*unreachable) Driver() driver.Driver                          { return nil }
func (*unreachable) Close() error                                   { return nil }

func (u *unreachable) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	u.ran, u.args = append(u.ran, query), args
	return nil, errReached
}

func (u *unreachable) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	u.ran, u.args = append(u.ran, query), args
	return nil, errReached
}

func (u *unreachable) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	u.ran = append(u.ran, "BEGIN")
	return nil, errReached
}

func newUnreachable(t *testing.T) (*sql.DB, *unreachable) {
	t.Helper()
	u := &unreachable{}
	db := sql.OpenDB(u)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db, u
}

var dialects = []sqlstore.Dialect{sqlstore.SQLite, sqlstore.Postgres}

func newHandle(t *testing.T, d sqlstore.Dialect) sqlstore.Handle {
	t.Helper()
	db, _ := newUnreachable(t)
	h, err := sqlstore.New(db, d)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

// requireRefusal fails unless err is an error of the package's own: no sentinel,
// and nothing that a database said.
func requireRefusal(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || errors.Is(err, errReached) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) ||
		!strings.HasPrefix(err.Error(), "sqlstore: ") || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: error = %v, want sqlstore's own refusal with %q, before the database is reached", what, err, want)
	}
}

func isZero(h sqlstore.Handle) bool {
	return h.Querier() == nil && !h.Bound() && h.Dialect() == sqlstore.DialectUnset
}

// An application may store the number of a dialect in its configuration.
func TestDialect_NumbersAreFixed(t *testing.T) {
	t.Parallel()
	if sqlstore.DialectUnset != 0 || sqlstore.SQLite != 1 || sqlstore.Postgres != 2 {
		t.Errorf("the dialects are %d, %d, %d, want 0, 1, 2", sqlstore.DialectUnset, sqlstore.SQLite, sqlstore.Postgres)
	}
}

func TestNew_RefusesIncomplete(t *testing.T) {
	t.Parallel()
	db, _ := newUnreachable(t)
	tx := new(sql.Tx)
	for _, d := range []sqlstore.Dialect{sqlstore.DialectUnset, 3, 255} {
		h, err := sqlstore.New(db, d)
		requireRefusal(t, "New of an unknown dialect", err, "New: unknown dialect")
		if !isZero(h) {
			t.Errorf("New of dialect %d returned a handle beside its error", d)
		}
		h, err = sqlstore.NewTx(tx, d)
		requireRefusal(t, "NewTx of an unknown dialect", err, "NewTx: unknown dialect")
		if !isZero(h) {
			t.Errorf("NewTx of dialect %d returned a handle beside its error", d)
		}
	}
	for _, d := range dialects {
		h, err := sqlstore.New(nil, d)
		requireRefusal(t, "New of a nil database", err, "nil database")
		if !isZero(h) {
			t.Error("New of a nil database returned a handle beside its error")
		}
		h, err = sqlstore.NewTx(nil, d)
		requireRefusal(t, "NewTx of a nil transaction", err, "nil transaction")
		if !isZero(h) {
			t.Error("NewTx of a nil transaction returned a handle beside its error")
		}
		if h, err = sqlstore.New(db, d); err != nil || h.Bound() || h.Dialect() != d || h.Querier() != sqlstore.DBTX(db) {
			t.Errorf("New = (bound %v, dialect %d, %v), want an unbound handle of %d on the database", h.Bound(), h.Dialect(), err, d)
		}
		if h, err = sqlstore.NewTx(tx, d); err != nil || !h.Bound() || h.Dialect() != d || h.Querier() != sqlstore.DBTX(tx) {
			t.Errorf("NewTx = (bound %v, dialect %d, %v), want a bound handle of %d on the transaction", h.Bound(), h.Dialect(), err, d)
		}
	}
}

func TestHandle_ZeroIsRefused(t *testing.T) {
	t.Parallel()
	var h sqlstore.Handle
	if !isZero(h) {
		t.Errorf("the zero handle: Querier %v, Bound %v, Dialect %d, want nil, false, 0", h.Querier(), h.Bound(), h.Dialect())
	}
	requireRefusal(t, "Atomic", h.Atomic(t.Context(), func(context.Context, sqlstore.DBTX) error {
		t.Error("Atomic of the zero handle ran the function")
		return nil
	}), "Atomic: the zero Handle")
	s, err := sqlstore.NewFlowStore(h)
	requireRefusal(t, "NewFlowStore", err, "NewFlowStore: the zero Handle")
	if s != nil {
		t.Error("NewFlowStore returned a store beside its error")
	}
	if h = h.Wrap(func(q sqlstore.DBTX) sqlstore.DBTX { return q }); !isZero(h) {
		t.Error("a wrapped zero handle is no longer the zero handle")
	}
}

func TestHandle_AtomicRefusesNilFunc(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		requireRefusal(t, "Atomic of a nil function", newHandle(t, d).Atomic(t.Context(), nil), "nil function")
	}
}

// named is a DBTX with a mark, to see who wrapped what.
type named struct {
	sqlstore.DBTX
	name string
}

func wrapAs(name string) func(sqlstore.DBTX) sqlstore.DBTX {
	return func(q sqlstore.DBTX) sqlstore.DBTX { return named{DBTX: q, name: name} }
}

// names lists the wrappers of q, the outermost first.
func names(q sqlstore.DBTX) string {
	var out []string
	for {
		n, ok := q.(named)
		if !ok {
			return strings.Join(out, " ")
		}
		out, q = append(out, n.name), n.DBTX
	}
}

func TestWrap_ComposesAndCopies(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		h := newHandle(t, d)
		one := h.Wrap(wrapAs("one"))
		two := one.Wrap(wrapAs("two"))
		other := one.Wrap(wrapAs("other"))
		third := two.Wrap(wrapAs("third"))
		fourth := two.Wrap(wrapAs("fourth"))
		for _, tc := range []struct {
			h    sqlstore.Handle
			want string
		}{{h, ""}, {one, "one"}, {two, "two one"}, {other, "other one"}, {third, "third two one"}, {fourth, "fourth two one"}} {
			if got := names(tc.h.Querier()); got != tc.want {
				t.Errorf("the wrappers are %q, want %q, the last one outermost", got, tc.want)
			}
			if tc.h.Bound() || tc.h.Dialect() != d {
				t.Errorf("a wrapped handle is bound %v on dialect %d, want unbound on %d", tc.h.Bound(), tc.h.Dialect(), d)
			}
		}
	}
}

// Three wrappers leave room in the slice behind a handle: two handles made from it
// must not write over each other's wrapper. dialects, newHandle, wrapAs and names are
// the helpers of handle_test.go.
func TestWrap_TwoFromOneHandleKeepTheirOwn(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		base := newHandle(t, d).Wrap(wrapAs("one")).Wrap(wrapAs("two")).Wrap(wrapAs("three"))
		left, right := base.Wrap(wrapAs("left")), base.Wrap(wrapAs("right"))
		if got := names(left.Querier()); got != "left three two one" {
			t.Errorf("the wrappers of the first are %q", got)
		}
		if got := names(right.Querier()); got != "right three two one" {
			t.Errorf("the wrappers of the second are %q", got)
		}
	}
}

func TestWrap_NilIsAnErrorNotAPanic(t *testing.T) {
	t.Parallel()
	for _, d := range dialects {
		h := newHandle(t, d)
		for name, wrapped := range map[string]sqlstore.Handle{
			"nil":                       h.Wrap(nil),
			"nil under another":         h.Wrap(nil).Wrap(wrapAs("x")),
			"returns nil":               h.Wrap(func(sqlstore.DBTX) sqlstore.DBTX { return nil }),
			"returns nil, then another": h.Wrap(func(sqlstore.DBTX) sqlstore.DBTX { return nil }).Wrap(wrapAs("x")),
		} {
			if q := wrapped.Querier(); q != nil {
				t.Errorf("%s: Querier = %v, want nil", name, q)
			}
			flows, err := sqlstore.NewFlowStore(wrapped)
			if err != nil {
				t.Fatalf("%s: NewFlowStore: %v", name, err)
			}
			requireRefusal(t, name+": Put", flows.Put(t.Context(), "id", store.Flow{Kind: "k", ExpiresAt: now}, now), "nil wrapper")
			_, err = flows.Take(t.Context(), "id", "k", now)
			requireRefusal(t, name+": Take", err, "nil wrapper")
		}
	}
}

func TestMigrate_RefusalsNameIt(t *testing.T) {
	t.Parallel()
	db, u := newUnreachable(t)
	requireRefusal(t, "Migrate of a nil database", sqlstore.Migrate(t.Context(), nil, sqlstore.SQLite), "Migrate: nil database")
	requireRefusal(t, "Migrate of an unknown dialect", sqlstore.Migrate(t.Context(), db, 3), "Migrate: sqlstore: Schema: unknown dialect 3")
	version, err := sqlstore.SchemaVersion(t.Context(), db, 3)
	requireRefusal(t, "SchemaVersion of an unknown dialect", err, "SchemaVersion: unknown dialect 3")
	if version != 0 || len(u.ran) != 0 {
		t.Errorf("version %d after %q, want 0 and no statement", version, u.ran)
	}
}
