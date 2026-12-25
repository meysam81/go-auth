package webauthnstore_test

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/sqlstore/webauthnstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

var (
	now        = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tooFar     = time.Unix(math.MaxInt64, 0)
	errReached = errors.New("reached the database")
)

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

func newUnreachable(t *testing.T, d sqlstore.Dialect) (sqlstore.Handle, *unreachable) {
	t.Helper()
	u := &unreachable{}
	db := sql.OpenDB(u)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	h, err := sqlstore.New(db, d)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h, u
}

func requireRefusal(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || errors.Is(err, errReached) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrDuplicate) ||
		!strings.HasPrefix(err.Error(), "webauthnstore: ") || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: error = %v, want webauthnstore's own refusal with %q, before the database is reached", what, err, want)
	}
}

func credential() webauthn.Credential {
	return webauthn.Credential{
		Version: webauthn.CurrentVersion, ID: []byte{1}, Subject: "s", RPID: "example.test", PublicKey: []byte{2},
		Algorithm: -7, Confirmation: webauthn.Confirmed, CreatedAt: now,
	}
}

// call is one method of the two stores: it returns whether any result but the error
// was set. A field the method does not take is left out by it.
type call struct {
	name string
	run  func(ctx context.Context, creds *webauthnstore.CredentialStore, handles *webauthnstore.HandleStore, subject string, at time.Time) (bool, error)

	instant, subject bool // what it takes
}

var calls = []call{
	{"Insert", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, at time.Time) (bool, error) {
		c := credential()
		c.Subject, c.CreatedAt = subject, at
		return false, s.Insert(ctx, c)
	}, true, true},
	{"List", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, _ time.Time) (bool, error) {
		creds, err := s.List(ctx, subject, "example.test")
		return creds != nil, err
	}, false, true},
	{"RecordAssertion", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, at time.Time) (bool, error) {
		return s.RecordAssertion(ctx, webauthn.AssertionUpdate{Subject: subject, CredentialID: []byte{1}, At: at})
	}, true, true},
	{"MarkCloneSuspected", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, at time.Time) (bool, error) {
		return false, s.MarkCloneSuspected(ctx, subject, []byte{1}, at)
	}, true, true},
	{"ClearCloneSuspected", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, _ time.Time) (bool, error) {
		return false, s.ClearCloneSuspected(ctx, subject, []byte{1})
	}, false, true},
	{"Confirm", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, _ time.Time) (bool, error) {
		return false, s.Confirm(ctx, subject, []byte{1})
	}, false, true},
	{"Delete", func(ctx context.Context, s *webauthnstore.CredentialStore, _ *webauthnstore.HandleStore, subject string, _ time.Time) (bool, error) {
		return false, s.Delete(ctx, subject, []byte{1})
	}, false, true},
	{"Ensure", func(ctx context.Context, _ *webauthnstore.CredentialStore, s *webauthnstore.HandleStore, subject string, _ time.Time) (bool, error) {
		h, err := s.Ensure(ctx, subject, []byte{1})
		return h != nil, err
	}, false, true},
	{"Subject", func(ctx context.Context, _ *webauthnstore.CredentialStore, s *webauthnstore.HandleStore, _ string, _ time.Time) (bool, error) {
		subject, err := s.Subject(ctx, []byte{1})
		return subject != "", err
	}, false, false},
}

func newStores(t *testing.T, h sqlstore.Handle) (*webauthnstore.CredentialStore, *webauthnstore.HandleStore) {
	t.Helper()
	creds, err := webauthnstore.NewCredentialStore(h)
	if err != nil {
		t.Fatalf("NewCredentialStore: %v", err)
	}
	handles, err := webauthnstore.NewHandleStore(h)
	if err != nil {
		t.Fatalf("NewHandleStore: %v", err)
	}
	return creds, handles
}

func TestNewStores_RefuseZeroHandle(t *testing.T) {
	t.Parallel()
	creds, err := webauthnstore.NewCredentialStore(sqlstore.Handle{})
	requireRefusal(t, "NewCredentialStore", err, "NewCredentialStore: the zero Handle")
	handles, err := webauthnstore.NewHandleStore(sqlstore.Handle{})
	requireRefusal(t, "NewHandleStore", err, "NewHandleStore: the zero Handle")
	if creds != nil || handles != nil {
		t.Error("a constructor returned a store beside its error")
	}
}

func TestStores_NilAndZeroRefuse(t *testing.T) {
	t.Parallel()
	h, _ := newUnreachable(t, sqlstore.SQLite)
	noWrapper, noWrapperHandles := newStores(t, h.Wrap(nil))
	for _, tc := range []struct {
		name    string
		creds   *webauthnstore.CredentialStore
		handles *webauthnstore.HandleStore
		want    string
	}{
		{"nil", nil, nil, "a nil or zero store"},
		{"zero", &webauthnstore.CredentialStore{}, &webauthnstore.HandleStore{}, "a nil or zero store"},
		{"a nil wrapper", noWrapper, noWrapperHandles, "a nil wrapper"},
	} {
		for _, c := range calls {
			set, err := c.run(t.Context(), tc.creds, tc.handles, "s", now)
			requireRefusal(t, tc.name+": "+c.name, err, tc.want)
			if set {
				t.Errorf("%s: %s returned a result beside its error", tc.name, c.name)
			}
		}
	}
}

func TestStores_RefusalsComeFirst(t *testing.T) {
	t.Parallel()
	for _, d := range []sqlstore.Dialect{sqlstore.SQLite, sqlstore.Postgres} {
		h, u := newUnreachable(t, d)
		creds, handles := newStores(t, h)
		for _, c := range calls {
			for _, tc := range []struct {
				name, subject string
				at            time.Time
				applies       bool
				want          string
			}{
				{"zero instant", "s", time.Time{}, c.instant, "zero instant"},
				{"instant that rounds to zero", "s", time.Time{}.Add(999), c.instant, "zero instant"},
				{"instant that does not fit", "s", tooFar, c.instant, "instant out of range"},
				{"zero instant before a bad subject", "", time.Time{}, c.instant, "zero instant"},
				{"empty subject", "", now, c.subject, "empty subject"},
				{"subject of 256 bytes", strings.Repeat("a", 256), now, c.subject, "subject longer than 255 bytes"},
				{"subject that is not UTF-8", "a\xff", now, c.subject, "subject is not valid UTF-8"},
				{"subject with a NUL", "a\x00", now, c.subject, "subject holds a NUL byte"},
			} {
				if !tc.applies {
					continue
				}
				set, err := c.run(t.Context(), creds, handles, tc.subject, tc.at)
				requireRefusal(t, c.name+", "+tc.name, err, tc.want)
				if set {
					t.Errorf("%s, %s: a result beside the error", c.name, tc.name)
				}
			}
			// The control: what is not refused reaches the database, in the
			// placeholders it reads.
			u.ran = nil
			if set, err := c.run(t.Context(), creds, handles, "s", now); set || !errors.Is(err, errReached) || !strings.HasPrefix(err.Error(), "webauthnstore: ") {
				t.Errorf("%s = (%v, %v), want the database's error under the package's name", c.name, set, err)
			}
			begins := map[sqlstore.Dialect]string{sqlstore.SQLite: "BEGIN IMMEDIATE", sqlstore.Postgres: "BEGIN"}[d]
			if text := u.ran[0]; text != begins && strings.Contains(text, "$1") != (d == sqlstore.Postgres) {
				t.Errorf("%s: dialect %d runs %s", c.name, d, text)
			}
		}
		insertRefusals(t, creds)
		for _, size := range []int{0, 65} {
			h, err := handles.Ensure(t.Context(), "s", make([]byte, size))
			requireRefusal(t, "Ensure", err, "1 to 64 bytes")
			if h != nil {
				t.Error("Ensure returned a handle beside its error")
			}
		}
		if _, err := handles.Ensure(t.Context(), "s", make([]byte, 64)); !errors.Is(err, errReached) {
			t.Errorf("Ensure of 64 bytes: %v, want it to reach the database", err)
		}
		list, err := creds.List(t.Context(), "s", "a\x00")
		requireRefusal(t, "List of an RP ID with a NUL", err, "RP ID holds a NUL byte")
		if list != nil {
			t.Error("List returned credentials beside its error")
		}
	}
}

func insertRefusals(t *testing.T, creds *webauthnstore.CredentialStore) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		change func(*webauthn.Credential)
		want   string // "" when it must reach the database
	}{
		{"no id", func(c *webauthn.Credential) { c.ID = nil }, "1 to 1023 bytes"},
		{"an empty id", func(c *webauthn.Credential) { c.ID = []byte{} }, "1 to 1023 bytes"},
		{"an id of 1024 bytes", func(c *webauthn.Credential) { c.ID = bytes.Repeat([]byte{1}, 1024) }, "1 to 1023 bytes"},
		{"an id of 1023 bytes", func(c *webauthn.Credential) { c.ID = bytes.Repeat([]byte{1}, 1023) }, ""},
		{"no public key", func(c *webauthn.Credential) { c.PublicKey = nil }, "empty public key"},
		{"no confirmation", func(c *webauthn.Credential) { c.Confirmation = webauthn.ConfirmationUnset }, "unknown confirmation 0"},
		{"an unknown confirmation", func(c *webauthn.Credential) { c.Confirmation = 3 }, "unknown confirmation 3"},
		{"unconfirmed", func(c *webauthn.Credential) { c.Confirmation = webauthn.Unconfirmed }, ""},
		{"an RP ID that is not UTF-8", func(c *webauthn.Credential) { c.RPID = "\xff" }, "RP ID is not valid UTF-8"},
		{"a transport that is not UTF-8", func(c *webauthn.Credential) { c.Transports = []string{"usb", "\xff"} }, "a transport is not valid UTF-8"},
		{"a last use that does not fit", func(c *webauthn.Credential) { c.LastUsedAt = tooFar }, "last used at: instant out of range"},
		{"a mark that does not fit", func(c *webauthn.Credential) { c.CloneSuspectedAt = tooFar }, "clone suspected at: instant out of range"},
	} {
		c := credential()
		tc.change(&c)
		err := creds.Insert(t.Context(), c)
		if tc.want != "" {
			requireRefusal(t, "Insert with "+tc.name, err, tc.want)
		} else if !errors.Is(err, errReached) {
			t.Errorf("Insert with %s: %v, want it to reach the database", tc.name, err)
		}
	}
}
