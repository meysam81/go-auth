package sqltest

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// The attack: the row comes back before the commit that consumes it, the commit fails,
// and the caller has a flow that is still usable (replay, CWE-294). Outside WAL a
// reader makes the commit fail.
func TestTake_CommitThatFailsGrantsNothing(t *testing.T) {
	t.Parallel()
	p := onSQLite.migrated(t, options{conns: 2, params: map[string]string{"journal_mode": "DELETE", "busy_timeout": "1"}})
	s := newStores(t, p.handle(t))
	w := seed(t, s, 1)
	reader, err := p.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err = reader.QueryRowContext(t.Context(), `SELECT count(*) FROM goauth_flows`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	f, err := s.flows.Take(t.Context(), w.held.flow, "k", t0)
	requireFault(t, "a Take whose commit fails", roundtrip.Diff(f, store.Flow{}), err)
	if err == nil || !strings.Contains(err.Error(), "SQLITE_BUSY") {
		t.Errorf("Take = %v, want the busy commit", err)
	}
	if err = reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	if f, err = s.flows.Take(t.Context(), w.held.flow, "k", t0); err != nil || string(f.Payload) != w.held.flow {
		t.Errorf("the flow after the failed Take = (%+v, %v), want it usable", f, err)
	}
}

// PostgreSQL answers an error to a text it cannot hold, where SQLite finds nothing. The
// id comes from a client, so both answer that there is no such flow.
func TestTake_UnstorableIDIsNotFoundOnBoth(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		for name, id := range map[string]string{"empty": "", "256 bytes": strings.Repeat("a", 256), "not UTF-8": "a\xff", "with a NUL": "a\x00"} {
			if _, err := s.flows.Take(t.Context(), id, "k", t0); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("an id that is %s: %v, want store.ErrNotFound", name, err)
			}
		}
		if ran := p.w.trace(); len(ran) != 0 {
			t.Errorf("an id that Put refuses ran %q", ran)
		}
	})
}

func TestFlow_EmptyPayloadRoundTrips(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		s := newStores(t, d.migrated(t, options{}).handle(t))
		for id, payload := range map[string][]byte{"nil": nil, "empty": {}} {
			if err := s.flows.Put(t.Context(), id, store.Flow{Kind: "k", Payload: payload, ExpiresAt: t0.Add(1000)}, t0); err != nil {
				t.Errorf("Put of a %s payload: %v", id, err)
			}
			if f, err := s.flows.Take(t.Context(), id, "k", t0); err != nil || len(f.Payload) != 0 {
				t.Errorf("Take of a %s payload = (%d bytes, %v)", id, len(f.Payload), err)
			}
		}
	})
}

// documented returns a line of the package documentation that holds part, without the
// comment marks.
func documented(t *testing.T, part string) string {
	t.Helper()
	text, err := os.ReadFile("../../sqlstore/doc.go")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(text)) {
		if strings.Contains(line, part) {
			return strings.TrimSpace(strings.TrimPrefix(line, "//"))
		}
	}
	t.Fatalf("the package documentation does not say %q", part)
	return ""
}

// Sweep deletes expired flows and no other. Deleting a consumed row before its flow
// expires would free its id, and a flow under a derived id could be stored and taken a
// second time (replay, CWE-294).
func TestFlowPurge_DeletesOnlyExpired(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		now := t0.Add(time.Hour)
		live, expired := store.Flow{Kind: "k", ExpiresAt: now}, store.Flow{Kind: "k", ExpiresAt: now.Add(-time.Microsecond)}
		for id, f := range map[string]store.Flow{"live": live, "live-taken": live, "expired": expired, "expired-taken": expired} {
			if err := s.flows.Put(ctx, id, f, t0); err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(id, "-taken") {
				if _, err := s.flows.Take(ctx, id, "k", t0); err != nil {
					t.Fatal(err)
				}
			}
		}
		// One microsecond before the live ones end.
		if got, err := sqlstore.Sweep(ctx, s.on(), now.Add(-time.Microsecond), 10); err != nil || got != (sqlstore.Swept{Flows: 2}) {
			t.Fatalf("Sweep = %+v, %v, want the 2 flows that have expired", got, err)
		}
		if n := p.count(t, "goauth_flows"); n != 2 {
			t.Errorf("%d rows are left, want the 2 that have not expired", n)
		}
		for id, want := range map[string]error{"live": store.ErrDuplicate, "live-taken": store.ErrDuplicate, "expired": nil, "expired-taken": nil} {
			if err := s.flows.Put(ctx, id, store.Flow{Kind: "k", ExpiresAt: now.Add(time.Hour)}, now); !errors.Is(err, want) {
				t.Errorf("Put of the id %q after the sweep = %v, want %v", id, err, want)
			}
		}
	})
}
