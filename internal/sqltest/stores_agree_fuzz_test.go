package sqltest

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// agreeing opens the two databases that the fuzz targets compare, neither of which waits
// for the disk. Go ends a fuzz worker whose input takes more than ten seconds and reports
// it as one that hung, and an input here is about 30 commits. While other writers kept
// the disk busy, inputs on PostgreSQL 17.12 waited up to 13 seconds: for the sync of a
// commit, for a page of the log that another connection was writing, or for a table that
// an autovacuum held while it waited for the log. Nothing here asks what a crash leaves,
// so the tables write no log, no commit waits, and no vacuum comes. For SQLite see
// sqlitePragmas.
func agreeing(tb testing.TB) []*pool {
	tb.Helper()
	p := onPostgres.migrated(tb, options{params: map[string]string{"synchronous_commit": "off"}})
	mustExec(tb, p, `DO $$ DECLARE t text; BEGIN
FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = current_schema() LOOP
  EXECUTE format('ALTER TABLE %I SET UNLOGGED', t);
  EXECUTE format('ALTER TABLE %I SET (autovacuum_enabled = false)', t);
END LOOP; END $$`)
	return []*pool{onSQLite.migrated(tb, options{}), p}
}

// One rule for both databases keeps a database movable: whatever one stores, the
// other stores too, and both give it back as it was given.
func FuzzStoresAgree(f *testing.F) {
	f.Add("id", "kind", []byte{1}, "subject", "rp", "usb", []byte{2}, uint16(1), uint32(0), int64(-7), int64(1_700_000_000_000_000))
	f.Add("a\x00b", "k\xff", []byte(nil), "s\x00", "r\x00", "t\x00\"", []byte{}, uint16(65535), uint32(1<<32-1), int64(1<<62), int64(-1))
	f.Add("é", "\u2028", []byte{0}, "ü", "", "\ud7ff<>&", bytes.Repeat([]byte{3}, 64), uint16(0), uint32(7), int64(0), int64(1))
	// One text that PostgreSQL cannot hold in a call that is right otherwise: a seed with
	// two of them passes with either refusal gone.
	for _, bad := range []string{"\xff", "\x00"} {
		for at := range 5 {
			text := [5]string{"id", "kind", "subject", "rp", "usb"}
			text[at] += bad
			f.Add(text[0], text[1], []byte{1}, text[2], text[3], text[4], []byte{2}, uint16(1), uint32(0), int64(-7), int64(1_700_000_000_000_000))
		}
	}
	pools := agreeing(f)
	all := make([]stores, 0, len(pools))
	for _, p := range pools {
		all = append(all, newStores(f, p.handle(f)))
	}
	now := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, id, kind string, payload []byte, subject, rpID, transport string, raw []byte, version uint16, count uint32, alg, micro int64) {
		seen := make([]string, 0, len(all))
		for i, s := range all {
			ctx := t.Context()
			for _, table := range []string{"goauth_flows", "goauth_webauthn_credentials", "goauth_webauthn_handles"} {
				mustExec(t, pools[i], "DELETE FROM "+table)
			}
			pools[i].w.forget()
			var out string
			flow := store.Flow{Kind: kind, Payload: payload, ExpiresAt: time.UnixMicro(micro).UTC()}
			put := s.flows.Put(ctx, id, flow, now)
			out += fmt.Sprintf("put=%v ", put == nil)
			got, take := s.flows.Take(ctx, id, kind, now)
			switch {
			case take == nil:
				if got.Kind != kind || !bytes.Equal(got.Payload, payload) || !got.ExpiresAt.Equal(flow.ExpiresAt) || put != nil || !flow.ExpiresAt.After(now) {
					t.Fatalf("%s: took %+v of %+v, put %v", pools[i].d.name, got, flow, put)
				}
				if _, err := s.flows.Take(ctx, id, kind, now); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("%s: a second take: %v", pools[i].d.name, err)
				}
			case !errors.Is(take, store.ErrNotFound):
				t.Fatalf("%s: take: %v", pools[i].d.name, take)
			case put == nil && flow.ExpiresAt.After(now):
				t.Fatalf("%s: a live flow was not found", pools[i].d.name)
			}
			c := webauthn.Credential{
				Version: version, ID: raw, Subject: subject, RPID: rpID, PublicKey: []byte{1}, Algorithm: int(alg),
				Transports: []string{transport}, SignCount: count, Confirmation: webauthn.Confirmed, CreatedAt: time.UnixMicro(micro).UTC(),
			}
			insert := s.creds.Insert(ctx, c)
			out += fmt.Sprintf("insert=%v ", insert == nil)
			list, err := s.creds.List(ctx, subject, rpID)
			out += fmt.Sprintf("list=%v/%d ", err == nil, len(list))
			if insert == nil {
				if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0], c) {
					t.Fatalf("%s: listed %+v, %v; inserted %+v", pools[i].d.name, list, err, c)
				}
				if delErr := s.creds.Delete(ctx, subject, raw); delErr != nil {
					t.Fatalf("%s: delete: %v", pools[i].d.name, delErr)
				}
			}
			handle, err := s.handles.Ensure(ctx, subject, raw)
			out += fmt.Sprintf("ensure=%v ", err == nil)
			if err == nil {
				who, err := s.handles.Subject(ctx, handle)
				if err != nil || who != subject || !bytes.Equal(handle, raw) {
					t.Fatalf("%s: handle %x of %q is of %q, %v", pools[i].d.name, handle, subject, who, err)
				}
			}
			seen = append(seen, out)
		}
		if seen[0] != seen[1] {
			t.Fatalf("sqlite %s\npostgres %s", seen[0], seen[1])
		}
	})
}
