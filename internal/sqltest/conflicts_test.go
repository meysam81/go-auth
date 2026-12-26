package sqltest

import (
	"context"
	"database/sql/driver"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

// An application may add an index to a table of the library. What that index refuses
// is not a held id: a caller would take it for a credential that is registered already.
func TestConflicts_OnlyTheNamedKeyIsDuplicate(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{conns: 2})
		s, ctx := newStores(t, p.handle(t)), t.Context()
		w := seed(t, s, 1)
		if _, err := s.handles.Ensure(ctx, w.fresh.subject, []byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		mustExec(t, p, `CREATE UNIQUE INDEX app_flows ON goauth_flows (kind, payload)`)
		mustExec(t, p, `DELETE FROM goauth_webauthn_credentials WHERE subject <> '`+w.held.subject+`'`)
		mustExec(t, p, `CREATE UNIQUE INDEX app_keys ON goauth_webauthn_credentials (public_key)`)
		mustExec(t, p, `DELETE FROM goauth_webauthn_handles WHERE subject = '`+w.taken.subject+`'`)
		mustExec(t, p, `CREATE UNIQUE INDEX app_handles ON goauth_webauthn_handles (length(handle))`)
		put := func(id, payload string) error {
			return s.flows.Put(ctx, id, store.Flow{Kind: "k", Payload: []byte(payload), ExpiresAt: t0.Add(time.Hour)}, t0)
		}
		ensure := func(subject string, h ...byte) error {
			_, err := s.handles.Ensure(ctx, subject, h)
			return err
		}
		was := p.snapshot(t)
		for name, err := range map[string]error{
			"Put":    put("another id", w.held.flow),
			"Insert": s.creds.Insert(ctx, w.fresh.credential()),
			"Ensure": ensure("somebody", 9, 9),
		} {
			requireFault(t, name+" against the application's own index", nil, err)
		}
		for name, err := range map[string]error{
			"Put":    put(w.held.flow, "other"),
			"Insert": s.creds.Insert(ctx, strangers(w).credential()),
			"Ensure": ensure("somebody", w.held.handle...),
		} {
			// The last two break the application's index too, and the key decides.
			if !errors.Is(err, store.ErrDuplicate) {
				t.Errorf("%s of a held key = %v, want store.ErrDuplicate", name, err)
			}
		}
		p.requireUnchanged(t, "a refused write", was)
	})
}

// checked is one table: a row that is accepted, and what each column refuses and
// accepts beside it.
type checked struct {
	table   string
	columns []string
	row     map[string]any
	refused map[string][]any
	allowed map[string][]any
}

var checkedTables = []checked{
	{
		table:   "goauth_flows",
		columns: []string{"id", "kind", "payload", "expires_at", "used_at"},
		row:     map[string]any{"id": "a", "kind": "k", "payload": []byte{}, "expires_at": 1, "used_at": nil},
		refused: map[string][]any{"id": {nil}, "kind": {nil}, "payload": {nil}, "expires_at": {nil}},
		allowed: map[string][]any{"used_at": {nil, 1}},
	},
	{
		table:   "goauth_subjects",
		columns: []string{"subject", "rev", "purged_at"},
		row:     map[string]any{"subject": "s", "rev": 1, "purged_at": nil},
		refused: map[string][]any{"subject": {nil}, "rev": {nil}},
		allowed: map[string][]any{"purged_at": {nil, 1}},
	},
	{
		table:   "goauth_families",
		columns: strings.Split(allFamilyColumns, ", "),
		row: map[string]any{
			"family": "f", "subject": "s", "state": 1, "generation": 1, "methods": "[]", "proofs": "[]", "fingerprint": "", "stand_in": 0,
			"auth_time": 1, "created_at": 1, "activate_by": nil, "last_seen_at": 1, "expires_at": 1, "revoked_at": nil, "attrs": nil,
			"attrs_version": 0, "attrs_rev": 0,
		},
		refused: map[string][]any{
			"family": {nil}, "subject": {nil}, "state": {nil, 0, 4}, "generation": {nil}, "methods": {nil}, "proofs": {nil}, "fingerprint": {nil},
			"stand_in": {nil, -1, 2}, "auth_time": {nil}, "created_at": {nil}, "last_seen_at": {nil}, "expires_at": {nil}, "attrs_version": {nil},
			"attrs_rev": {nil},
		},
		allowed: map[string][]any{
			"state": {1, 2, 3}, "stand_in": {0, 1}, "activate_by": {nil, 1}, "revoked_at": {nil, 1}, "attrs": {nil, []byte{1}},
			"generation": {int64(math.MaxInt64)}, "attrs_rev": {int64(math.MaxInt64)},
		},
	},
	{
		table:   "goauth_session_tokens",
		columns: strings.Split("family, "+sessionColumns, ", "),
		row: map[string]any{
			"family": "f", "digest": []byte{1}, "state": 1, "generation": 1, "created_at": 1, "rotated_at": nil, "successor": nil,
		},
		refused: map[string][]any{"family": {nil}, "digest": {nil}, "state": {nil, 0, 4}, "generation": {nil}, "created_at": {nil}},
		allowed: map[string][]any{"digest": {[]byte{}}, "state": {1, 2, 3}, "rotated_at": {nil, 1}, "successor": {nil, []byte{1}}},
	},
	{
		table:   "goauth_challenges",
		columns: strings.Split(challengeColumns, ", "),
		row: map[string]any{
			"id": "c", "token": []byte{1}, "subject": "s", "class": 1, "action": "", "session": "", "stage": "", "methods": "[]", "proofs": "[]",
			"since": "", "facts": nil, "attempts": 0, "created_at": 1, "expires_at": 1, "hard_expires_at": 1,
		},
		refused: map[string][]any{
			"id": {nil}, "token": {nil}, "subject": {nil}, "class": {nil, 0, 5}, "action": {nil}, "session": {nil}, "stage": {nil}, "methods": {nil},
			"proofs": {nil}, "since": {nil}, "attempts": {nil}, "created_at": {nil}, "expires_at": {nil}, "hard_expires_at": {nil},
		},
		allowed: map[string][]any{"class": {1, 2, 3, 4}, "facts": {nil, []byte{1}}},
	},
	{
		table:   "goauth_challenge_counters",
		columns: []string{"subject", "class", "session", "used", "window_ends"},
		row:     map[string]any{"subject": "s", "class": 1, "session": "", "used": 1, "window_ends": 1},
		refused: map[string][]any{"subject": {nil}, "class": {nil}, "session": {nil}, "used": {nil}, "window_ends": {nil}},
	},
	{
		table:   "goauth_webauthn_handles",
		columns: []string{"subject", "handle"},
		row:     map[string]any{"subject": "s", "handle": []byte{1}},
		refused: map[string][]any{"subject": {nil}, "handle": {nil, []byte{}, make([]byte, 65)}},
		allowed: map[string][]any{"handle": {make([]byte, 1), make([]byte, 64)}},
	},
	{
		table:   "goauth_webauthn_credentials",
		columns: strings.Split(passkeyColumns, ", "),
		row: map[string]any{
			"credential_id": []byte{1}, "subject": "s", "rp_id": "r", "version": 2, "public_key": []byte{1}, "algorithm": -7,
			"aaguid": make([]byte, 16), "transports": "[]", "sign_count": 0, "backup_eligible": 0, "backup_state": 0, "uv_initialized": 0,
			"confirmation": 1, "discoverable": nil, "created_at": 1, "last_used_at": nil, "clone_suspected_at": nil,
		},
		refused: map[string][]any{
			"credential_id": {nil, []byte{}, make([]byte, 1024)}, "subject": {nil}, "rp_id": {nil}, "version": {nil},
			"public_key": {nil, []byte{}}, "algorithm": {nil}, "aaguid": {nil, make([]byte, 15), make([]byte, 17)}, "transports": {nil},
			"sign_count": {nil, -1, int64(4294967296)}, "backup_eligible": {nil, -1, 2}, "backup_state": {nil, -1, 2},
			"uv_initialized": {nil, -1, 2}, "confirmation": {nil, 0, 3}, "discoverable": {-1, 2}, "created_at": {nil},
		},
		allowed: map[string][]any{
			"credential_id": {make([]byte, 1), make([]byte, 1023)}, "sign_count": {0, int64(4294967295)}, "backup_eligible": {1},
			"backup_state": {1}, "uv_initialized": {1}, "confirmation": {1, 2}, "discoverable": {nil, 0, 1},
			"last_used_at": {nil, 1}, "clone_suspected_at": {nil, 1},
		},
	},
	{
		table:   "goauth_tokens",
		columns: strings.Split(linkColumns, ", "),
		row: map[string]any{
			"digest": []byte{1}, "purpose": "p", "subject": "s", "binding": nil, "issued_at": 1, "expires_at": 1, "used_at": nil,
		},
		refused: map[string][]any{
			"digest": {nil}, "purpose": {nil}, "subject": {nil}, "issued_at": {nil}, "expires_at": {nil},
		},
		allowed: map[string][]any{"binding": {nil, []byte{1}}, "used_at": {nil, 1}},
	},
	{
		table:   "goauth_attempts",
		columns: []string{"k", "n", "reset_at"},
		row:     map[string]any{"k": "a", "n": 1, "reset_at": 1},
		refused: map[string][]any{"k": {nil}, "n": {nil}, "reset_at": {nil}},
		allowed: map[string][]any{"n": {1, int64(math.MaxInt64)}},
	},
	{
		table:   "goauth_attempt_marks",
		columns: []string{"k", "marked_at"},
		row:     map[string]any{"k": "a", "marked_at": 1},
		refused: map[string][]any{"k": {nil}, "marked_at": {nil}},
	},
	{
		table:   "goauth_totp",
		columns: strings.Split(totpColumns, ", "),
		row: map[string]any{
			"subject": "s", "slot": 1, "id": "a", "secret": oneByte, "state": 1, "last_step": 0, "failures": 0,
			"created_at": 1, "confirmed_at": nil, "expires_at": nil,
		},
		refused: map[string][]any{
			"subject": {nil}, "slot": {nil, 0, 3}, "id": {nil}, "secret": {nil}, "state": {nil, 0, 4}, "last_step": {nil},
			"failures": {nil}, "created_at": {nil},
		},
		allowed: map[string][]any{
			"slot": {1, 2}, "state": {1, 2, 3}, "last_step": {int64(math.MaxInt64)}, "confirmed_at": {nil, 1}, "expires_at": {nil, 1},
		},
	},
	{
		table:   "goauth_recovery_sheets",
		columns: []string{"subject", "id", "created_at"},
		row:     map[string]any{"subject": "s", "id": "a", "created_at": 1},
		refused: map[string][]any{"subject": {nil}, "id": {nil}, "created_at": {nil}},
	},
	{
		table:   "goauth_recovery_codes",
		columns: []string{"subject", "digest", "used_at"},
		row:     map[string]any{"subject": "s", "digest": []byte{1}, "used_at": nil},
		refused: map[string][]any{"subject": {nil}, "digest": {nil}},
		allowed: map[string][]any{"used_at": {nil, 1}},
	},
}

func checkedTable(t *testing.T, name string) checked {
	t.Helper()
	i := slices.IndexFunc(checkedTables, func(c checked) bool { return c.table == name })
	if i < 0 {
		t.Fatalf("%s is not in checkedTables", name)
	}
	return checkedTables[i]
}

// insertRow writes one row around the stores. SQLite takes a nil []byte for NULL and an
// empty one for an empty BLOB, as PostgreSQL does.
func insertRow(t *testing.T, p *pool, table string, columns []string, row map[string]any) error {
	t.Helper()
	args := make([]any, len(columns))
	for i, column := range columns {
		args[i] = row[column]
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(columns)), ", ")
	_, err := p.ExecContext(t.Context(), p.d.marks(`INSERT INTO `+table+` (`+strings.Join(columns, ", ")+`) VALUES (`+marks+`)`), args...)
	return err
}

func with(row map[string]any, column string, value any) map[string]any {
	out := map[string]any{column: value}
	for name, v := range row {
		if name != column {
			out[name] = v
		}
	}
	return out
}

// The attack: an application writes a row of its own that leaves the confirmation out,
// or a migration adds a zero default. The store would read a state that no ceremony
// knows (CWE-862).
func TestSchema_ChecksRefuse(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		for _, c := range checkedTables {
			attempt := func(column string, value any, accepted bool) {
				t.Helper()
				if !slices.Contains(c.columns, column) {
					t.Fatalf("%s has no column %s", c.table, column)
				}
				if err := insertRow(t, p, c.table, c.columns, with(c.row, column, value)); (err == nil) != accepted {
					t.Errorf("%s.%s = %.40v: %v, want accepted %v", c.table, column, value, err, accepted)
				}
				mustExec(t, p, `DELETE FROM `+c.table)
			}
			attempt(c.columns[0], c.row[c.columns[0]], true)
			for column, values := range c.refused {
				for _, value := range values {
					attempt(column, value, false)
				}
			}
			for column, values := range c.allowed {
				for _, value := range values {
					attempt(column, value, true)
				}
			}
		}
	})
}

// Every write names one row by a unique key. When the database counts two, a key is no
// longer unique, and neither "stored" nor "not found" is true: the call fails, and a
// unit is undone (CWE-754).
func TestWrite_OfTwoRowsIsAFault(t *testing.T) {
	t.Parallel()
	two := func(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) {
		return answer{affected: 2}, nil
	}
	each(t, func(t *testing.T, d db) {
		p := d.migrated(t, options{})
		s := newStores(t, p.handle(t))
		w := seed(t, s, 1)
		before := p.snapshot(t)
		for _, tc := range []struct {
			method, statement string
			arg               arg
		}{
			{"FlowStore.Put", onPut, w.fresh},
			{"SessionStore.Create", putFamily.pattern(), w.fresh},
			{"SessionStore.Create", putTokenRow.pattern(), w.fresh},
			{"SessionStore.Activate", promotePending.pattern(), w.held},
			{"SessionStore.Activate", raise.pattern(), w.held},
			{"SessionStore.Rekey", rekeyFamily.pattern(), w.held},
			{"SessionStore.Rekey", putTokenRow.pattern(), w.held},
			{"SessionStore.Revoke", revokeFamily.pattern(), w.held},
			{"SessionStore.Rotate", putTokenRow.pattern(), w.held},
			{"SessionStore.Rotate", setSuccessor.pattern(), w.held},
			{"SessionStore.Touch", touchFamily.pattern(), w.held},
			{"SessionStore.SetAttrs", writeAttrs.pattern(), w.held},
			{"ChallengeStore.Create", putChallenge.pattern(), w.fresh},
			{"ChallengeStore.Advance", clearSlot.pattern(), w.held},
			{"ChallengeStore.Advance", step.pattern(), w.held},
			{"ChallengeStore.Advance", giveOne.pattern(), w.held},
			{"ChallengeStore.Consume", endChallenge.pattern(), w.held},
			{"ChallengeStore.Refund", giveOne.pattern(), w.held},
			{"CredentialStore.Insert", `^INSERT INTO goauth_webauthn_credentials`, w.fresh},
			{"CredentialStore.RecordAssertion", onRecord, w.held},
			{"CredentialStore.Confirm", `SET confirmation = 1`, w.held},
			{"CredentialStore.Delete", `^DELETE FROM goauth_webauthn_credentials`, w.held},
			{"TokenStore.Insert", `^INSERT INTO goauth_tokens`, w.fresh},
			{"TokenStore.Replace", `^INSERT INTO goauth_tokens`, w.fresh},
			{"TokenStore.Import", `^INSERT INTO goauth_tokens`, w.fresh},
			{"TOTPStore.Insert", `^INSERT INTO goauth_totp`, w.fresh},
			{"TOTPStore.AdvanceStep", `^UPDATE goauth_totp SET last_step`, w.held},
			{"TOTPStore.Reseal", `^UPDATE goauth_totp SET secret`, w.held},
			{"RecoveryStore.Spend", `^UPDATE goauth_recovery_codes`, w.held},
		} {
			p.w.rules = []*rule{newRule(t, tc.statement, two)}
			result, err := methodNamed(t, tc.method).call(t.Context(), s, tc.arg)
			requireFault(t, tc.method, result, err)
		}
		if after := p.snapshot(t); after != before {
			t.Errorf("the calls that failed left\n%s\nwant\n%s", after, before)
		}
	})
}
