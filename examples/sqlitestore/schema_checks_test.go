package sqlitestore_test

import (
	"strings"
	"testing"
)

// The attack: a row written around the Go store, by an application's own
// statement, holds an id the store would refuse to Put, one another database
// truncates into a second flow's id (CWE-178, CWE-20). The schema refuses it.
func TestSchema_FlowsRefusesBadIDAndEmptyKind(t *testing.T) {
	t.Parallel()
	db := newDB(t)
	const insert = `INSERT INTO flows (id, kind, payload, expires_at) VALUES (?, ?, x'', 1)`
	for name, row := range map[string][2]string{
		"empty id":                  {"", "k"},
		"256-byte id":               {strings.Repeat("a", 256), "k"},
		"128 characters, 256 bytes": {strings.Repeat("é", 128), "k"},
		"empty kind":                {"id", ""},
	} {
		if _, err := db.ExecContext(t.Context(), insert, row[0], row[1]); err == nil {
			t.Errorf("%s: the schema accepted the row", name)
		}
	}
	if _, err := db.ExecContext(t.Context(), insert, strings.Repeat("a", 255), "k"); err != nil {
		t.Errorf("a 255-byte id: %v", err)
	}
}

// The attack: an application's own INSERT leaves the confirmation out, or a
// migration adds the column with a zero default. Such a row would be read as a
// state no ceremony knows; the schema refuses it (CWE-862).
func TestSchema_CredentialsRefuseUnsetConfirmation(t *testing.T) {
	t.Parallel()
	db := newDB(t)
	const insert = `INSERT INTO webauthn_credentials (
		credential_id, subject, rp_id, version, public_key, algorithm, aaguid, transports,
		sign_count, backup_eligible, backup_state, uv_initialized, confirmation, created_at
	) VALUES (?, 's', 'example.test', 2, x'01', -7, zeroblob(16), '[]', 0, 0, 0, 0, ?, 1)`
	for id, tc := range []struct {
		confirmation any
		ok           bool
	}{{nil, false}, {0, false}, {1, true}, {2, true}, {3, false}} {
		_, err := db.ExecContext(t.Context(), insert, []byte{1, byte(id)}, tc.confirmation)
		if (err == nil) != tc.ok {
			t.Errorf("confirmation %v: err = %v, want accepted %v", tc.confirmation, err, tc.ok)
		}
	}
}
