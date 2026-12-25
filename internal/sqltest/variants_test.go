package sqltest

import (
	"context"
	"database/sql/driver"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// A variant is the shipped store with one statement broken, on its way to the driver.
// Each must fail the subtest that is there to catch it.

// raw runs a statement in place of another, with those of its arguments that pick
// names, in that order.
func raw(text string, pick ...int) replacement {
	return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
		return c.answer(ctx, text, args, pick...)
	}
}

func (c *wrappedConn) answer(ctx context.Context, text string, args []driver.NamedValue, pick ...int) (answer, error) {
	picked := make([]driver.Value, len(pick))
	for i, n := range pick {
		picked[i] = args[n].Value
	}
	if strings.HasPrefix(text, "SELECT") || strings.Contains(text, "RETURNING") {
		return c.all(ctx, text, picked...)
	}
	n, err := c.exec(ctx, text, picked...)
	return answer{affected: n}, err
}

// noLock answers the subject's lock without taking it: the subject was never purged.
func noLock(context.Context, *wrappedConn, []driver.NamedValue) (answer, error) {
	return answer{affected: 1, columns: []string{"purged_at"}, rows: [][]driver.Value{{nil}}}, nil
}

const (
	onLock   = `^INSERT INTO goauth_subjects`
	onPut    = `^INSERT INTO goauth_flows`
	onTake   = `^UPDATE goauth_flows`
	onRecord = `^UPDATE goauth_webauthn_credentials SET sign_count`
	onList   = `^SELECT credential_id`
)

// Parts that more than one variant is made of.
const (
	record  = `UPDATE goauth_webauthn_credentials SET sign_count = ?, backup_eligible = ?, backup_state = ?, version = ?, last_used_at = ?, `
	raiseUV = `uv_initialized = CASE WHEN ? = 1 THEN 1 ELSE uv_initialized END`

	putOverwrites = `INSERT INTO goauth_flows (id, kind, payload, expires_at) VALUES (?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, payload = excluded.payload, expires_at = excluded.expires_at, used_at = NULL`
)

// selectThenWrite is every write of one statement made of two. The competitor runs
// between them, so SQLite shows these too.
func selectThenWrite(d db) []mutant.Mutant {
	// goesOn says after how many rows of the first statement the second one runs.
	pair := func(sel string, selPick []int, goesOn func(rows int) bool, write string, pick []int, result func(found, written answer) answer) replacement {
		return func(ctx context.Context, c *wrappedConn, args []driver.NamedValue) (answer, error) {
			found, err := c.answer(ctx, d.marks(sel), args, selPick...)
			if err != nil || !goesOn(len(found.rows)) {
				return result(found, answer{}), err
			}
			c.w.between()
			written, err := c.answer(ctx, d.marks(write), args, pick...)
			return result(found, written), err
		}
	}
	some, none := func(rows int) bool { return rows > 0 }, func(rows int) bool { return rows == 0 }
	theFound, theWritten := func(found, _ answer) answer { return found }, func(_, written answer) answer { return written }
	return []mutant.Mutant{
		{Name: "TakeSelectsThenUpdates", Fails: "InterleavedTake/OneWinner", Suite: func(t *testing.T) {
			flowSuite(d, []string{"Put"}, newRule(t, onTake, pair(
				`SELECT kind, payload, expires_at FROM goauth_flows WHERE id = ? AND kind = ? AND used_at IS NULL AND expires_at > ?`, []int{1, 2, 3}, some,
				`UPDATE goauth_flows SET used_at = ? WHERE id = ?`, []int{0, 1}, theFound)))(t)
		}},
		{Name: "PutSelectsThenWrites", Fails: "InterleavedPut/OneWinner", Suite: func(t *testing.T) {
			flowSuite(d, []string{"Take"}, newRule(t, onPut, pair(
				`SELECT 1 FROM goauth_flows WHERE id = ?`, []int{0}, none,
				putOverwrites, []int{0, 1, 2, 3}, theWritten)))(t)
		}},
		{Name: "RecordAssertionSelectsThenUpdates", Fails: "InterleavedRecordAssertion/OneWinner", Suite: func(t *testing.T) {
			webauthnSuite(d, []string{"MarkCloneSuspected"}, newRule(t, onRecord, pair(
				`SELECT 1 FROM goauth_webauthn_credentials WHERE subject = ? AND credential_id = ? AND sign_count = ?`, []int{6, 7, 8}, some,
				record+raiseUV+` WHERE subject = ? AND credential_id = ?`, []int{0, 1, 2, 3, 4, 5, 6, 7}, theWritten)))(t)
		}},
	}
}

// withoutALock are units that leave out the lock they begin with. SQLite, with one
// writer at a time, hides these.
func withoutALock() []mutant.Mutant {
	return []mutant.Mutant{
		{Name: "InsertWithoutTheSubjectLock", Fails: "Insert", Suite: func(t *testing.T) {
			t.Run("Insert", func(t *testing.T) { //nolint:paralleltest // alone in its process
				removalAgainst(t, onPostgres, methodNamed(t, "CredentialStore.Insert"), newRule(t, onLock, noLock))
			})
		}},
		{Name: "EnsureWithoutTheSubjectLock", Fails: "Ensure", Suite: func(t *testing.T) {
			t.Run("Ensure", func(t *testing.T) { //nolint:paralleltest // alone in its process
				removalAgainst(t, onPostgres, methodNamed(t, "HandleStore.Ensure"), newRule(t, onLock, noLock))
			})
		}},
		{Name: "DeleteWithoutTheSubjectLock", Fails: "Delete", Suite: func(t *testing.T) {
			t.Run("Delete", func(t *testing.T) { //nolint:paralleltest // alone in its process
				waitsForTheSubject(t, methodNamed(t, "CredentialStore.Delete"), newRule(t, onLock, noLock))
			})
		}},
		{Name: "MigrateWithoutTheLock", Fails: "Held", Suite: func(t *testing.T) {
			t.Run("Held", func(t *testing.T) { //nolint:paralleltest // alone in its process
				startsTogether(t, onPostgres, newRule(t, `pg_advisory_xact_lock`, noLock))
			})
		}},
	}
}

// wrongText is every statement with one of its rules left out.
func wrongText(d db) []mutant.Mutant {
	flow := func(name, fails, pattern, text string, pick ...int) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
			flowSuite(d, atomicFlow, newRule(t, pattern, raw(d.marks(text), pick...)))(t)
		}}
	}
	passkey := func(name, fails, pattern, text string, pick ...int) mutant.Mutant {
		return mutant.Mutant{Name: name, Fails: fails, Suite: func(t *testing.T) {
			webauthnSuite(d, atomicWebAuthn, newRule(t, pattern, raw(d.marks(text), pick...)))(t)
		}}
	}
	const (
		returning = ` RETURNING kind, payload, expires_at`
		ofOne     = ` WHERE subject = ? AND credential_id = ? AND sign_count = ?`
	)
	return []mutant.Mutant{
		flow("TakeIgnoresKind", "OtherKindLeavesFlowUsable", onTake,
			`UPDATE goauth_flows SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`+returning, 0, 1, 3),
		flow("TakeIgnoresExpiry", "ExpiredIsNotFound", onTake,
			`UPDATE goauth_flows SET used_at = ? WHERE id = ? AND kind = ? AND used_at IS NULL`+returning, 0, 1, 2),
		flow("TakeAtExpiry", "ExpiryBoundary", onTake,
			`UPDATE goauth_flows SET used_at = ? WHERE id = ? AND kind = ? AND used_at IS NULL AND expires_at >= ?`+returning, 0, 1, 2, 3),
		flow("TakeIgnoresUse", "SecondTakeIsNotFound", onTake,
			`UPDATE goauth_flows SET used_at = ? WHERE id = ? AND kind = ? AND expires_at > ?`+returning, 0, 1, 2, 3),
		flow("PutOverwrites", "PutExistingID_ErrDuplicate", onPut, putOverwrites, 0, 1, 2, 3),
		passkey("InsertMovesTheCredential", "DuplicateIDOtherSubject_ErrDuplicate", `^INSERT INTO goauth_webauthn_credentials`,
			strings.Replace(insertPasskey, "DO NOTHING", "DO UPDATE SET subject = excluded.subject", 1), 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16),
		passkey("RecordAssertionIgnoresCounter", "RecordAssertion_StaleCounter_NotApplied", onRecord,
			record+raiseUV+` WHERE subject = ? AND credential_id = ?`, 0, 1, 2, 3, 4, 5, 6, 7),
		passkey("RecordAssertionIgnoresSubject", "RecordAssertion_WrongSubject_NotApplied", onRecord,
			record+raiseUV+` WHERE credential_id = ? AND sign_count = ?`, 0, 1, 2, 3, 4, 5, 7, 8),
		passkey("RecordAssertionIgnoresVersion", "RecordAssertion_WritesTheGivenVersion", onRecord,
			strings.Replace(record, "version = ?, ", "", 1)+raiseUV+ofOne, 0, 1, 2, 4, 5, 6, 7, 8),
		passkey("RecordAssertionAssignsUV", "RecordAssertion_RaisesUVInitialized", onRecord,
			record+`uv_initialized = ?`+ofOne, 0, 1, 2, 3, 4, 5, 6, 7, 8),
		passkey("RecordAssertionNeverRaisesUV", "RecordAssertion_RaisesUVInitialized", onRecord,
			record+`uv_initialized = uv_initialized`+ofOne, 0, 1, 2, 3, 4, 6, 7, 8),
		passkey("RecordAssertionClearsMark", "RecordAssertion_KeepsCloneMark", onRecord,
			record+raiseUV+`, clone_suspected_at = NULL`+ofOne, 0, 1, 2, 3, 4, 5, 6, 7, 8),
		passkey("RecordAssertionWritesConfirmation", "RecordAssertion_KeepsConfirmation", onRecord,
			record+raiseUV+`, confirmation = 1`+ofOne, 0, 1, 2, 3, 4, 5, 6, 7, 8),
		passkey("ListIgnoresRPID", "ListFiltersByRPID", onList,
			`SELECT `+passkeyColumns+` FROM goauth_webauthn_credentials WHERE subject = ?`, 0),
		passkey("ListConfirmsAll", "CredentialRoundTrips_Unconfirmed", onList,
			strings.Replace(listPasskeys, " confirmation,", " 1,", 1), 0, 1),
		passkey("MarkIgnoresSubject", "MarkCloneSuspected_ErrNotFoundOnlyWhenUnknown", `SET clone_suspected_at = [?$]`,
			`UPDATE goauth_webauthn_credentials SET clone_suspected_at = ? WHERE credential_id = ?`, 0, 2),
		passkey("EnsureMovesTheHandle", "Ensure_CreatesOnce", `^INSERT INTO goauth_webauthn_handles`,
			`INSERT INTO goauth_webauthn_handles (subject, handle) VALUES (?, ?) ON CONFLICT (subject) DO UPDATE SET handle = excluded.handle`, 0, 1),
	}
}

func TestVariants_OnSQLite(t *testing.T) {
	t.Parallel()
	mutant.Run(t, slices.Concat(selectThenWrite(onSQLite), wrongText(onSQLite))...)
}

func TestVariants_Raced(t *testing.T) { //nolint:paralleltest // it holds the connections of its children
	onPostgresOnly(t, slices.Concat(selectThenWrite(onPostgres), withoutALock()))
}

func TestVariants_Text(t *testing.T) { //nolint:paralleltest // see above
	onPostgresOnly(t, wrongText(onPostgres))
}

// onPostgresOnly must be called from a test that is not parallel.
func onPostgresOnly(t *testing.T, variants []mutant.Mutant) {
	t.Helper()
	postgresAddress(t)
	connections.takeForChildren(t, isChild, len(variants), parallelFlag(t))
	mutant.Run(t, variants...)
}
