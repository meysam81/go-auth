package sqlkit

import (
	"context"
	"database/sql"
	"fmt"
)

// CheckSubject refuses a subject that is empty, longer than 255 bytes, not valid
// UTF-8 or holding a NUL byte.
func CheckSubject(s string) error { return CheckKey("subject", s) }

// Conn is what [LockSubject] and [ChangeOne] run on.
type Conn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var lockSubject = Q(`INSERT INTO goauth_subjects (subject, rev) VALUES (?, 1)
ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1
RETURNING purged_at`)

// LockSubject takes the subject's row, which every method that adds a row under
// a subject or removes one takes before anything else in its unit: on
// PostgreSQL a removal does not see a row that is not committed yet, so without
// the lock a credential survives its own removal while it is being stored. It
// returns when the subject was purged, NULL when it was not.
func LockSubject(ctx context.Context, q Conn, numbered bool, subject string) (sql.NullInt64, error) {
	var purgedAt sql.Null[Integer]
	if err := q.QueryRowContext(ctx, lockSubject.Text(numbered), subject).Scan(&purgedAt); err != nil {
		return sql.NullInt64{}, fmt.Errorf("lock subject: %w", err)
	}
	return sql.NullInt64{Int64: int64(purgedAt.V), Valid: purgedAt.Valid}, nil
}
