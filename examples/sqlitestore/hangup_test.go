package sqlitestore_test

import (
	"context"
	"testing"
	"time"
)

// The library lets no canceled request drop a clone mark, and a transaction can
// still lose it: database/sql rolls back a transaction whose context ends. So an
// application that puts an assertion in a transaction begins it with a context
// that outlives the request.
func TestCloneMark_TransactionOfACanceledRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		begin func(request context.Context) context.Context
		kept  bool
	}{
		{"begun with the request's context", func(request context.Context) context.Context { return request }, false},
		{"begun with a detached context", context.WithoutCancel, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := newDB(t)
			s := newWebAuthnStore(t, db)
			c := registered(newSubject(t))
			if err := s.Insert(t.Context(), c); err != nil {
				t.Fatalf("Insert: %v", err)
			}
			request, hangUp := context.WithCancel(t.Context())
			defer hangUp()
			tx, err := db.BeginTx(tc.begin(request), nil)
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer tx.Rollback() //nolint:errcheck // it is over by then
			// As MarkCloneSuspected runs it, with the detached context the library gives.
			if _, err = tx.ExecContext(context.WithoutCancel(request),
				`UPDATE webauthn_credentials SET clone_suspected_at = ? WHERE subject = ? AND credential_id = ?`,
				time.Now().UnixMicro(), c.Subject, c.ID); err != nil {
				t.Fatalf("mark: %v", err)
			}
			hangUp()
			if err = tx.Commit(); (err == nil) != tc.kept {
				t.Errorf("Commit = %v, want it to succeed: %v", err, tc.kept)
			}
			got, err := s.List(t.Context(), c.Subject, c.RPID)
			if err != nil || len(got) != 1 {
				t.Fatalf("List = %d credentials, %v", len(got), err)
			}
			if kept := !got[0].CloneSuspectedAt.IsZero(); kept != tc.kept {
				t.Errorf("the mark was kept: %v, want %v", kept, tc.kept)
			}
		})
	}
}
