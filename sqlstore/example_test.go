package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// A ceremony that writes in the application's transaction. The flow is taken before the
// transaction begins, so that it stays consumed when the transaction rolls back.
func ExampleNewTx() {
	finish := func(ctx context.Context, db *sql.DB, flowID, kind string, ceremony func(flows store.FlowStore, h sqlstore.Handle) error) error {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return err
		}
		flows, err := sqlstore.NewFlowStore(h)
		if err != nil {
			return err
		}
		taken := store.TakeFirst(ctx, flows, flowID, kind, time.Now())

		// Detached: database/sql rolls back when the context ends, and what a ceremony
		// writes when it fails, a clone mark for example, must not be lost with a client
		// that hangs up.
		tx, err := db.BeginTx(context.WithoutCancel(ctx), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // it does nothing after Commit
		bound, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return err
		}
		// Hand the bound handle to the stores that must commit together. Commit also
		// after a failure of the ceremony, and return its error then; so write nothing
		// else in the transaction before the ceremony.
		return errors.Join(ceremony(taken, bound), tx.Commit())
	}
	_ = finish
}
