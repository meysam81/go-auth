package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // the driver "sqlite"

	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// A SQLite file, opened as the documentation of sqlstore asks, and a flow that is taken
// once.
func Example_sqlite() {
	if err := exampleSQLite(context.Background()); err != nil {
		fmt.Println(err)
	}
	// Output:
	// schema version 1
	// taken: state of the ceremony
	// taken again: true
}

func exampleSQLite(ctx context.Context) (err error) {
	dir, err := os.MkdirTemp("", "sqlstore")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	// The settings are in the data source name, so that every connection of the pool
	// has them. How they are written there is the driver's.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "auth.db")+
		"?_pragma=busy_timeout(60000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	db.SetMaxOpenConns(1) // SQLite has one writer at a time: the calls wait here

	err = sqlstore.Migrate(ctx, db, sqlstore.SQLite) // at every start
	if err != nil {
		return err
	}
	version, err := sqlstore.SchemaVersion(ctx, db, sqlstore.SQLite)
	if err != nil {
		return err
	}
	fmt.Println("schema version", version)

	h, err := sqlstore.New(db, sqlstore.SQLite)
	if err != nil {
		return err
	}
	flows, err := sqlstore.NewFlowStore(h)
	if err != nil {
		return err
	}
	id, err := store.NewFlowID()
	if err != nil {
		return err
	}
	now := time.Now()
	flow := store.Flow{Kind: "app.example", Payload: []byte("state of the ceremony"), ExpiresAt: now.Add(5 * time.Minute)}
	err = flows.Put(ctx, id, flow, now)
	if err != nil {
		return err
	}
	f, err := flows.Take(ctx, id, "app.example", now)
	if err != nil {
		return err
	}
	fmt.Printf("taken: %s\n", f.Payload)
	_, err = flows.Take(ctx, id, "app.example", now)
	fmt.Println("taken again:", errors.Is(err, store.ErrNotFound))
	return nil
}
