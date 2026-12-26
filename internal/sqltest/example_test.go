package sqltest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // the driver "sqlite"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/totptest"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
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

// A link for a password reset: looked at when its page opens, and spent once when the
// new password is stored.
func Example_tokenOnce() {
	if err := exampleToken(context.Background()); err != nil {
		fmt.Println(err)
	}
	// Output:
	// checked: account-7
	// consumed: account-7
	// consumed again: true
}

func exampleToken(ctx context.Context) (err error) {
	h, end, err := exampleHandle(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, end()) }()
	tokens, err := sqlstore.NewTokenStore(h)
	if err != nil {
		return err
	}
	ring, err := exampleRing()
	if err != nil {
		return err
	}
	resets, err := token.New(token.Config{
		Ring: ring, Audit: audit.Discard(), Purpose: "password-reset", TTL: 30 * time.Minute, Older: token.RevokeOlder,
	})
	if err != nil {
		return err
	}
	now := time.Now()
	link, err := resets.Issue(ctx, tokens, token.IssueRequest{Subject: "account-7"}, now)
	if err != nil {
		return err
	}
	grant, err := resets.Check(ctx, tokens, link.Token, now)
	if err != nil {
		return err
	}
	fmt.Println("checked:", grant.Subject)
	grant, err = resets.Consume(ctx, tokens, link.Token, now)
	if err != nil {
		return err
	}
	fmt.Println("consumed:", grant.Subject)
	_, err = resets.Consume(ctx, tokens, link.Token, now)
	fmt.Println("consumed again:", errors.Is(err, token.ErrInvalidToken))
	return nil
}

// exampleHandle makes a database in a file of its own, as Example_sqlite does. end closes
// and removes it.
func exampleHandle(ctx context.Context) (h sqlstore.Handle, end func() error, err error) {
	dir, err := os.MkdirTemp("", "sqlstore")
	if err != nil {
		return h, nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "auth.db")+
		"?_pragma=busy_timeout(60000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return h, nil, errors.Join(err, os.RemoveAll(dir))
	}
	end = func() error { return errors.Join(db.Close(), os.RemoveAll(dir)) }
	db.SetMaxOpenConns(1)
	if err = sqlstore.Migrate(ctx, db, sqlstore.SQLite); err == nil {
		h, err = sqlstore.New(db, sqlstore.SQLite)
	}
	if err != nil {
		return h, nil, errors.Join(err, end())
	}
	return h, end, nil
}

// exampleRing makes a key. An application loads the 32 bytes of its own.
func exampleRing() (*keyring.Ring, error) {
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		return nil, err
	}
	return keyring.New(keyring.Key{ID: "k1", Secret: keyring.NewSecret(string(master)), State: keyring.Active})
}

// An authenticator app and a sheet of recovery codes: each code counts once.
func Example_secondFactor() {
	if err := exampleSecondFactor(context.Background()); err != nil {
		fmt.Println(err)
	}
	// Output:
	// confirmed: account-7
	// the same code again: true
	// recovery codes left: 9
	// the spent one again: true
}

func exampleSecondFactor(ctx context.Context) (err error) {
	h, end, err := exampleHandle(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, end()) }()
	totps, totpErr := sqlstore.NewTOTPStore(h)
	sheets, sheetErr := sqlstore.NewRecoveryStore(h)
	ring, ringErr := exampleRing()
	err = errors.Join(totpErr, sheetErr, ringErr)
	if err != nil {
		return err
	}
	apps, appErr := totp.New(totp.Config{Ring: ring, Audit: audit.Discard(), Issuer: "Example", PendingTTL: 10 * time.Minute, MaxFailures: 10})
	backups, backupErr := recovery.New(recovery.Config{Ring: ring, Audit: audit.Discard(), Count: 10, Method: "recovery-code"})
	err = errors.Join(appErr, backupErr)
	if err != nil {
		return err
	}

	now := time.Now()
	enrolment, err := apps.Enrol(ctx, totps, "account-7", "ann@example.com", now)
	if err != nil {
		return err
	}
	shown, err := totptest.Code(enrolment.Secret.Reveal(), now) // the person's app
	if err != nil {
		return err
	}
	fact, err := apps.Confirm(ctx, totps, "account-7", shown, now)
	if err != nil {
		return err
	}
	fmt.Println("confirmed:", fact.Subject)
	_, err = apps.Verify(ctx, totps, "account-7", shown, now)
	fmt.Println("the same code again:", errors.Is(err, totp.ErrInvalidCode))

	sheet, err := backups.Generate(ctx, sheets, "account-7", now)
	if err != nil {
		return err
	}
	written := sheet.Codes[0].Reveal() // what the person kept
	spent, err := backups.Spend(ctx, sheets, "account-7", written, now)
	if err != nil {
		return err
	}
	fmt.Println("recovery codes left:", spent.Remaining)
	_, err = backups.Spend(ctx, sheets, "account-7", written, now)
	fmt.Println("the spent one again:", errors.Is(err, recovery.ErrInvalidCode))
	return nil
}
