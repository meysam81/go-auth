package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/recovery"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
	"github.com/meysam81/go-auth/v2/totp"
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

// The session store of a session.Manager. A sign-out that must commit with other writes
// of the application runs on a store that is bound to its transaction.
func ExampleNewSessionStore() {
	signOut := func(ctx context.Context, m *session.Manager, tx *sql.Tx, subject, family string) error {
		h, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return err
		}
		sessions, err := sqlstore.NewSessionStore(h)
		if err != nil {
			return err
		}
		return m.Revoke(ctx, sessions, subject, family, time.Now())
	}
	_ = signOut
}

// Spend and Charge need a store that commits on its own, or a rollback would give an
// attacker the attempts back. Consume can commit with what the challenge was for.
func ExampleNewChallengeStore() {
	stores := func(db *sql.DB, tx *sql.Tx) (counting, ending *sqlstore.ChallengeStore, err error) {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return nil, nil, err
		}
		bound, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return nil, nil, err
		}
		counting, err = sqlstore.NewChallengeStore(h)
		if err != nil {
			return nil, nil, err
		}
		ending, err = sqlstore.NewChallengeStore(bound)
		return counting, ending, err
	}
	_ = stores
}

// The erasure of an account that is served no longer, in one transaction: its sessions,
// then its credentials, then the rows of the application.
func ExampleDeleteSubject() {
	erase := func(ctx context.Context, m *session.Manager, db *sql.DB, subject string, own func(tx *sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // it does nothing after Commit
		h, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return err
		}
		sessions, err := sqlstore.NewSessionStore(h)
		if err != nil {
			return err
		}
		err = m.Purge(ctx, sessions, subject, time.Now())
		if err != nil {
			return err
		}
		err = sqlstore.DeleteSubject(ctx, h, subject)
		if err != nil {
			return err
		}
		err = own(tx)
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	_ = erase
}

// What a schedule runs: small steps until nothing that has ended is left.
func ExampleSweep() {
	const clocksDiffer = 2 * time.Minute // between the instances, at most
	clean := func(ctx context.Context, h sqlstore.Handle) error {
		before := time.Now().Add(-clocksDiffer)
		for {
			swept, err := sqlstore.Sweep(ctx, h, before, 1000)
			if err != nil || swept == (sqlstore.Swept{}) {
				return err
			}
		}
	}
	_ = clean
}

// inAccount is what an application does to its own row of an account in a transaction.
type inAccount func(tx *sql.Tx, subject string) error

// A password reset spends its link, stores the new password and ends the other links in
// one transaction: when any of it fails, the link is still good. The link is checked
// before, which costs no lock and says whose it is. The transaction then takes the row of
// that account first, as every change of its credentials does, so that no two of them end
// in a deadlock.
func ExampleNewTokenStore() {
	reset := func(ctx context.Context, db *sql.DB, links *token.Manager, presented keyring.Secret, lockAccount, storePassword inAccount) error {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return err
		}
		tokens, err := sqlstore.NewTokenStore(h)
		if err != nil {
			return err
		}
		at := time.Now()
		link, err := links.Check(ctx, tokens, presented, at)
		if err != nil {
			return err // token.ErrInvalidToken when the link was refused
		}
		// Here the new password meets the rules of the account, and is hashed.

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // it does nothing after Commit
		err = lockAccount(tx, link.Subject)
		if err != nil {
			return err
		}
		bound, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return err
		}
		spent, err := sqlstore.NewTokenStore(bound)
		if err != nil {
			return err
		}
		if _, err = links.Consume(ctx, spent, presented, at); err != nil {
			return err // another request was faster
		}
		err = storePassword(tx, link.Subject)
		if err != nil {
			return err
		}
		if _, err = links.Invalidate(ctx, spent, link.Subject, at); err != nil {
			return err
		}
		return tx.Commit()
	}
	_ = reset
}

// A Counter counts outside every transaction of the request, or a sign-in that rolls back
// erases its own attempt. The windows that have closed are swept on a schedule.
func ExampleNewCounter() {
	signIn := func(ctx context.Context, db *sql.DB, guard *attempt.PasswordGuard, identifier string, client netip.Addr) (attempt.Gate, error) {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return attempt.Gate{}, err
		}
		counter, err := sqlstore.NewCounter(h) // at start-up, once
		if err != nil {
			return attempt.Gate{}, err
		}
		return guard.Begin(ctx, counter, counter, identifier, client, time.Now())
	}
	sweep := func(ctx context.Context, counter *sqlstore.Counter) error {
		const skew, batch = time.Minute, 1000 // what the clocks may differ by, and how many at a time
		for {
			n, err := counter.Sweep(ctx, time.Now().Add(-skew), batch)
			if err != nil || n < batch {
				return err
			}
		}
	}
	_, _ = signIn, sweep
}

// The store that verifies codes is not bound to a transaction: a request that rolls back
// would forget the wrong code that it counted, or let the right one be used again.
func ExampleNewTOTPStore() {
	verify := func(ctx context.Context, db *sql.DB, codes *totp.Manager, subject, code string) (totp.Verified, error) {
		h, err := sqlstore.New(db, sqlstore.Postgres)
		if err != nil {
			return totp.Verified{}, err
		}
		totps, err := sqlstore.NewTOTPStore(h) // at start-up, once
		if err != nil {
			return totp.Verified{}, err
		}
		return codes.Verify(ctx, totps, subject, code, time.Now())
	}
	_ = verify
}

// A recovery code that takes the place of a lost authenticator is spent in the transaction
// that removes it: when the removal fails, the code is still good. That is a change of the
// credentials of an account, so it takes the row of the account first.
func ExampleNewRecoveryStore() {
	replaceLost := func(ctx context.Context, db *sql.DB, sheets *recovery.Manager, codes *totp.Manager, lockAccount inAccount, subject, code string) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // it does nothing after Commit
		err = lockAccount(tx, subject)
		if err != nil {
			return err
		}
		h, err := sqlstore.NewTx(tx, sqlstore.Postgres)
		if err != nil {
			return err
		}
		sheet, sheetErr := sqlstore.NewRecoveryStore(h)
		totps, totpErr := sqlstore.NewTOTPStore(h)
		err = errors.Join(sheetErr, totpErr)
		if err != nil {
			return err
		}
		at := time.Now()
		// Before this transaction began, the attempt was charged to a budget: a refused code
		// must cost one also when everything here rolls back.
		if _, err = sheets.Spend(ctx, sheet, subject, code, at); err != nil {
			return err // recovery.ErrInvalidCode when the code was refused
		}
		err = codes.Remove(ctx, totps, subject, at)
		if err != nil {
			return err
		}
		// Here the epoch of the account is raised and its other sessions are ended, in this
		// transaction too: they were let in by the authenticator that is gone.
		return tx.Commit()
	}
	_ = replaceLost
}
