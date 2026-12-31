package sqltest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/challenge"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/sqlstore"
	"github.com/meysam81/go-auth/v2/store"
)

// passwords stands for the application's table of accounts. Each has a password and
// nothing else.
type passwords struct{}

func (passwords) CredentialState(context.Context, string) (amr.CredentialState, error) {
	none := amr.NotOffered()
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: none, TOTP: none, Recovery: none, Federated: none, Other: none,
	}, nil
}

// openExample makes a SQLite file with the tables in it.
func openExample(ctx context.Context) (db *sql.DB, h sqlstore.Handle, end func() error, err error) {
	dir, err := os.MkdirTemp("", "sqlstore")
	if err != nil {
		return nil, h, nil, err
	}
	end = func() error { return os.RemoveAll(dir) }
	defer func() {
		if err != nil {
			err = errors.Join(err, end())
		}
	}()
	db, err = sql.Open("sqlite", "file:"+filepath.Join(dir, "auth.db")+
		"?_pragma=busy_timeout(60000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, h, nil, err
	}
	end = func() error { return errors.Join(db.Close(), os.RemoveAll(dir)) }
	db.SetMaxOpenConns(1) // SQLite has one writer at a time: the calls wait here
	err = sqlstore.Migrate(ctx, db, sqlstore.SQLite)
	if err != nil {
		return nil, h, nil, err
	}
	h, err = sqlstore.New(db, sqlstore.SQLite)
	return db, h, end, err
}

func exampleSessionManager(ring *keyring.Ring) (*session.Manager, error) {
	return session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(),
		Lifetime: 24 * time.Hour, Idle: time.Hour, Deadline: 5 * time.Second, TouchEvery: time.Minute,
		Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1000), Reads: session.ReadYourWrites,
	})
}

// Sessions in a SQLite file: one is minted after a password, verified on a request and
// ended by a sign-out.
func Example_sessions() {
	if err := exampleSessions(context.Background()); err != nil {
		fmt.Println(err)
	}
	// Output:
	// signed in: account-1
	// signed out, and refused: true
}

func exampleSessions(ctx context.Context) (err error) {
	_, h, end, err := openExample(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, end()) }()
	sessions, err := sqlstore.NewSessionStore(h)
	if err != nil {
		return err
	}
	ring, err := exampleRing()
	if err != nil {
		return err
	}
	m, err := exampleSessionManager(ring)
	if err != nil {
		return err
	}

	const account = "account-1"
	now := time.Now()
	since, err := m.Fingerprint(ctx, passwords{}, account) // before the password is read
	if err != nil {
		return err
	}
	issued, err := m.Mint(ctx, sessions, passwords{}, session.AdmitAll(), session.MintRequest{
		Subject: account, Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: now, Phase: session.PhaseSignIn,
	}, now)
	if err != nil {
		return err
	}
	s, err := m.Verify(ctx, sessions, passwords{}, issued.Token, now)
	if err != nil {
		return err
	}
	fmt.Println("signed in:", s.Subject)

	err = m.Revoke(ctx, sessions, s.Subject, s.Family, now)
	if err != nil {
		return err
	}
	_, err = m.Verify(ctx, sessions, passwords{}, issued.Token, now)
	fmt.Println("signed out, and refused:", errors.Is(err, session.ErrInvalidSession))
	return nil
}

// An account that is deleted behind a step-up: the password is asked for once more, and the
// end of the challenge commits with the deletion. A schedule sweeps what has ended.
func Example_erasure() {
	if err := exampleErasure(context.Background()); err != nil {
		fmt.Println(err)
	}
	// Output:
	// deleted: account-1
	// the challenge again, refused: true
	// swept: {Flows:1 Sessions:0 Tokens:0 Challenges:0 ChallengeCounters:0 Attempts:0 PendingTOTP:0}
}

func exampleErasure(ctx context.Context) (err error) {
	db, h, end, err := openExample(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, end()) }()
	flows, err := sqlstore.NewFlowStore(h)
	if err != nil {
		return err
	}
	challenges, err := sqlstore.NewChallengeStore(h)
	if err != nil {
		return err
	}
	ring, err := exampleRing()
	if err != nil {
		return err
	}
	m, err := exampleSessionManager(ring)
	if err != nil {
		return err
	}
	budget := challenge.Budget{PerChallenge: 5, PerSubject: 10, Window: 15 * time.Minute}
	stepUp := budget
	stepUp.PerSession = 5
	steps, err := challenge.New(challenge.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(),
		TTL: 10 * time.Minute, StageTTL: 10 * time.Minute, HardTTL: time.Hour,
		SignIn: budget, FederatedSignIn: budget, StepUp: stepUp, Recovery: budget,
	})
	if err != nil {
		return err
	}

	const account, family, action = "account-1", "the family of the session that asks", "delete the account"
	now := time.Now()
	err = flows.Put(ctx, "a ceremony that nobody finished", store.Flow{Kind: "sign-in", Payload: []byte{1}, ExpiresAt: now.Add(time.Minute)}, now)
	if err != nil {
		return err
	}
	since, err := m.Fingerprint(ctx, passwords{}, account)
	if err != nil {
		return err
	}
	handoff, err := steps.Start(ctx, challenges, challenge.StartRequest{
		Subject: account, Class: challenge.StepUp, Action: action, Session: family, Since: since,
	}, now)
	if err != nil {
		return err
	}
	expected := challenge.ExpectStepUp(action, family)
	attempt, err := steps.Open(ctx, challenges, handoff.Token, expected, now) // before the password is looked at
	if err != nil {
		return err
	}
	again := challenge.Proven{Methods: []amr.Method{amr.PWD}, Proof: amr.Proof{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}
	state, err := passwords{}.CredentialState(ctx, account)
	if err != nil {
		return err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // it does nothing after Commit
	bound, err := sqlstore.NewTx(tx, sqlstore.SQLite)
	if err != nil {
		return err
	}
	ending, err := sqlstore.NewChallengeStore(bound)
	if err != nil {
		return err
	}
	sessions, err := sqlstore.NewSessionStore(bound)
	if err != nil {
		return err
	}
	// Purge comes first, because it takes the lock of the account.
	err = m.Purge(ctx, sessions, account, now)
	if err != nil {
		return err
	}
	done, err := steps.Complete(ctx, ending, state, attempt, &again, now)
	if err != nil {
		return err
	}
	err = sqlstore.DeleteSubject(ctx, bound, done.Subject)
	if err != nil {
		return err
	}
	err = tx.Commit() // after the application's own rows of the account
	if err != nil {
		return err
	}
	fmt.Println("deleted:", done.Subject)

	_, err = steps.Open(ctx, challenges, handoff.Token, expected, now)
	fmt.Println("the challenge again, refused:", errors.Is(err, challenge.ErrInvalidChallenge))
	swept, err := sqlstore.Sweep(ctx, h, now.Add(time.Hour), 1000)
	if err != nil {
		return err
	}
	fmt.Printf("swept: %+v\n", swept)
	return nil
}
