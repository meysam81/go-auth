package redisstore_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/meysam81/go-auth/redisstore"
	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/redis/go-redis/v9"
)

// connect stands for the application's own client: its address, its TLS and its
// credentials. Without ContextTimeoutEnabled the constructors refuse it.
func connect() redis.UniversalClient {
	return redis.NewUniversalClient(&redis.UniversalOptions{
		Addrs:                 []string{os.Getenv("GOAUTH_TEST_REDIS_ADDR")},
		ContextTimeoutEnabled: true,
	})
}

// reader stands for the application's credential tables.
type reader struct{}

func (reader) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NoneHeld(),
		Recovery: amr.NoneHeld(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

func newRing() (*keyring.Ring, error) {
	b := make([]byte, 32) // load it from a secret store, and keep it across restarts
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return keyring.New(keyring.Key{ID: "2100-01", Secret: keyring.NewSecret(string(b)), State: keyring.Active})
}

func signInAndRefresh(ctx context.Context, client redis.UniversalClient, now time.Time) (uint64, error) {
	// Once, at start: a server that evicts forgets revocations.
	if err := redisstore.CheckServer(ctx, client); err != nil {
		return 0, err
	}
	sessions, err := redisstore.NewSessionStore(redisstore.Config{Client: client, Prefix: "example"})
	if err != nil {
		return 0, err
	}
	ring, err := newRing()
	if err != nil {
		return 0, err
	}
	const lifetime, access = 30 * 24 * time.Hour, 15 * time.Minute
	manager, err := session.New(session.Config{
		Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(),
		Lifetime: lifetime, Idle: 7 * 24 * time.Hour, Deadline: 5 * time.Second, TouchEvery: time.Minute,
		Revocation: session.LiveSessions(0), Reads: session.ReadYourWrites,
		// The cap bounds the size of a session on the server: as many refreshes as the
		// lifetime has room for, and no more.
		Rotation: session.Rotating(10*time.Second, 2*time.Second, int(lifetime/access)),
	})
	if err != nil {
		return 0, err
	}
	since, err := manager.Fingerprint(ctx, reader{}, "user-1") // before the password is read
	if err != nil {
		return 0, err
	}
	first, err := manager.Mint(ctx, sessions, reader{}, session.AdmitAll(), session.MintRequest{
		Subject: "user-1", Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
		Since: since, AuthTime: now, Phase: session.PhaseSignIn,
	}, now)
	if err != nil {
		return 0, err
	}
	second, err := manager.Refresh(ctx, sessions, reader{}, session.AdmitAll(), first.Token, now)
	return second.Session.Generation, err
}

func useFlow(ctx context.Context, client redis.UniversalClient, now time.Time) error {
	flows, err := redisstore.NewFlowStore(redisstore.Config{Client: client, Prefix: "example"})
	if err != nil {
		return err
	}
	id, err := store.NewFlowID()
	if err != nil {
		return err
	}
	const kind = "example.export.v1"
	if err := flows.Put(ctx, id, store.Flow{Kind: kind, Payload: []byte("report-7"), ExpiresAt: now.Add(10 * time.Minute)}, now); err != nil {
		return err
	}
	if _, err := flows.Take(ctx, id, kind, now); err != nil {
		return err
	}
	if _, err := flows.Take(ctx, id, kind, now); !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("a second Take: %w", err)
	}
	return nil
}

func countAttempts(ctx context.Context, client redis.UniversalClient, now time.Time) error {
	counts, err := redisstore.NewCounter(redisstore.Config{Client: client, Prefix: "example"})
	if err != nil {
		return err
	}
	ring, err := newRing()
	if err != nil {
		return err
	}
	limiter, err := attempt.New(attempt.Config{
		Ring: ring, Audit: audit.Discard(), Name: "sign-in", Limit: attempt.Limit{Max: 10, Window: 15 * time.Minute},
	})
	if err != nil {
		return err
	}
	key, err := limiter.Key("192.0.2.1")
	if err != nil {
		return err
	}
	// Before the password is checked. An error is no pass.
	_, err = limiter.Hit(ctx, counts, key, now)
	return err
}

func ExampleNewSessionStore() {
	generation, err := signInAndRefresh(context.Background(), connect(), time.Now())
	fmt.Println(generation, err)
}

func ExampleNewFlowStore() {
	fmt.Println(useFlow(context.Background(), connect(), time.Now()))
}

func ExampleNewCounter() {
	fmt.Println(countAttempts(context.Background(), connect(), time.Now()))
}

// An example cannot skip when there is no server, so the examples are compiled and
// this test runs their code.
func TestExamples_RunOnTheServer(t *testing.T) {
	t.Parallel()
	if os.Getenv("GOAUTH_TEST_REDIS_ADDR") == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("GOAUTH_TEST_REDIS_ADDR is not set, and nothing is proved without a server")
		}
		t.Skip("GOAUTH_TEST_REDIS_ADDR is not set")
	}
	client := connect()
	defer client.Close() //nolint:errcheck // nothing depends on it
	if generation, err := signInAndRefresh(t.Context(), client, time.Now()); generation != 2 || err != nil {
		t.Errorf("a sign-in and a refresh: generation %d, %v", generation, err)
	}
	if err := errors.Join(useFlow(t.Context(), client, time.Now()), countAttempts(t.Context(), client, time.Now())); err != nil {
		t.Error(err)
	}
}
