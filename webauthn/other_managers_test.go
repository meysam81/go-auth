package webauthn_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/attempt"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/attempttest"
	"github.com/meysam81/go-auth/v2/authtest/sessiontest"
	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/webauthn"
)

// The tests of session and of attempt do not link this package: the module redisstore is
// built on those two, and "go mod tidy" there reads what their tests import too, so
// go-webauthn would enter the checksums of that module. The sentinels of this package are
// put into the errors of their stores, of the reader and of the account check here, with
// all the others.

// script makes one call of a store, the reader or the account check fail.
type script struct {
	calls []string
	at    int // from 0; -1 for none
	err   error
	// undo is what Revoke answers after that call; nil lets it work.
	undo   error
	undone bool
}

func (s *script) call(method string) error {
	s.calls = append(s.calls, method)
	if len(s.calls)-1 == s.at {
		return s.err
	}
	if s.undo != nil && len(s.calls)-1 > s.at && method == "Revoke" {
		s.undone = true
		return s.undo
	}
	return nil
}

type scriptedSessions struct {
	*sessiontest.MemoryStore
	*script
}

func (s scriptedSessions) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) error {
	if err := s.call("Create"); err != nil {
		return err
	}
	return s.MemoryStore.Create(ctx, r, t, now)
}

func (s scriptedSessions) Activate(ctx context.Context, a session.Activation, now time.Time) (bool, error) {
	if err := s.call("Activate"); err != nil {
		return false, err
	}
	return s.MemoryStore.Activate(ctx, a, now)
}

func (s scriptedSessions) Get(ctx context.Context, family string) (session.Record, error) {
	if err := s.call("Get"); err != nil {
		return session.Record{}, err
	}
	return s.MemoryStore.Get(ctx, family)
}

func (s scriptedSessions) Lookup(ctx context.Context, digests []keyring.Digest) (session.Record, session.TokenRow, error) {
	if err := s.call("Lookup"); err != nil {
		return session.Record{}, session.TokenRow{}, err
	}
	return s.MemoryStore.Lookup(ctx, digests)
}

func (s scriptedSessions) Rekey(ctx context.Context, k session.Rekey, now time.Time) (bool, error) {
	if err := s.call("Rekey"); err != nil {
		return false, err
	}
	return s.MemoryStore.Rekey(ctx, k, now)
}

func (s scriptedSessions) Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error) {
	if err := s.call("Revoke"); err != nil {
		return false, err
	}
	return s.MemoryStore.Revoke(ctx, subject, family, now)
}

func (s scriptedSessions) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error) {
	if err := s.call("RevokeSubject"); err != nil {
		return 0, err
	}
	return s.MemoryStore.RevokeSubject(ctx, subject, except, now)
}

func (s scriptedSessions) Rotate(ctx context.Context, r session.Rotation, now time.Time) (session.RotateResult, error) {
	if err := s.call("Rotate"); err != nil {
		return session.RotateResult{}, err
	}
	return s.MemoryStore.Rotate(ctx, r, now)
}

func (s scriptedSessions) EraseSuccessors(ctx context.Context, before time.Time) (int, error) {
	if err := s.call("EraseSuccessors"); err != nil {
		return 0, err
	}
	return s.MemoryStore.EraseSuccessors(ctx, before)
}

func (s scriptedSessions) Touch(ctx context.Context, family string, seen time.Time) error {
	if err := s.call("Touch"); err != nil {
		return err
	}
	return s.MemoryStore.Touch(ctx, family, seen)
}

func (s scriptedSessions) SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error) {
	if err := s.call("SetAttrs"); err != nil {
		return false, err
	}
	return s.MemoryStore.SetAttrs(ctx, family, rev, sealed, version, now)
}

func (s scriptedSessions) List(ctx context.Context, subject string, now time.Time) ([]session.Record, error) {
	if err := s.call("List"); err != nil {
		return nil, err
	}
	return s.MemoryStore.List(ctx, subject, now)
}

func (s scriptedSessions) Purge(ctx context.Context, subject string, now time.Time) error {
	if err := s.call("Purge"); err != nil {
		return err
	}
	return s.MemoryStore.Purge(ctx, subject, now)
}

type scriptedAttempts struct {
	*attempttest.MemoryStore
	*script
}

func (s scriptedAttempts) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (attempt.Count, error) {
	if err := s.call("Hit"); err != nil {
		return attempt.Count{}, err
	}
	return s.MemoryStore.Hit(ctx, key, window, now)
}

func (s scriptedAttempts) Peek(ctx context.Context, key string, now time.Time) (attempt.Count, error) {
	if err := s.call("Peek"); err != nil {
		return attempt.Count{}, err
	}
	return s.MemoryStore.Peek(ctx, key, now)
}

func (s scriptedAttempts) Reset(ctx context.Context, key string) error {
	if err := s.call("Reset"); err != nil {
		return err
	}
	return s.MemoryStore.Reset(ctx, key)
}

func (s scriptedAttempts) Mark(ctx context.Context, key string, now time.Time) error {
	if err := s.call("Mark"); err != nil {
		return err
	}
	return s.MemoryStore.Mark(ctx, key, now)
}

func (s scriptedAttempts) Marked(ctx context.Context, keys []string) (bool, error) {
	if err := s.call("Marked"); err != nil {
		return false, err
	}
	return s.MemoryStore.Marked(ctx, keys)
}

func (s scriptedAttempts) Unmark(ctx context.Context, keys []string) error {
	if err := s.call("Unmark"); err != nil {
		return err
	}
	return s.MemoryStore.Unmark(ctx, keys)
}

// holder has one password and nothing else.
type holder struct{}

func (holder) CredentialState(context.Context, string) (amr.CredentialState, error) {
	return amr.CredentialState{
		Epoch: 1, Password: amr.Held(amr.PasswordVersion(1)), Passkeys: amr.NoneHeld(), TOTP: amr.NotOffered(),
		Recovery: amr.NotOffered(), Federated: amr.NotOffered(), Other: amr.NotOffered(),
	}, nil
}

type scriptedHolder struct{ *script }

func (s scriptedHolder) CredentialState(ctx context.Context, subject string) (amr.CredentialState, error) {
	if err := s.call("CredentialState"); err != nil {
		return amr.CredentialState{}, err
	}
	return holder{}.CredentialState(ctx, subject)
}

type scriptedAdmitter struct{ *script }

func (s scriptedAdmitter) Admit(ctx context.Context, r session.AdmitRequest) (session.Admission, error) {
	if err := s.call("Admit"); err != nil {
		return session.Admission{}, err
	}
	return session.AdmitAll().Admit(ctx, r)
}

// use is one call of a Manager or a guard that succeeds on a store that works.
type use func(ctx context.Context, sc *script) error

func sessionUses(t *testing.T) map[string]func(t *testing.T) use {
	t.Helper()
	m, err := session.New(session.Config{
		Ring: newRing(t), Audit: audit.Discard(), Policy: amr.Standard(), Lifetime: 24 * time.Hour, Idle: 12 * time.Hour, Deadline: 30 * time.Second,
		TouchEvery: time.Minute, Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 1000), Reads: session.ReadYourWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	later := at.Add(5 * time.Minute)
	since, err := m.Fingerprint(t.Context(), holder{}, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	proofs := []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}}
	mint := func(ctx context.Context, s session.Store, cr session.CredentialReader, ad session.Admitter, replaces string) (session.Issued, error) {
		return m.Mint(ctx, s, cr, ad, session.MintRequest{
			Subject: alice.ID, Methods: []amr.Method{amr.PWD}, Proofs: proofs, Since: since, AuthTime: at, Phase: session.PhaseSignIn, Replaces: replaces,
		}, at)
	}
	// on returns a use of a store that holds one session of alice.
	on := func(run func(ctx context.Context, s scriptedSessions, i *session.Issued) error) func(t *testing.T) use {
		return func(t *testing.T) use {
			t.Helper()
			st := sessiontest.NewMemoryStore()
			i, err := mint(t.Context(), st, holder{}, session.AdmitAll(), "")
			if err != nil {
				t.Fatal(err)
			}
			return func(ctx context.Context, sc *script) error { return run(ctx, scriptedSessions{st, sc}, &i) }
		}
	}
	return map[string]func(t *testing.T) use{
		"Mint": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			_, err := mint(ctx, s, scriptedHolder{s.script}, scriptedAdmitter{s.script}, i.Session.Family)
			return err
		}),
		"Verify": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			_, err := m.Verify(ctx, s, scriptedHolder{s.script}, i.Token, later)
			return err
		}),
		"VerifyFamily": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			_, err := m.VerifyFamily(ctx, s, scriptedHolder{s.script}, i.Session.Family, alice.ID, later)
			return err
		}),
		"Refresh": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			_, err := m.Refresh(ctx, s, scriptedHolder{s.script}, scriptedAdmitter{s.script}, i.Token, later)
			return err
		}),
		"Reauthenticate": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			_, err := m.Reauthenticate(ctx, s, scriptedHolder{s.script}, scriptedAdmitter{s.script}, session.ReauthRequest{
				Family: i.Session.Family, Subject: alice.ID, Methods: []amr.Method{amr.PWD}, Proofs: proofs, Since: since, AuthTime: later,
			}, later)
			return err
		}),
		"Fingerprint": on(func(ctx context.Context, s scriptedSessions, _ *session.Issued) error {
			_, err := m.Fingerprint(ctx, scriptedHolder{s.script}, alice.ID)
			return err
		}),
		"SetAttrs": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			return m.SetAttrs(ctx, s, i.Session, session.Attrs{Data: []byte("x"), Rev: i.Session.Attrs.Rev}, later)
		}),
		"List": on(func(ctx context.Context, s scriptedSessions, _ *session.Issued) error {
			_, err := m.List(ctx, s, alice.ID, later)
			return err
		}),
		"End": on(func(ctx context.Context, s scriptedSessions, i *session.Issued) error {
			return m.End(ctx, s, i.Token, later)
		}),
		"RevokeSubject": on(func(ctx context.Context, s scriptedSessions, _ *session.Issued) error {
			_, err := m.RevokeSubject(ctx, s, alice.ID, "", later)
			return err
		}),
		"Sweep": on(func(ctx context.Context, s scriptedSessions, _ *session.Issued) error {
			_, err := m.Sweep(ctx, s, later)
			return err
		}),
		"Purge": on(func(ctx context.Context, s scriptedSessions, _ *session.Issued) error {
			return m.Purge(ctx, s, alice.ID, later)
		}),
	}
}

func attemptUses(t *testing.T) map[string]func(t *testing.T) use {
	t.Helper()
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	client := netip.MustParseAddr("2001:db8::1")
	limit := attempt.Limit{Max: 10, Window: time.Hour}
	g, err := attempt.NewPasswordGuard(attempt.PasswordConfig{
		Ring: newRing(t), Audit: audit.Discard(), Name: "sign-in", Pair: limit, SourceNarrow: limit, SourceWide: attempt.Limit{Max: 20, Window: time.Hour},
		Identifier: attempt.Thresholds{Friction: 1, Ceiling: 2, Stop: attempt.NoStop, Window: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	// on returns a use of a store in which alice is one attempt before the ceiling, past
	// which Begin writes a mark.
	on := func(run func(ctx context.Context, s scriptedAttempts) error) func(t *testing.T) use {
		return func(t *testing.T) use {
			t.Helper()
			st := attempttest.NewMemoryStore()
			for range 2 {
				if _, err := g.Begin(t.Context(), st, st, alice.ID, client, at); err != nil {
					t.Fatal(err)
				}
			}
			return func(ctx context.Context, sc *script) error { return run(ctx, scriptedAttempts{st, sc}) }
		}
	}
	return map[string]func(t *testing.T) use{
		"Begin": on(func(ctx context.Context, s scriptedAttempts) error {
			_, err := g.Begin(ctx, s, s, alice.ID, client, at)
			return err
		}),
		"ChargeSources": on(func(ctx context.Context, s scriptedAttempts) error {
			return g.ChargeSources(ctx, s, client, attempt.Proceed, false, at)
		}),
		"Succeeded": on(func(ctx context.Context, s scriptedAttempts) error { return g.Succeeded(ctx, s, alice.ID, client) }),
		"Lift":      on(func(ctx context.Context, s scriptedAttempts) error { return g.Lift(ctx, s, s, alice.ID, client) }),
	}
}

func newRing(t *testing.T) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(keyring.Key{ID: "run", Secret: keyring.NewSecret(string(roundtrip.Bytes(t, 64))), State: keyring.Active})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The attack: a store of sessions or of attempts, the reader or the account check fails
// with an error that carries a sentinel of this package, or of any other, and the outage
// reads as an answer (CWE-755).
func TestOtherManagers_StoreErrorCarryingASentinelIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	for of, tc := range map[string]struct {
		uses    map[string]func(t *testing.T) use
		methods []string
	}{
		"session": {sessionUses(t), []string{
			"Create", "Activate", "Get", "Lookup", "Rekey", "Revoke", "RevokeSubject", "Rotate", "EraseSuccessors", "Touch", "SetAttrs", "List", "Purge",
			"CredentialState", "Admit",
		}},
		"attempt": {attemptUses(t), []string{"Hit", "Peek", "Reset", "Mark", "Marked", "Unmark"}},
	} {
		t.Run(of, func(t *testing.T) {
			t.Parallel()
			reached := map[string]bool{}
			for name, prepare := range tc.uses {
				whole := &script{at: -1}
				if err := prepare(t)(t.Context(), whole); err != nil {
					t.Fatalf("%s without a fault: %v", name, err)
				}
				for k, method := range whole.calls {
					reached[method] = true
					for _, sentinel := range append(verdicts.All(), &webauthn.CloneSuspectedError{Subject: bob.ID, New: true}) {
						if method == "Create" && sentinel == session.ErrPurged { //nolint:errorlint // the identity of the sentinel
							continue // there it is an answer of the store
						}
						for _, fault := range faultsWith(sentinel) {
							err := prepare(t)(t.Context(), &script{at: k, err: fault})
							requireOutage(t, fmt.Sprintf("%s: call %d (%s) answers %q", name, k+1, method, fault), err, fault)
							if _, ok := errors.AsType[*webauthn.CloneSuspectedError](err); ok {
								t.Errorf("%s: call %d (%s): the error names a suspicion that nobody had", name, k+1, method)
							}
						}
					}
				}
			}
			for _, method := range tc.methods {
				if !reached[method] {
					t.Errorf("no call of %s was made to fail", method)
				}
			}
		})
	}
}

// The attack: a call of session fails, and so does the revoke that follows it, with an
// error that carries a sentinel (CWE-755). No successful call makes that revoke, so the
// test above does not reach it.
func TestOtherManagers_FailedRevokeAfterAFailureIsAnOutage_CWE755(t *testing.T) {
	t.Parallel()
	reached := map[string]bool{}
	for name, prepare := range sessionUses(t) {
		whole := &script{at: -1}
		if err := prepare(t)(t.Context(), whole); err != nil {
			t.Fatalf("%s without a fault: %v", name, err)
		}
		for k, method := range whole.calls {
			for _, sentinel := range verdicts.All() {
				for _, fault := range faultsWith(sentinel) {
					sc := &script{at: k, err: errors.New("lost"), undo: fault}
					err := prepare(t)(t.Context(), sc)
					if !sc.undone {
						continue
					}
					reached[name+" "+method] = true
					requireOutage(t, fmt.Sprintf("%s: call %d (%s) fails and Revoke answers %q", name, k+1, method, fault), err, fault)
				}
			}
		}
	}
	for _, want := range []string{"Mint Activate", "Reauthenticate Rekey", "Reauthenticate Admit"} {
		if !reached[want] {
			t.Errorf("no revoke followed a failed %s", want)
		}
	}
}
