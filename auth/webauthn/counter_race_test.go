// Forced-interleaving suite for the signature counter.
//
// Every overlap here is made by a barrier or a hook inside the credential store,
// never by a sleep or by the scheduler: the competing assertion has provably
// arrived, or has provably finished, before the one under test moves on. A
// barrier nobody reaches fails the test after raceDeadline.
//
// The doubles embed the storage.CredentialStore INTERFACE, so they offer
// exactly its methods and the library takes the path of a store that implements
// nothing optional.
package webauthn

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/meysam81/go-auth/storage"
)

// raceDeadline is how long a barrier waits for the overlap it exists to force.
// It is a failure limit, not a delay: no passing run waits for it.
const raceDeadline = 30 * time.Second

// readBarrierStore forces both halves of the race on the assertions that follow
// arm.
//
// It holds the first `parties` credential reads until all of them have been
// answered, so that every assertion starts from the same stored counter. It then
// holds the first write until the competing assertion is either waiting for the
// credential, which is what the lock makes it do, or has made its own second
// read, which means that it is being judged against the counter the held write is
// about to replace.
type readBarrierStore struct {
	storage.CredentialStore

	mu       sync.Mutex
	parties  int
	reads    int
	pending  int
	held     bool
	waiting  func() bool // reports whether an assertion waits for the credential
	released chan struct{}
}

func (s *readBarrierStore) arm(parties int, waiting func() bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.parties = parties
	s.pending = parties
	s.reads = 0
	s.held = true
	s.waiting = waiting
	s.released = make(chan struct{})
}

func (s *readBarrierStore) UpdateWebAuthnCredential(ctx context.Context, record *storage.WebAuthnCredential) error {
	s.mu.Lock()
	hold := s.held
	s.held = false
	s.mu.Unlock()

	if hold {
		if err := eventually("the competing assertion neither waited nor read again", func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()

			return s.reads == 2*s.parties || s.waiting()
		}); err != nil {
			return err
		}
	}

	return s.CredentialStore.UpdateWebAuthnCredential(ctx, record)
}

func (s *readBarrierStore) GetWebAuthnCredentials(ctx context.Context, userID string) ([]*storage.WebAuthnCredential, error) {
	records, err := s.CredentialStore.GetWebAuthnCredentials(ctx, userID)

	s.mu.Lock()
	s.reads++
	if s.pending == 0 {
		s.mu.Unlock()

		return records, err
	}

	s.pending--
	if s.pending == 0 {
		close(s.released)
	}
	released := s.released
	s.mu.Unlock()

	select {
	case <-released:
		return records, err
	case <-time.After(raceDeadline):
		return nil, errors.New("read barrier: the competing assertion never read the credential")
	}
}

// updateHookStore runs a hook once, inside UpdateWebAuthnCredential and before
// the write reaches the inner store.
type updateHookStore struct {
	storage.CredentialStore

	mu   sync.Mutex
	hook func() error
}

func (s *updateHookStore) beforeNextUpdate(hook func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.hook = hook
}

func (s *updateHookStore) UpdateWebAuthnCredential(ctx context.Context, record *storage.WebAuthnCredential) error {
	s.mu.Lock()
	hook := s.hook
	s.hook = nil
	s.mu.Unlock()

	if hook != nil {
		if err := hook(); err != nil {
			return err
		}
	}

	return s.CredentialStore.UpdateWebAuthnCredential(ctx, record)
}

// signedLogin is an assertion that has been signed and not yet presented.
type signedLogin struct {
	sessionID string
	response  *protocol.ParsedCredentialAssertionData
}

func (h *harness) signLogin(t *testing.T, sa *softAuthenticator, userID string, counter uint32) signedLogin {
	t.Helper()

	challenge, sessionID := h.beginLogin(t, userID)

	return signedLogin{
		sessionID: sessionID,
		response:  sa.assert(t, ceremony{challenge: challenge, counter: counter}),
	}
}

func (h *harness) present(ctx context.Context, login signedLogin) error {
	_, err := h.auth.FinishLogin(ctx, login.sessionID, login.response)

	return err
}

// sibling is a second Authenticator over the same three stores: what another
// process of the same deployment looks like from the library's point of view.
func (h *harness) sibling(t *testing.T) *harness {
	t.Helper()

	auth, err := NewAuthenticator(Config{
		RPDisplayName:   testRPName,
		RPID:            testRPID,
		RPOrigins:       []string{testRPOrigin},
		UserStore:       h.users,
		CredentialStore: h.creds,
		SessionStore:    h.states,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	return &harness{auth: auth, users: h.users, creds: h.creds, states: h.states}
}

// TestWebAuthn_CloneSigningAtTheSameMomentIsRefused races a clone against the
// genuine authenticator, both presenting the counter that follows the stored
// one, with both reads of the stored credential finished before either is judged,
// and with the first write held until the other assertion has caught up with it.
//
// WebAuthn Level 3 §6.1.1: whichever is processed second presents a counter that
// did not advance past the first, and is the clone signal.
func TestWebAuthn_CloneSigningAtTheSameMomentIsRefused(t *testing.T) {
	t.Parallel()

	const next = 6

	store := &readBarrierStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	if err := h.present(context.Background(), h.signLogin(t, sa, "alice", next-1)); err != nil {
		t.Fatalf("honest sign-in: %v", err)
	}

	logins := []signedLogin{
		h.signLogin(t, sa, "alice", next),
		h.signLogin(t, sa, "alice", next),
	}

	store.arm(len(logins), func() bool { return h.auth.counterLocks.callersOn(string(sa.credID)) == len(logins) })

	results := make(chan error, len(logins))
	for _, login := range logins {
		go func() { results <- h.present(context.Background(), login) }()
	}

	var accepted, cloned int
	for range logins {
		switch err := <-results; {
		case err == nil:
			accepted++
		case errors.Is(err, ErrCredentialCloned):
			cloned++
		default:
			t.Errorf("unexpected refusal: %v", err)
		}
	}

	if accepted != 1 || cloned != 1 {
		t.Fatalf("two assertions presenting the same counter at the same moment: %d accepted and %d refused "+
			"as a clone, want 1 and 1", accepted, cloned)
	}

	if got := storedSignCount(t, h, "alice", sa.credID); got != next {
		t.Fatalf("stored sign count = %d, want %d", got, next)
	}
}

// TestWebAuthn_CloneInAnotherProcessIsMissedWithoutTheOptionalStore pins a
// documented residual, not a wanted behavior.
//
// Two Authenticators share a store that offers only storage.CredentialStore. A
// lock inside one of them cannot see the other, and the store was given no way
// to refuse a write whose check has gone stale, so both assertions are accepted.
// storage.WebAuthnCounterStore is what closes this; the same interleaving over a
// store that implements it is
// TestWebAuthn_CloneInAnotherProcessIsRefusedByTheOptionalStore.
//
// A failure here means the residual is gone: turn the assertion around and drop
// the caveat from the doc comments of FinishLogin and storage.CredentialStore.
func TestWebAuthn_CloneInAnotherProcessIsMissedWithoutTheOptionalStore(t *testing.T) {
	t.Parallel()

	const next = 1

	store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	first := newHarness(t, harnessOpts{creds: store})
	second := first.sibling(t)
	first.addUser(t, "alice")
	sa := first.enroll(t, "alice")

	genuine := first.signLogin(t, sa, "alice", next)
	clone := second.signLogin(t, sa, "alice", next)

	var cloneErr error

	ran := false
	store.beforeNextUpdate(func() error {
		ran = true
		cloneErr = second.present(context.Background(), clone)

		return nil
	})

	if err := first.present(context.Background(), genuine); err != nil {
		t.Fatalf("the genuine sign-in was refused: %v", err)
	}

	if !ran {
		t.Fatal("the competing assertion never ran between the check and the write")
	}

	if cloneErr != nil {
		t.Fatalf("the clone was refused with %v over a store without the optional interface; "+
			"the documented residual no longer holds", cloneErr)
	}
}
