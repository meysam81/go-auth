package webauthn

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/meysam81/go-auth/storage"
)

// counterHookStore is a credential store with the optional atomic update. It
// runs a hook once before a compare-and-set reaches the inner store, counts the
// calls, and can be told to lose or to fail every one of them.
type counterHookStore struct {
	*updateHookStore

	inner *storage.InMemoryCredentialStore

	mu        sync.Mutex
	hook      func()
	calls     int
	alwaysOut bool
	errSwap   error
}

var _ storage.WebAuthnCounterStore = (*counterHookStore)(nil)

func newCounterHookStore() *counterHookStore {
	inner := storage.NewInMemoryCredentialStore()

	return &counterHookStore{updateHookStore: &updateHookStore{CredentialStore: inner}, inner: inner}
}

func (s *counterHookStore) CompareAndSwapWebAuthnCounter(ctx context.Context, record *storage.WebAuthnCredential, expected uint32) (bool, error) {
	s.mu.Lock()
	hook, lose, errSwap := s.hook, s.alwaysOut, s.errSwap
	s.hook = nil
	s.calls++
	s.mu.Unlock()

	if hook != nil {
		hook()
	}

	if errSwap != nil {
		return false, errSwap
	}

	if lose {
		return false, nil
	}

	return s.inner.WebAuthnCounters().CompareAndSwapWebAuthnCounter(ctx, record, expected)
}

// forbidUpdate fails the test if the unconditional write is used at all.
func (s *counterHookStore) forbidUpdate(t *testing.T) {
	t.Helper()

	s.beforeNextUpdate(func() error {
		t.Error("the unconditional write was used over a store that offers the atomic one")

		return nil
	})
}

// readHookStore runs a hook before every credential read once armed; a hook
// error is returned as the read's error.
type readHookStore struct {
	storage.CredentialStore

	hook func(read int) error
	n    int
}

func (s *readHookStore) GetWebAuthnCredentials(ctx context.Context, userID string) ([]*storage.WebAuthnCredential, error) {
	if s.hook != nil {
		s.n++
		if err := s.hook(s.n); err != nil {
			return nil, err
		}
	}

	return s.CredentialStore.GetWebAuthnCredentials(ctx, userID)
}

// callersOn reports how many callers hold or wait for a key.
func (l *keyedLock) callersOn(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	if entry, ok := l.entries[key]; ok {
		return entry.refs
	}

	return 0
}

func (l *keyedLock) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.entries)
}

// waitForCallers returns once n callers hold or wait for the credential. It
// observes the condition itself, so it is right on a machine of any speed, and
// reports an overlap that never happened as an error.
func waitForCallers(a *Authenticator, id []byte, n int) error {
	return eventually(fmt.Sprintf("never saw %d assertions on the credential at once", n), func() bool {
		return a.counterLocks.callersOn(string(id)) == n
	})
}

// eventually returns once the condition holds, or an error after raceDeadline.
func eventually(failure string, condition func() bool) error {
	deadline := time.Now().Add(raceDeadline)
	for !condition() {
		if time.Now().After(deadline) {
			return errors.New(failure)
		}
		runtime.Gosched()
	}

	return nil
}

func assertNoLocksHeld(t *testing.T, a *Authenticator) {
	t.Helper()

	if n := a.counterLocks.size(); n != 0 {
		t.Fatalf("%d lock entries remain with no assertion in flight; the lock leaks", n)
	}
}

// TestWebAuthn_CloneInAnotherProcessIsRefusedByTheOptionalStore finishes a
// clone's whole sign-in, in another Authenticator over the same store, between
// the genuine assertion's check and its write.
func TestWebAuthn_CloneInAnotherProcessIsRefusedByTheOptionalStore(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		competing uint32
		presented uint32
		want      error
	}{
		{name: "same counter", competing: 6, presented: 6, want: ErrCredentialCloned},
		{name: "counter below the competing one", competing: 7, presented: 6, want: ErrCredentialCloned},
		// A genuine second sign-in answered by another process: refusing it would
		// report a clone that does not exist.
		{name: "counter past the competing one", competing: 6, presented: 7, want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := newCounterHookStore()
			first := newHarness(t, harnessOpts{creds: store})
			second := first.sibling(t)
			first.addUser(t, "alice")
			sa := first.enroll(t, "alice")

			if err := first.present(context.Background(), first.signLogin(t, sa, "alice", 5)); err != nil {
				t.Fatalf("honest sign-in: %v", err)
			}

			login := first.signLogin(t, sa, "alice", tc.presented)
			competing := second.signLogin(t, sa, "alice", tc.competing)

			store.forbidUpdate(t)

			errCompeting := errors.New("the competing assertion never ran")
			store.hook = func() { errCompeting = second.present(context.Background(), competing) }

			err := first.present(context.Background(), login)

			if errCompeting != nil {
				t.Fatalf("competing sign-in: %v", errCompeting)
			}

			if !errors.Is(err, tc.want) {
				t.Fatalf("counter %d after a competing %d: err = %v, want %v", tc.presented, tc.competing, err, tc.want)
			}

			if got, want := storedSignCount(t, first, "alice", sa.credID), max(tc.presented, tc.competing); got != want {
				t.Fatalf("stored sign count = %d, want %d", got, want)
			}

			assertNoLocksHeld(t, first.auth)
			assertNoLocksHeld(t, second.auth)
		})
	}
}

// TestWebAuthn_CounterThatNeverSettlesFailsClosed models a store whose reads lag
// behind its writes: every attempt loses, and no attempt may fall back to the
// unconditional write or go on for ever.
func TestWebAuthn_CounterThatNeverSettlesFailsClosed(t *testing.T) {
	t.Parallel()

	store := newCounterHookStore()
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	store.alwaysOut = true
	store.forbidUpdate(t)

	err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1))
	if !errors.Is(err, ErrSignCountNotPersisted) || !errors.Is(err, errCounterContended) {
		t.Fatalf("err = %v, want ErrSignCountNotPersisted caused by errCounterContended", err)
	}

	if errors.Is(err, ErrAuthenticationFailed) {
		t.Errorf("a storage fault was reported as an authentication failure: %v", err)
	}

	// Written out, not taken from the constant: a raised bound has to be raised
	// here too. Each attempt is two store round trips an authenticated client can
	// make the relying party pay for.
	const wantAttempts = 8
	if store.calls != wantAttempts {
		t.Errorf("attempts = %d, want %d", store.calls, wantAttempts)
	}

	assertNoLocksHeld(t, h.auth)
}

// TestWebAuthn_SecondAssertionWaitsForTheFirstToBeWritten holds one assertion
// inside its write until a clone is provably waiting for the same credential.
func TestWebAuthn_SecondAssertionWaitsForTheFirstToBeWritten(t *testing.T) {
	t.Parallel()

	store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	genuine := h.signLogin(t, sa, "alice", 1)
	clone := h.signLogin(t, sa, "alice", 1)
	cloneResult := make(chan error, 1)

	store.beforeNextUpdate(func() error {
		go func() { cloneResult <- h.present(context.Background(), clone) }()

		return waitForCallers(h.auth, sa.credID, 2)
	})

	if err := h.present(context.Background(), genuine); err != nil {
		t.Fatalf("the genuine sign-in was refused: %v", err)
	}

	if err := <-cloneResult; !errors.Is(err, ErrCredentialCloned) {
		t.Fatalf("the clone that waited: err = %v, want ErrCredentialCloned", err)
	}

	assertNoLocksHeld(t, h.auth)
}

// TestWebAuthn_CanceledWaiterLeavesTheCredentialUsable cancels an assertion that
// is provably waiting for another one of the same credential.
func TestWebAuthn_CanceledWaiterLeavesTheCredentialUsable(t *testing.T) {
	t.Parallel()

	store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	holder := h.signLogin(t, sa, "alice", 1)
	waiter := h.signLogin(t, sa, "alice", 2)

	var errWaiter error

	store.beforeNextUpdate(func() error {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		result := make(chan error, 1)
		go func() { result <- h.present(ctx, waiter) }()

		if err := waitForCallers(h.auth, sa.credID, 2); err != nil {
			return err
		}
		cancel()

		// The holder is still inside its write here, so the waiter can only have
		// come back because of the cancellation.
		select {
		case errWaiter = <-result:
			return nil
		case <-time.After(raceDeadline):
			return errors.New("the canceled assertion kept waiting")
		}
	})

	if err := h.present(context.Background(), holder); err != nil {
		t.Fatalf("the holder was disturbed by the waiter's cancellation: %v", err)
	}

	if !errors.Is(errWaiter, context.Canceled) {
		t.Fatalf("canceled waiter: err = %v, want context.Canceled", errWaiter)
	}

	if errors.Is(errWaiter, ErrAuthenticationFailed) {
		t.Errorf("a cancellation was reported as an authentication failure: %v", errWaiter)
	}

	if got := storedSignCount(t, h, "alice", sa.credID); got != 1 {
		t.Fatalf("stored sign count = %d after a canceled assertion, want 1", got)
	}

	assertNoLocksHeld(t, h.auth)

	if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 3)); err != nil {
		t.Fatalf("sign-in after a canceled waiter: %v", err)
	}
}

// TestWebAuthn_FailureUnderTheLockLeavesTheCredentialUsable fails an assertion at
// each step between taking the lock and finishing the write, then signs in again.
func TestWebAuthn_FailureUnderTheLockLeavesTheCredentialUsable(t *testing.T) {
	t.Parallel()

	errBackend := errors.New("credential store unavailable")

	t.Run("second read fails", func(t *testing.T) {
		t.Parallel()

		store := &readHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
		h := newHarness(t, harnessOpts{creds: store})
		h.addUser(t, "alice")
		sa := h.enroll(t, "alice")
		login, retry := h.signLogin(t, sa, "alice", 1), h.signLogin(t, sa, "alice", 1)

		store.hook = func(read int) error {
			if read == 2 {
				return errBackend
			}

			return nil
		}

		err := h.present(context.Background(), login)
		if !errors.Is(err, ErrSignCountNotPersisted) || !errors.Is(err, errBackend) {
			t.Fatalf("err = %v, want ErrSignCountNotPersisted wrapping the store's error", err)
		}

		if errors.Is(err, ErrAuthenticationFailed) {
			t.Errorf("a storage fault was reported as an authentication failure: %v", err)
		}

		assertNoLocksHeld(t, h.auth)

		if err := h.present(context.Background(), retry); err != nil {
			t.Fatalf("sign-in after the store recovered: %v", err)
		}
	})

	t.Run("unconditional write fails", func(t *testing.T) {
		t.Parallel()

		store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
		h := newHarness(t, harnessOpts{creds: store})
		h.addUser(t, "alice")
		sa := h.enroll(t, "alice")

		store.beforeNextUpdate(func() error { return errBackend })

		if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1)); !errors.Is(err, ErrSignCountNotPersisted) || !errors.Is(err, errBackend) {
			t.Fatalf("err = %v, want ErrSignCountNotPersisted wrapping the store's error", err)
		}

		assertNoLocksHeld(t, h.auth)

		if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1)); err != nil {
			t.Fatalf("sign-in after the store recovered: %v", err)
		}
	})

	t.Run("atomic write fails", func(t *testing.T) {
		t.Parallel()

		store := newCounterHookStore()
		h := newHarness(t, harnessOpts{creds: store})
		h.addUser(t, "alice")
		sa := h.enroll(t, "alice")

		store.errSwap = errBackend

		if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1)); !errors.Is(err, ErrSignCountNotPersisted) || !errors.Is(err, errBackend) {
			t.Fatalf("err = %v, want ErrSignCountNotPersisted wrapping the store's error", err)
		}

		if store.calls != 1 {
			t.Errorf("a failed store was asked %d times, want 1", store.calls)
		}

		assertNoLocksHeld(t, h.auth)

		store.errSwap = nil

		if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1)); err != nil {
			t.Fatalf("sign-in after the store recovered: %v", err)
		}
	})

	t.Run("store panics", func(t *testing.T) {
		t.Parallel()

		store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
		h := newHarness(t, harnessOpts{creds: store})
		h.addUser(t, "alice")
		sa := h.enroll(t, "alice")
		login := h.signLogin(t, sa, "alice", 1)

		store.beforeNextUpdate(func() error { panic("store") })

		if panicked, _ := didPanic(func() {
			if err := h.present(context.Background(), login); err != nil {
				t.Errorf("present returned %v instead of letting the panic through", err)
			}
		}); !panicked {
			t.Fatal("the store's panic was swallowed")
		}

		assertNoLocksHeld(t, h.auth)
	})
}

// TestWebAuthn_CredentialDeletedDuringTheCeremonyIsRefused deletes the
// credential after the signature was verified and before the counter is judged.
func TestWebAuthn_CredentialDeletedDuringTheCeremonyIsRefused(t *testing.T) {
	t.Parallel()

	inner := storage.NewInMemoryCredentialStore()
	store := &readHookStore{CredentialStore: inner}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")
	login := h.signLogin(t, sa, "alice", 1)

	store.hook = func(read int) error {
		if read == 2 {
			return inner.DeleteWebAuthnCredential(context.Background(), sa.credID)
		}

		return nil
	}

	err := h.present(context.Background(), login)
	if !errors.Is(err, ErrAuthenticationFailed) || errors.Is(err, ErrCredentialCloned) || errors.Is(err, ErrSignCountNotPersisted) {
		t.Fatalf("err = %v, want ErrAuthenticationFailed, with no clone report and no storage fault", err)
	}
}

// liveRecordStore hands out pointers to its own records, as a map-backed store
// does, and leaves UserID empty on them.
type liveRecordStore struct {
	storage.CredentialStore

	records  []*storage.WebAuthnCredential
	swapUser string
}

func (s *liveRecordStore) StoreWebAuthnCredential(_ context.Context, _ string, record *storage.WebAuthnCredential) error {
	kept := *record
	kept.UserID = ""
	s.records = append(s.records, &kept)

	return nil
}

func (s *liveRecordStore) GetWebAuthnCredentials(context.Context, string) ([]*storage.WebAuthnCredential, error) {
	return s.records, nil
}

func (s *liveRecordStore) CompareAndSwapWebAuthnCounter(_ context.Context, record *storage.WebAuthnCredential, expected uint32) (bool, error) {
	s.swapUser = record.UserID

	kept := findStoredCredential(s.records, record.ID)
	if kept == nil || kept.SignCount != expected {
		return false, nil
	}

	kept.SignCount = record.SignCount
	kept.Metadata = record.Metadata

	return true, nil
}

// TestWebAuthn_StoreThatHandsOutItsLiveRecordsIsNotReportedAsCloned signs in over
// a store whose reads alias its state. Writing the new counter into such a record
// before the compare-and-set makes the store see a counter that already moved,
// and an honest sign-in comes back as a clone.
func TestWebAuthn_StoreThatHandsOutItsLiveRecordsIsNotReportedAsCloned(t *testing.T) {
	t.Parallel()

	store := &liveRecordStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	for counter := uint32(1); counter <= 2; counter++ {
		if err := h.present(context.Background(), h.signLogin(t, sa, "alice", counter)); err != nil {
			t.Fatalf("honest sign-in at counter %d: %v", counter, err)
		}

		if got := storedSignCount(t, h, "alice", sa.credID); got != counter {
			t.Fatalf("stored sign count = %d, want %d", got, counter)
		}
	}

	if store.swapUser != "alice" {
		t.Errorf("the record passed to the swap names user %q, want the credential's owner even when the store leaves it empty", store.swapUser)
	}

	if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 2)); !errors.Is(err, ErrCredentialCloned) {
		t.Fatalf("repeated counter: err = %v, want ErrCredentialCloned", err)
	}
}

// TestWebAuthn_RefusedWriteLeavesALiveRecordUntouched checks the metadata too:
// the backup flags travel in a map, which a shallow copy would still share.
func TestWebAuthn_RefusedWriteLeavesALiveRecordUntouched(t *testing.T) {
	t.Parallel()

	live := &liveRecordStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	store := &failingUpdateStore{CredentialStore: live}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")

	delete(live.records[0].Metadata, metaKeyBackupState)

	if err := h.present(context.Background(), h.signLogin(t, sa, "alice", 1)); !errors.Is(err, ErrSignCountNotPersisted) {
		t.Fatalf("err = %v, want ErrSignCountNotPersisted", err)
	}

	if got := live.records[0].SignCount; got != 0 {
		t.Errorf("sign count of the stored record = %d after a refused write, want 0", got)
	}

	if _, ok := live.records[0].Metadata[metaKeyBackupState]; ok {
		t.Error("the stored record's metadata changed although the write was refused")
	}
}

// failingUpdateStore embeds the CredentialStore interface, so it also hides the
// optional interface of whatever it wraps.
type failingUpdateStore struct{ storage.CredentialStore }

func (*failingUpdateStore) UpdateWebAuthnCredential(context.Context, *storage.WebAuthnCredential) error {
	return errors.New("credential store unavailable")
}

// forwardingStore is the same kind of wrapper with the optional interface passed
// on, as the doc comment of storage.WebAuthnCounterStore tells one to.
type forwardingStore struct {
	storage.CredentialStore
	storage.WebAuthnCounterStore
}

// TestWebAuthn_AssertionsOfOtherCredentialsDoNotWait completes one user's
// sign-in while another user's is held inside its write.
func TestWebAuthn_AssertionsOfOtherCredentialsDoNotWait(t *testing.T) {
	t.Parallel()

	store := &updateHookStore{CredentialStore: storage.NewInMemoryCredentialStore()}
	h := newHarness(t, harnessOpts{creds: store})
	h.addUser(t, "alice")
	h.addUser(t, "bob")
	alice, bob := h.enroll(t, "alice"), h.enroll(t, "bob")
	aliceLogin, bobLogin := h.signLogin(t, alice, "alice", 1), h.signLogin(t, bob, "bob", 1)

	store.beforeNextUpdate(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), raceDeadline)
		defer cancel()

		return h.present(ctx, bobLogin)
	})

	if err := h.present(context.Background(), aliceLogin); err != nil {
		t.Fatalf("a sign-in with another credential could not finish: %v", err)
	}
}

// TestWebAuthn_UncontendedSignInIgnoresACanceledContext pins what callers already
// rely on: whether a done context stops a sign-in is the store's decision, and
// the lock adds a refusal only to an assertion that has to wait.
func TestWebAuthn_UncontendedSignInIgnoresACanceledContext(t *testing.T) {
	t.Parallel()

	h := newHarness(t, harnessOpts{})
	h.addUser(t, "alice")
	sa := h.enroll(t, "alice")
	login := h.signLogin(t, sa, "alice", 1)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := h.present(ctx, login); err != nil {
		t.Fatalf("a free lock refused a canceled context the store accepts: %v", err)
	}
}

// TestWebAuthn_CounterStoreIsUsedOnlyWhenTheStoreItselfOffersIt asserts that a
// type wrapping the in-memory store keeps its own UpdateWebAuthnCredential in the
// path: picking up the inner store's atomic write would bypass the override.
func TestWebAuthn_CounterStoreIsUsedOnlyWhenTheStoreItselfOffersIt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		store storage.CredentialStore
		want  bool
	}{
		{name: "in-memory store", store: storage.NewInMemoryCredentialStore(), want: true},
		{name: "store implementing the interface", store: newCounterHookStore(), want: true},
		{name: "wrapper of the in-memory store", store: &brokenCounterStore{InMemoryCredentialStore: storage.NewInMemoryCredentialStore()}, want: false},
		{name: "store without the interface", store: &updateHookStore{}, want: false},
		{name: "wrapper of the CredentialStore interface", store: &failingUpdateStore{CredentialStore: newCounterHookStore()}, want: false},
		{name: "wrapper that forwards it", store: &forwardingStore{
			CredentialStore:      storage.NewInMemoryCredentialStore(),
			WebAuthnCounterStore: storage.NewInMemoryCredentialStore().WebAuthnCounters(),
		}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := resolveCounterStore(tc.store) != nil; got != tc.want {
				t.Fatalf("atomic counter update found = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestKeyedLock_ExcludesPerKeyAndForgetsEveryKey runs many callers over a few
// keys, some of them canceled. The counters are plain ints, so the race detector
// reports any two holders of one key.
func TestKeyedLock_ExcludesPerKeyAndForgetsEveryKey(t *testing.T) {
	t.Parallel()

	const (
		lanes   = 4
		callers = 64
		rounds  = 50
	)

	lock := newKeyedLock()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	contexts := []context.Context{canceled, context.Background(), context.Background(), context.Background()}

	var (
		wg     sync.WaitGroup
		counts [lanes]int
		wins   [callers][lanes]int
	)

	for caller := range callers {
		wg.Go(func() {
			ctx := contexts[caller%len(contexts)]

			for round := range rounds {
				k := (caller + round) % lanes

				release, err := lock.acquire(ctx, string(rune('a'+k)))
				if err != nil {
					continue
				}
				counts[k]++
				wins[caller][k]++
				release()
			}
		})
	}
	wg.Wait()

	for k := range lanes {
		want := 0
		for caller := range callers {
			want += wins[caller][k]
		}
		if counts[k] != want {
			t.Errorf("lane %d: %d increments survived of %d", k, counts[k], want)
		}
	}

	if n := lock.size(); n != 0 {
		t.Fatalf("%d entries remain after every caller finished", n)
	}
}
