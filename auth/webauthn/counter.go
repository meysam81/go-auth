package webauthn

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/meysam81/go-auth/storage"
)

// maxCounterAttempts bounds how often one assertion re-reads a credential whose
// counter another process keeps moving.
//
// A lost compare-and-set normally means another assertion was accepted in
// between, so each retry is measured against a higher counter and ends on its
// own. The bound is for a store whose reads lag behind its writes (a replica):
// it would answer the same stale counter for ever.
const maxCounterAttempts = 8

// errCounterContended is the cause wrapped in ErrSignCountNotPersisted when
// every attempt lost its compare-and-set.
var errCounterContended = errors.New("the stored counter changed on every attempt")

// resolveCounterStore returns the store's atomic counter update, or nil when it
// offers none.
//
// The in-memory store is matched by its exact type and asked for its counter
// view. It has no compare-and-set method of its own, because a type that embeds
// it and overrides UpdateWebAuthnCredential would inherit that method and see
// its own override silently bypassed.
func resolveCounterStore(store storage.CredentialStore) storage.WebAuthnCounterStore {
	switch s := store.(type) {
	case storage.WebAuthnCounterStore:
		return s
	case *storage.InMemoryCredentialStore:
		return s.WebAuthnCounters()
	default:
		return nil
	}
}

// advanceCounter moves the stored counter of a verified credential to presented,
// or refuses the assertion.
//
// The credential is read again under the credential's lock: the record the
// ceremony verified against was read before the lock was held, and a concurrent
// assertion may have advanced the counter since.
func (a *Authenticator) advanceCounter(ctx context.Context, userID string, verified *webauthn.Credential, presented uint32) error {
	release, err := a.counterLocks.acquire(ctx, string(verified.ID))
	if err != nil {
		return fmt.Errorf("failed to wait for a concurrent assertion of the same credential: %w", err)
	}
	defer release()

	for range maxCounterAttempts {
		stored, err := a.credentialStore.GetWebAuthnCredentials(ctx, userID)
		if err != nil {
			// The assertion verified and its counter is not on record, which is what
			// a failed write means too: the same alert, not a rejected user.
			return fmt.Errorf("%w: failed to read the credential again: %w", ErrSignCountNotPersisted, err)
		}

		cred := findStoredCredential(stored, verified.ID)
		if cred == nil {
			// Deleted while the ceremony was being verified.
			return ErrAuthenticationFailed
		}

		if isSignCountRollback(cred.SignCount, presented) {
			return ErrCredentialCloned
		}

		// A copy: a store may hand out its own records, and writing the new
		// counter into one would make the store compare it with itself.
		updated := *cred
		updated.Metadata = maps.Clone(cred.Metadata)
		updated.SignCount = presented
		// The backup state of a passkey changes over its life (it becomes backed
		// up), so the record is refreshed while it is already being written.
		// Backup eligibility cannot change -- an assertion that disagreed with the
		// stored value was refused by ValidateLogin.
		setCredentialFlags(&updated, verified.Flags)

		written, err := a.writeCounter(ctx, userID, &updated, cred.SignCount)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSignCountNotPersisted, err)
		}

		if written {
			return nil
		}
	}

	return fmt.Errorf("%w: %w", ErrSignCountNotPersisted, errCounterContended)
}

// writeCounter persists cred. It reports false when the store found a counter
// other than expected and wrote nothing.
func (a *Authenticator) writeCounter(ctx context.Context, userID string, cred *storage.WebAuthnCredential, expected uint32) (bool, error) {
	if a.counterStore != nil {
		// WebAuthnCounterStore promises the owner, whether or not the store fills
		// it in when it reads.
		cred.UserID = userID

		return a.counterStore.CompareAndSwapWebAuthnCounter(ctx, cred, expected)
	}

	if err := a.credentialStore.UpdateWebAuthnCredential(ctx, cred); err != nil {
		return false, err
	}

	return true, nil
}

// keyedLock is a set of mutexes, one per key, whose waiters can give up when
// their context ends.
//
// An entry exists only while a caller holds its key or waits for it, so memory
// is bounded by the number of calls in flight and not by the number of keys ever
// seen.
type keyedLock struct {
	mu      sync.Mutex
	entries map[string]*lockEntry
}

type lockEntry struct {
	held chan struct{} // capacity 1; holding the lock is having sent
	refs int           // holder plus waiters, guarded by keyedLock.mu
}

func newKeyedLock() *keyedLock {
	return &keyedLock{entries: make(map[string]*lockEntry)}
}

// acquire takes the lock for key and returns the function that releases it,
// which must be called exactly once.
//
// A free lock is taken without looking at ctx: the context governs waiting, and
// there is none.
func (l *keyedLock) acquire(ctx context.Context, key string) (func(), error) {
	entry := l.ref(key)

	release := func() {
		<-entry.held
		l.unref(key, entry)
	}

	select {
	case entry.held <- struct{}{}:
		return release, nil
	default:
	}

	select {
	case entry.held <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		l.unref(key, entry)

		return nil, ctx.Err()
	}
}

func (l *keyedLock) ref(key string) *lockEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.entries[key]
	if !ok {
		entry = &lockEntry{held: make(chan struct{}, 1)}
		l.entries[key] = entry
	}
	entry.refs++

	return entry
}

func (l *keyedLock) unref(key string, entry *lockEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry.refs--
	if entry.refs == 0 {
		delete(l.entries, key)
	}
}
