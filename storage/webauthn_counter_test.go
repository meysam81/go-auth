package storage_test

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/meysam81/go-auth/storage"
)

// TestInMemoryCredentialStore_WebAuthnCounters applies the WebAuthnCounterStore
// contract to the in-memory store.
func TestInMemoryCredentialStore_WebAuthnCounters(t *testing.T) {
	t.Parallel()

	conformWebAuthnCounterStore(t, func() (storage.CredentialStore, storage.WebAuthnCounterStore) {
		store := storage.NewInMemoryCredentialStore()

		counters := store.WebAuthnCounters()

		return store, counters
	})
}

// conformWebAuthnCounterStore is the contract of storage.WebAuthnCounterStore,
// written against the interfaces only. newStore returns two views of one store.
func conformWebAuthnCounterStore(t *testing.T, newStore func() (storage.CredentialStore, storage.WebAuthnCounterStore)) {
	t.Helper()

	ctx := context.Background()
	id := []byte{0xa1, 0xb2}

	seed := func(t *testing.T) (storage.CredentialStore, storage.WebAuthnCounterStore) {
		t.Helper()

		store, counters := newStore()
		if err := store.StoreWebAuthnCredential(ctx, "u1", &storage.WebAuthnCredential{
			ID: id, PublicKey: []byte("pk"), SignCount: 5, Metadata: map[string]any{"label": "laptop"},
		}); err != nil {
			t.Fatalf("StoreWebAuthnCredential: %v", err)
		}

		return store, counters
	}

	read := func(t *testing.T, store storage.CredentialStore) *storage.WebAuthnCredential {
		t.Helper()

		records, err := store.GetWebAuthnCredentials(ctx, "u1")
		if err != nil || len(records) != 1 {
			t.Fatalf("GetWebAuthnCredentials = %+v, %v, want one record", records, err)
		}

		return records[0]
	}

	t.Run("the whole record is written while the counter still holds", func(t *testing.T) {
		t.Parallel()
		store, counters := seed(t)

		record := read(t, store)
		created := record.CreatedAt
		record.SignCount = 6
		record.Metadata["label"] = "phone"

		swapped, err := counters.CompareAndSwapWebAuthnCounter(ctx, record, 5)
		if err != nil || !swapped {
			t.Fatalf("swap = %t, %v, want true, nil", swapped, err)
		}

		got := read(t, store)
		if got.SignCount != 6 || got.Metadata["label"] != "phone" || !bytes.Equal(got.PublicKey, []byte("pk")) {
			t.Fatalf("stored record = %+v, want the one written", got)
		}
		if got.UserID != "u1" || !got.CreatedAt.Equal(created) {
			t.Fatalf("owner or creation time changed: %+v", got)
		}
	})

	refused := []struct {
		name     string
		record   *storage.WebAuthnCredential
		expected uint32
	}{
		{name: "a counter that moved up", record: &storage.WebAuthnCredential{ID: id, UserID: "u1", SignCount: 6}, expected: 4},
		{name: "a counter that moved down", record: &storage.WebAuthnCredential{ID: id, UserID: "u1", SignCount: 9}, expected: 8},
		{name: "another user's credential", record: &storage.WebAuthnCredential{ID: id, UserID: "u2", SignCount: 6}, expected: 5},
		{name: "an unknown credential", record: &storage.WebAuthnCredential{ID: []byte{0x99}, UserID: "u1", SignCount: 6}, expected: 5},
	}
	for _, tc := range refused {
		t.Run(tc.name+" changes nothing", func(t *testing.T) {
			t.Parallel()
			store, counters := seed(t)

			swapped, err := counters.CompareAndSwapWebAuthnCounter(ctx, tc.record, tc.expected)
			if err != nil || swapped {
				t.Fatalf("swap = %t, %v, want false, nil", swapped, err)
			}
			if got := read(t, store); got.SignCount != 5 || !bytes.Equal(got.PublicKey, []byte("pk")) {
				t.Fatalf("a refused swap changed the record: %+v", got)
			}
		})
	}

	t.Run("one of many concurrent swaps from the same counter wins", func(t *testing.T) {
		t.Parallel()
		_, counters := seed(t)

		const callers = 32

		var wg sync.WaitGroup

		start := make(chan struct{})
		wins := make(chan bool, callers)
		for range callers {
			wg.Go(func() {
				<-start

				swapped, err := counters.CompareAndSwapWebAuthnCounter(ctx, &storage.WebAuthnCredential{ID: id, UserID: "u1", SignCount: 6}, 5)
				if err != nil {
					t.Errorf("swap: %v", err)
				}
				wins <- swapped
			})
		}
		close(start)
		wg.Wait()
		close(wins)

		won := 0
		for swapped := range wins {
			if swapped {
				won++
			}
		}
		if won != 1 {
			t.Fatalf("%d of %d concurrent swaps from one counter succeeded, want 1", won, callers)
		}
	})
}
