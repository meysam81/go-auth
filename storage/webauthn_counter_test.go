package storage_test

import (
	"bytes"
	"context"
	"maps"
	"math"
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

// documentedCounterStore implements the swap from the doc comment of
// storage.WebAuthnCounterStore and from nothing else: it writes the two fields the
// comment says must be written, matches on the three the comment says must match,
// and keeps everything else as stored.
type documentedCounterStore struct {
	storage.CredentialStore

	mu  sync.Mutex
	row storage.WebAuthnCredential
}

func (s *documentedCounterStore) StoreWebAuthnCredential(_ context.Context, userID string, record *storage.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.row = *record
	s.row.UserID = userID

	return nil
}

func (s *documentedCounterStore) GetWebAuthnCredentials(_ context.Context, userID string) ([]*storage.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.row.UserID != userID {
		return []*storage.WebAuthnCredential{}, nil
	}

	row := s.row
	row.Metadata = maps.Clone(row.Metadata)

	return []*storage.WebAuthnCredential{&row}, nil
}

func (s *documentedCounterStore) CompareAndSwapWebAuthnCounter(_ context.Context, record *storage.WebAuthnCredential, expected uint32) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !bytes.Equal(s.row.ID, record.ID) || s.row.UserID != record.UserID || s.row.SignCount != expected {
		return false, nil
	}

	s.row.SignCount = record.SignCount
	s.row.Metadata = record.Metadata

	return true, nil
}

// TestWebAuthnCounterStore_TheDocumentedShapeConforms keeps the doc comment
// sufficient: an implementer who does what it says, and no more, passes.
func TestWebAuthnCounterStore_TheDocumentedShapeConforms(t *testing.T) {
	t.Parallel()

	conformWebAuthnCounterStore(t, func() (storage.CredentialStore, storage.WebAuthnCounterStore) {
		store := &documentedCounterStore{}

		return store, store
	})
}

// conformWebAuthnCounterStore is the contract of storage.WebAuthnCounterStore,
// written against the interfaces only. newStore returns two views of one empty
// store that accepts credentials for the users "u1" and "u2".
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

	t.Run("the counter and the metadata are written while the counter still holds", func(t *testing.T) {
		t.Parallel()
		store, counters := seed(t)

		record := read(t, store)
		created := record.CreatedAt
		record.SignCount = 6
		record.Metadata["label"] = "phone"
		record.Metadata["backed_up"] = true

		swapped, err := counters.CompareAndSwapWebAuthnCounter(ctx, record, 5)
		if err != nil || !swapped {
			t.Fatalf("swap = %t, %v, want true, nil", swapped, err)
		}

		got := read(t, store)
		if got.SignCount != 6 || got.Metadata["label"] != "phone" || got.Metadata["backed_up"] != true || !bytes.Equal(got.PublicKey, []byte("pk")) {
			t.Fatalf("stored record = %+v, want the one written", got)
		}
		if got.UserID != "u1" || !got.CreatedAt.Equal(created) {
			t.Fatalf("owner or creation time changed: %+v", got)
		}
	})

	t.Run("the counter goes up to the largest one there is", func(t *testing.T) {
		t.Parallel()
		store, counters := seed(t)

		record := read(t, store)
		for _, next := range []uint32{1<<31 - 1, 1 << 31, math.MaxUint32} {
			expected := record.SignCount
			record.SignCount = next

			swapped, err := counters.CompareAndSwapWebAuthnCounter(ctx, record, expected)
			if err != nil || !swapped {
				t.Fatalf("swap from %d to %d = %t, %v, want true, nil", expected, next, swapped, err)
			}

			record = read(t, store)
			if record.SignCount != next {
				t.Fatalf("stored counter = %d, want %d", record.SignCount, next)
			}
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
