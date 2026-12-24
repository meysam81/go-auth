package flowtest

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

func TestMemoryStore_DeepCopies(t *testing.T) {
	t.Parallel()
	s := NewMemoryStore()
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	payload := []byte{1, 2, 3}
	if err := s.Put(ctx, "id", store.Flow{Kind: "k", Payload: payload, ExpiresAt: now.Add(time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
	payload[0] = 9 // the caller edits its own slice after Put
	got, err := s.Take(ctx, "id", "k", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Payload[0] != 1 {
		t.Fatalf("stored payload changed through the caller's slice: %v", got.Payload)
	}
}

func TestMemoryStore_PutExistingIDIsDuplicate(t *testing.T) {
	t.Parallel()
	s := NewMemoryStore()
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := store.Flow{Kind: "k", ExpiresAt: now.Add(time.Hour)}
	if err := s.Put(ctx, "id", f, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "id", f, now); !errors.Is(err, store.ErrDuplicate) {
		t.Fatalf("second Put error = %v, want store.ErrDuplicate", err)
	}
}

// The contract leaves open whether an expired id may be stored again; this
// store accepts it, and the new flow is usable even when the old one was taken.
func TestMemoryStore_ExpiredIDMayBeStoredAgain(t *testing.T) {
	t.Parallel()
	for _, taken := range []bool{false, true} {
		s := NewMemoryStore()
		ctx := t.Context()
		now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := s.Put(ctx, "id", store.Flow{Kind: "k", Payload: []byte("first"), ExpiresAt: now.Add(time.Minute)}, now); err != nil {
			t.Fatal(err)
		}
		if taken {
			if _, err := s.Take(ctx, "id", "k", now); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(time.Minute) // expiry is exclusive: at ExpiresAt the id is free
		if err := s.Put(ctx, "id", store.Flow{Kind: "k", Payload: []byte("second"), ExpiresAt: now.Add(time.Minute)}, now); err != nil {
			t.Fatalf("taken = %v: Put over an expired flow: %v", taken, err)
		}
		if got, err := s.Take(ctx, "id", "k", now); err != nil || string(got.Payload) != "second" {
			t.Fatalf("taken = %v: Take = (%q, %v), want the second flow", taken, got.Payload, err)
		}
	}
}

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	var s MemoryStore
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := s.Take(t.Context(), "id", "k", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Take on a zero store error = %v, want store.ErrNotFound", err)
	}
	if err := s.Put(t.Context(), "id", store.Flow{Kind: "k", ExpiresAt: now.Add(time.Hour)}, now); err != nil {
		t.Fatalf("Put on a zero store: %v", err)
	}
}
