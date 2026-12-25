package tokentest

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/internal/roundtrip"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
	"github.com/meysam81/go-auth/v2/token"
)

func memoryRecord(t *testing.T, subject string) token.Record {
	t.Helper()
	return token.Record{
		Digest:    roundtrip.Bytes(t, 40),
		Purpose:   "reset",
		Subject:   subject,
		Binding:   []byte{1, 2, 3},
		IssuedAt:  future,
		ExpiresAt: future.Add(time.Hour),
	}
}

func TestMemoryStore_DeepCopies(t *testing.T) {
	t.Parallel()
	for name, write := range map[string]func(*MemoryStore, token.Record) error{
		"Insert":  func(s *MemoryStore, r token.Record) error { return s.Insert(t.Context(), r, future) },
		"Replace": func(s *MemoryStore, r token.Record) error { return s.Replace(t.Context(), r, future) },
		"Import": func(s *MemoryStore, r token.Record) error {
			return s.Import(t.Context(), r, []keyring.Digest{r.Digest}, future)
		},
	} {
		s := NewMemoryStore()
		r := memoryRecord(t, "s")
		want := r
		want.Digest, want.Binding = bytes.Clone(r.Digest), bytes.Clone(r.Binding)
		if err := write(s, r); err != nil {
			t.Fatal(err)
		}
		r.Digest[0] ^= 0xff // the caller edits its own slices after the call
		r.Binding[0] = 9
		digests := []keyring.Digest{want.Digest}
		found, err := s.Find(t.Context(), "reset", digests, future)
		if err != nil {
			t.Fatalf("%s: Find: %v", name, err)
		}
		if field := roundtrip.Diff(found, want); field != "" {
			t.Errorf("%s: the stored %s changed through the caller's slice", name, field)
		}
		found.Digest[0] ^= 0xff
		found.Binding[0] = 9
		got, err := s.Consume(t.Context(), "reset", digests, future)
		if err != nil {
			t.Fatalf("%s: Consume: %v", name, err)
		}
		if field := roundtrip.Diff(got, want); field != "" {
			t.Errorf("%s: the stored %s changed through a record that Find returned", name, field)
		}
	}
}

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	ctx, r := t.Context(), memoryRecord(t, "s")
	digests := []keyring.Digest{r.Digest}
	for name, call := range map[string]func(*MemoryStore) error{
		"Insert":  func(s *MemoryStore) error { return s.Insert(ctx, r, future) },
		"Replace": func(s *MemoryStore) error { return s.Replace(ctx, r, future) },
		"Import":  func(s *MemoryStore) error { return s.Import(ctx, r, digests, future) },
		"Consume": func(s *MemoryStore) error {
			if _, err := s.Consume(ctx, "reset", digests, future); !errors.Is(err, store.ErrNotFound) {
				return errors.Join(errors.New("want store.ErrNotFound"), err)
			}
			return nil
		},
		"Find": func(s *MemoryStore) error {
			if _, err := s.Find(ctx, "reset", digests, future); !errors.Is(err, store.ErrNotFound) {
				return errors.Join(errors.New("want store.ErrNotFound"), err)
			}
			return nil
		},
		"Invalidate": func(s *MemoryStore) error {
			if n, err := s.Invalidate(ctx, "reset", "s", future); n != 0 || err != nil {
				return errors.Join(errors.New("want no live record"), err)
			}
			return nil
		},
	} {
		var s MemoryStore
		if err := call(&s); err != nil {
			t.Errorf("%s on a zero store: %v", name, err)
		}
	}
}

// The attack: an account whose id differs from the owner's in case, in a space
// or in its Unicode form, and so ends or keeps the owner's links (CWE-178).
func TestMemoryStore_SubjectsCompareAsBytes(t *testing.T) {
	t.Parallel()
	subjects := []string{
		"Account-\u00e9", "account-\u00e9", "Account-\u00e9 ", "Account-", "Account-e\u0301", " Account-\u00e9",
		strings.Repeat("s", 254) + "1", strings.Repeat("s", 254) + "2",
	}
	ctx := t.Context()
	for _, end := range []string{"Invalidate", "Replace"} {
		for i := range subjects {
			s := NewMemoryStore()
			digests := make([]keyring.Digest, 0, len(subjects))
			for _, subject := range subjects {
				r := memoryRecord(t, subject)
				if err := s.Insert(ctx, r, future); err != nil {
					t.Fatal(err)
				}
				digests = append(digests, r.Digest)
			}
			if end == "Invalidate" {
				if n, err := s.Invalidate(ctx, "reset", subjects[i], future); n != 1 || err != nil {
					t.Fatalf("Invalidate(%q) = (%d, %v), want 1", subjects[i], n, err)
				}
			} else if err := s.Replace(ctx, memoryRecord(t, subjects[i]), future); err != nil {
				t.Fatal(err)
			}
			for j, d := range digests {
				got, err := s.Find(ctx, "reset", []keyring.Digest{d}, future)
				if live := err == nil && got.Subject == subjects[j]; live == (i == j) {
					t.Errorf("%s of %q: the token of %q is live: %v", end, subjects[i], subjects[j], live)
				}
			}
		}
	}
}

// The suite takes the word of a store that names a method atomic, and races it
// a few times. Here the window between a look-up and a mark, without a lock held
// across both, is hit in one of many short races (CWE-367).
func TestMemoryStore_OneWinnerInEveryRace(t *testing.T) {
	t.Parallel()
	const rounds, callers = 3000, 4
	ctx := t.Context()
	for name, race := range map[string]struct {
		stored bool // the record is there before the race
		won    func(s *MemoryStore, r token.Record) bool
	}{
		"Insert":  {won: func(s *MemoryStore, r token.Record) bool { return s.Insert(ctx, r, future) == nil }},
		"Replace": {won: func(s *MemoryStore, r token.Record) bool { return s.Replace(ctx, r, future) == nil }},
		"Import": {won: func(s *MemoryStore, r token.Record) bool {
			return s.Import(ctx, r, []keyring.Digest{r.Digest}, future) == nil
		}},
		"Consume": {stored: true, won: func(s *MemoryStore, r token.Record) bool {
			_, err := s.Consume(ctx, r.Purpose, []keyring.Digest{r.Digest}, future)
			return err == nil
		}},
		"Invalidate": {stored: true, won: func(s *MemoryStore, r token.Record) bool {
			n, err := s.Invalidate(ctx, r.Purpose, r.Subject, future)
			return n == 1 && err == nil
		}},
	} {
		for range rounds {
			s, r := NewMemoryStore(), memoryRecord(t, "s")
			if race.stored {
				if err := s.Insert(ctx, r, future); err != nil {
					t.Fatal(err)
				}
			}
			var ready, winners atomic.Int32
			var done sync.WaitGroup
			for range callers {
				done.Go(func() {
					ready.Add(1)
					for ready.Load() < callers { //nolint:revive // all callers start within nanoseconds of each other
						runtime.Gosched()
					}
					if race.won(s, r) {
						winners.Add(1)
					}
				})
			}
			done.Wait()
			if n := winners.Load(); n != 1 {
				t.Errorf("%s: %d of %d callers won, want 1", name, n, callers)
				break
			}
		}
	}
}
