package attempttest

import (
	"errors"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	var s MemoryStore
	ctx := t.Context()
	if got, err := s.Peek(ctx, "k", future); err != nil || got != (attempt.Count{}) {
		t.Fatalf("Peek on a zero store = %+v, %v, want the zero Count", got, err)
	}
	if marked, err := s.Marked(ctx, []string{"k"}); err != nil || marked {
		t.Fatalf("Marked on a zero store = %v, %v, want false", marked, err)
	}
	if n, err := s.Sweep(ctx, future, 1); err != nil || n != 0 {
		t.Fatalf("Sweep on a zero store = %d, %v, want 0", n, err)
	}
	if err := errors.Join(s.Reset(ctx, "k"), s.Unmark(ctx, []string{"k"})); err != nil {
		t.Fatalf("Reset and Unmark on a zero store: %v", err)
	}
	if got, err := s.Hit(ctx, "k", window, future); err != nil || got.N != 1 {
		t.Fatalf("Hit on a zero store = %+v, %v, want one hit", got, err)
	}
	var marks MemoryStore
	if err := marks.Mark(ctx, "k", future); err != nil {
		t.Fatalf("Mark on a zero store: %v", err)
	}
}

func TestMemoryStore_RefusesZeroInstant(t *testing.T) {
	t.Parallel()
	s, ctx := NewMemoryStore(), t.Context()
	hit, hitErr := s.Hit(ctx, "k", window, time.Time{})
	peek, peekErr := s.Peek(ctx, "k", time.Time{})
	swept, sweepErr := s.Sweep(ctx, time.Time{}, 1)
	for method, err := range map[string]error{
		"Hit": hitErr, "Peek": peekErr, "Sweep": sweepErr, "Mark": s.Mark(ctx, "k", time.Time{}),
	} {
		if err == nil || errors.Is(err, attempt.ErrExceeded) {
			t.Errorf("%s at a zero instant: error = %v, want a refusal", method, err)
		}
	}
	if hit != (attempt.Count{}) || peek != (attempt.Count{}) || swept != 0 {
		t.Errorf("answers beside the refusals = %+v, %+v, %d, want zero values", hit, peek, swept)
	}
	if marked, err := s.Marked(ctx, []string{"k"}); err != nil || marked {
		t.Errorf("Marked after a refused Mark = %v, %v, want false", marked, err)
	}
	if got, err := s.Hit(ctx, "k", window, future); err != nil || got.N != 1 {
		t.Errorf("Hit after refused calls = %+v, %v, want one hit", got, err)
	}
}
