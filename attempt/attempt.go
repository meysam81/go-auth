package attempt

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

// Count is the hits of the open window and the instant it closes. The zero
// Count means no window is open.
type Count struct {
	N       int
	ResetAt time.Time
}

// Exceeds is true above limit: it gates after a Hit.
func (c Count) Exceeds(limit int) bool { return c.N > limit }

// Reached is true at or above limit: it gates after a Peek.
func (c Count) Reached(limit int) bool { return c.N >= limit }

// Counter is the core store.
type Counter interface {
	// Hit opens a window closing at now+window with a count of one when none is
	// open at now, else adds one and leaves the close where it is. One atomic
	// step per key. It returns the count including this hit.
	Hit(ctx context.Context, key string, window time.Duration, now time.Time) (Count, error)
	// Reset forgets key. Resetting an unknown key is not an error.
	Reset(ctx context.Context, key string) error
}

// Peeker reads without spending.
type Peeker interface {
	// Peek returns the zero Count when no window is open at now.
	Peek(ctx context.Context, key string, now time.Time) (Count, error)
}

// PeekingCounter is what a failures-only budget demands.
type PeekingCounter interface {
	Counter
	Peeker
}

// Sweeper is the retention capability.
type Sweeper interface {
	// Sweep deletes at most limit windows whose close is at or before the
	// instant, and returns how many.
	Sweep(ctx context.Context, before time.Time, limit int) (int, error)
}

// Marks is the durable record of identifiers whose password sign-in is stepped
// up. It is not a counter: a window that closes, a sweep or a cache eviction
// must never remove a mark.
type Marks interface {
	// Mark records key; marking a marked key is not an error.
	Mark(ctx context.Context, key string, now time.Time) error
	// Marked reports whether any of keys is marked.
	Marked(ctx context.Context, keys []string) (bool, error)
	// Unmark forgets all of keys.
	Unmark(ctx context.Context, keys []string) error
}

// ErrExceeded is the one refusal of a [Limiter].
var ErrExceeded = verdicts.Register(errors.New("attempt: budget exceeded"))

// exceeded matches ErrExceeded. unrecorded is what audit.Record answered: a
// refusal whose event was lost is still a refusal.
type exceeded struct {
	budget     string
	unrecorded error
}

func fail(budget string, unrecorded error) error {
	return &exceeded{budget: budget, unrecorded: unrecorded}
}

func (e *exceeded) Error() string {
	text := fmt.Sprintf("%v: %s", ErrExceeded, e.budget)
	if e.unrecorded != nil {
		text += "; " + e.unrecorded.Error()
	}
	return text
}

// Is reports whether target is ErrExceeded.
func (e *exceeded) Is(target error) bool { return target == ErrExceeded }

func (e *exceeded) Unwrap() error { return e.unrecorded }
