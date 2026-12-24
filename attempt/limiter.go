package attempt

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// limiterName is the longest name of a Limiter, in bytes. With the prefix of its
// purpose it stays inside the longest purpose of a keyring.
const limiterName = 48

var (
	errNoStore = errors.New("attempt: the store is nil")
	errZeroNow = errors.New("attempt: zero now: nothing would be counted")
)

// Limit is a ceiling inside a window; both fields are required.
type Limit struct {
	Max    int           // 1 to 1,000,000
	Window time.Duration // 1 second to 31 days
}

// Config of a [Limiter]; every field is required.
type Config struct {
	Ring  *keyring.Ring
	Audit audit.Logger
	Name  string // lowercase letters, digits, '.', '_', '-'; at most 48; one per budget
	Limit Limit
}

// Limiter is one named budget. It is immutable and safe for concurrent use.
type Limiter struct {
	log    audit.Logger
	name   string
	budget budget
}

// New validates cfg.
func New(cfg Config) (*Limiter, error) {
	if err := checkName("Config.Name", cfg.Name, limiterName); err != nil {
		return nil, err
	}
	if err := cfg.Limit.check("Config.Limit"); err != nil {
		return nil, err
	}
	if err := audit.Require(cfg.Audit); err != nil {
		return nil, fmt.Errorf("attempt: Config.Audit: %w", err)
	}
	l := &Limiter{
		log:    cfg.Audit,
		name:   cfg.Name,
		budget: budget{ring: cfg.Ring, purpose: keyring.Purpose("attempt.limit." + cfg.Name), limit: cfg.Limit},
	}
	if err := l.budget.probe("Config.Ring"); err != nil {
		return nil, err
	}
	return l, nil
}

// Key is a store key made by one [Limiter]. Its zero value is refused.
type Key struct {
	value string
	owner *Limiter
}

func (l *Limiter) usable() error {
	if l == nil || l.log == nil {
		return errors.New("attempt: a nil or zero Limiter has no budget; use New")
	}
	return nil
}

// ready refuses a call before it reaches the store.
func (l *Limiter) ready(hasStore bool, k Key) error {
	if err := l.usable(); err != nil {
		return err
	}
	if !hasStore {
		return errNoStore
	}
	if k.owner != l { // a zero Key has no owner
		return fmt.Errorf("attempt: budget %q was given a key that it did not make", l.name)
	}
	return nil
}

// Key derives a key from one or more non-empty parts.
func (l *Limiter) Key(parts ...string) (Key, error) {
	if err := l.usable(); err != nil {
		return Key{}, err
	}
	value, err := l.budget.key(parts...)
	if err != nil {
		return Key{}, err
	}
	return Key{value: value, owner: l}, nil
}

// Hit spends one and returns [ErrExceeded] when the count is above the limit,
// beside the count, which says when to come back.
func (l *Limiter) Hit(ctx context.Context, c Counter, k Key, now time.Time) (Count, error) {
	if err := l.ready(c != nil, k); err != nil {
		return Count{}, err
	}
	if now.IsZero() {
		return Count{}, errZeroNow
	}
	n, err := l.budget.hit(ctx, c, k.value, now)
	if err != nil {
		return Count{}, err
	}
	return n, l.judge(ctx, n.Exceeds(l.budget.limit.Max))
}

// Peek spends nothing and returns [ErrExceeded] when the budget is reached,
// beside the count. It is never the only gate on a guessable secret.
func (l *Limiter) Peek(ctx context.Context, p Peeker, k Key, now time.Time) (Count, error) {
	if err := l.ready(p != nil, k); err != nil {
		return Count{}, err
	}
	if now.IsZero() {
		return Count{}, errZeroNow
	}
	n, err := l.budget.peek(ctx, p, k.value, now)
	if err != nil {
		return Count{}, err
	}
	return n, l.judge(ctx, n.Reached(l.budget.limit.Max))
}

// judge records a budget that ran out and returns the refusal. It stays one when
// the event is lost, so an outage of the sink changes no answer.
func (l *Limiter) judge(ctx context.Context, out bool) error {
	if !out {
		return nil
	}
	return fail(l.name, audit.Record(ctx, l.log, audit.AttemptsExceeded{Budget: l.name}))
}

// Reset forgets k. Only a key naming the account that just succeeded may be reset.
func (l *Limiter) Reset(ctx context.Context, c Counter, k Key) error {
	if err := l.ready(c != nil, k); err != nil {
		return err
	}
	return l.budget.reset(ctx, c, k.value)
}
