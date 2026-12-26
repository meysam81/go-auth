package attempt

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/keyring"
)

// keyFormat begins every store key and names its layout.
const keyFormat = "v1."

const (
	hitLimit  = 1_000_000 // the highest count a budget may allow
	minWindow = time.Second
	maxWindow = 31 * 24 * time.Hour
)

// budget is one kind of count: the purpose of its keys and its limit.
type budget struct {
	ring    *keyring.Ring
	purpose keyring.Purpose
	limit   Limit
}

// checkName refuses a budget name that is not 1 to longest of the letters a
// keyring purpose may hold.
func checkName(field, name string, longest int) error {
	outside := func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("._-", c)
	}
	if name == "" || len(name) > longest || strings.ContainsFunc(name, outside) {
		return fmt.Errorf("attempt: %s is not 1 to %d of lowercase letters, digits, '.', '_', '-'", field, longest)
	}
	return nil
}

func checkWindow(field string, window, shortest, longest time.Duration) error {
	if window < shortest || window > longest {
		return fmt.Errorf("attempt: %s is %v, want %v to %v", field, window, shortest, longest)
	}
	return nil
}

func (l Limit) check(field string) error {
	if l.Max < 1 || l.Max > hitLimit {
		return fmt.Errorf("attempt: %s.Max is %d, want 1 to %d", field, l.Max, hitLimit)
	}
	return checkWindow(field+".Window", l.Window, minWindow, maxWindow)
}

// probe refuses a ring that can make no key. One digest shows a nil and a zero
// ring.
func (b *budget) probe(field string) error {
	if _, err := b.ring.Digest(b.purpose, nil); err != nil {
		return fmt.Errorf("attempt: %s: %w", field, err)
	}
	return nil
}

// frame encodes the parts of a key so that no two lists of parts meet. An empty
// part is a fact the caller does not have, and a budget keyed on it is one that
// strangers share.
func frame(parts []string) ([]byte, error) {
	if len(parts) == 0 {
		return nil, errors.New("attempt: a key needs at least one part")
	}
	raw := make([][]byte, 0, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("attempt: part %d of %d of a key is empty", i+1, len(parts))
		}
		raw = append(raw, []byte(part))
	}
	return keyring.Frame(raw...), nil
}

func storeKey(d keyring.Digest) string { return keyFormat + base64.RawURLEncoding.EncodeToString(d) }

// key returns the store key of parts under the active ring key.
func (b *budget) key(parts ...string) (string, error) {
	msg, err := frame(parts)
	if err != nil {
		return "", err
	}
	d, err := b.ring.Digest(b.purpose, msg)
	if err != nil {
		return "", fmt.Errorf("attempt: key: %w", err)
	}
	return storeKey(d), nil
}

// keys returns the store key of parts under each ring key, the active one first.
func (b *budget) keys(parts ...string) ([]string, error) {
	msg, err := frame(parts)
	if err != nil {
		return nil, err
	}
	digests, err := b.ring.Candidates(b.purpose, msg)
	if err != nil {
		return nil, fmt.Errorf("attempt: key: %w", err)
	}
	keys := make([]string, 0, len(digests))
	for _, d := range digests {
		keys = append(keys, storeKey(d))
	}
	return keys, nil
}

// fault names the step a store failed. A store's error that carries a sentinel a
// caller acts on is kept as text: an outage is not a refusal, and what the store
// was asked to do may not have happened, so it is no lost event either.
func (b *budget) fault(step string, err error) error {
	for _, sentinel := range []error{ErrExceeded, audit.ErrNotRecorded, keyring.ErrOpen} {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("attempt: %s %s: %s", step, b.purpose, fmt.Sprint(err))
		}
	}
	return fmt.Errorf("attempt: %s %s: %w", step, b.purpose, err)
}

var errImpossible = errors.New("the store answered a count that no open window has")

// hit spends one. A count below one, or a close that is not after now, is a
// broken store and never a pass. A close further away than the window is not:
// the clock of the instance that opened it may run ahead.
func (b *budget) hit(ctx context.Context, c Counter, key string, now time.Time) (Count, error) {
	n, err := c.Hit(ctx, key, b.limit.Window, now)
	if err == nil && (n.N < 1 || !n.ResetAt.After(now)) {
		err = errImpossible
	}
	if err != nil {
		return Count{}, b.fault("hit", err)
	}
	return n, nil
}

// peek spends nothing. Only the zero Count says that no window is open;
// everything else is held to the rule of hit.
func (b *budget) peek(ctx context.Context, p Peeker, key string, now time.Time) (Count, error) {
	n, err := p.Peek(ctx, key, now)
	if err == nil && n.N == 0 && n.ResetAt.IsZero() {
		return Count{}, nil
	}
	if err == nil && (n.N < 1 || !n.ResetAt.After(now)) {
		err = errImpossible
	}
	if err != nil {
		return Count{}, b.fault("peek", err)
	}
	return n, nil
}

func (b *budget) reset(ctx context.Context, c Counter, key string) error {
	if err := c.Reset(ctx, key); err != nil {
		return b.fault("reset", err)
	}
	return nil
}
