package oauthrs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/meysam81/go-auth/v2/internal/verdicts"
)

type key = [32]byte // sha256 of a token; the token itself is never kept

// verdict is what one answer says of a token: the token, or why it is not
// accepted.
type verdict struct {
	tok  Token
	err  error
	keep bool // may be cached; never set for an infrastructure failure
}

// cache holds verdicts, each until its own instant. It keeps at most size
// entries and evicts the oldest insertion first. A nil cache is off: it holds
// nothing.
type cache struct {
	mu      sync.Mutex
	size    int
	entries map[key]cacheEntry
	order   []key // insertion order; order[next] is the oldest once full
	next    int
}

type cacheEntry struct {
	v       verdict
	expires time.Time
}

func newCache(size int) *cache {
	return &cache{size: size, entries: make(map[key]cacheEntry)}
}

func (c *cache) get(k key, now time.Time) (verdict, bool) {
	if c == nil {
		return verdict{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok || !now.Before(e.expires) {
		return verdict{}, false
	}
	e.v.tok = e.v.tok.clone()
	return e.v, true
}

func (c *cache) put(k key, v verdict, expires time.Time) {
	if c == nil {
		return
	}
	v.tok = v.tok.clone()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[k]; !ok {
		if len(c.order) < c.size {
			c.order = append(c.order, k)
		} else {
			delete(c.entries, c.order[c.next])
			c.order[c.next] = k
			c.next = (c.next + 1) % c.size
		}
	}
	c.entries[k] = cacheEntry{v: v, expires: expires}
}

func (t Token) clone() Token {
	t.Scopes, t.Audience, t.Ext = slices.Clone(t.Scopes), slices.Clone(t.Audience), slices.Clone(t.Ext)
	return t
}

// flight runs at most max introspections at once and, when shared, one per token
// at a time. A slot is taken before the goroutine starts and freed when the
// request ends, so a flood of distinct tokens grows neither requests nor
// goroutines, and a caller that hangs up frees nothing. The call runs on a
// context that keeps the first caller's values but not its cancellation (the
// client's Timeout bounds it), and every waiter stops at its own context.
type flight struct {
	mu      sync.Mutex
	max     int
	running int
	shared  bool          // a caller joins the call in flight for its token
	calls   map[key]*call // the calls to join; empty unless shared
}

type call struct {
	done chan struct{}
	v    verdict
}

var errNoAnswer = errors.New("oauthrs: introspection: the request ended without an answer")

func (f *flight) do(ctx context.Context, k key, fn func(context.Context) verdict) (Token, error) {
	c, err := f.join(ctx, k, fn)
	if err != nil {
		return Token{}, err
	}
	select {
	case <-c.done:
		return c.v.tok.clone(), c.v.err
	case <-ctx.Done():
		return Token{}, fmt.Errorf("oauthrs: introspection: %w", verdicts.Outage(context.Cause(ctx)))
	}
}

// join returns the call in flight for k when calls are shared, or starts one if
// a slot is free. The answer of a call in flight may be older than its new
// caller, so without a cache lifetime no call is shared.
func (f *flight) join(ctx context.Context, k key, fn func(context.Context) verdict) (*call, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.calls[k]; ok {
		return c, nil
	}
	if f.running >= f.max {
		return nil, fmt.Errorf("oauthrs: introspection: all %d requests are in use", f.max)
	}
	c, detached := &call{done: make(chan struct{})}, context.WithoutCancel(ctx) // panics on a nil ctx, so before the slot
	f.running++
	if f.shared {
		f.calls[k] = c
	}
	go f.run(detached, k, c, fn)
	return c, nil
}

// run frees the slot however fn ends. A transport belongs to the application:
// one that panics must not end the process, and one that ends the goroutine
// (runtime.Goexit, which recover does not see) must not leave a zero verdict,
// which would be a pass. The value of a panic may hold the request, and so the
// token: only its type is named.
func (f *flight) run(ctx context.Context, k key, c *call, fn func(context.Context) verdict) {
	c.v = verdict{err: errNoAnswer}
	defer func() {
		if p := recover(); p != nil {
			c.v = verdict{err: fmt.Errorf("oauthrs: introspection: the HTTP client panicked with a %T", p)}
		}
		f.mu.Lock()
		f.running--
		delete(f.calls, k) // this call, or none: a shared one is the only one of its token
		f.mu.Unlock()
		close(c.done)
	}()
	c.v = fn(ctx)
}
