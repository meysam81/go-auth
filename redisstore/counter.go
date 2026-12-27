package redisstore

import (
	"context"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/attempt"
)

// hitScript: KEYS attempt; ARGV now, close, lifetime.
var hitScript = newScript("hit", noFlags, `
local f = redis.call('HMGET', KEYS[1], 'n', 'reset_at')
if not f[1] ~= not f[2] then return redis.error_reply('MALFORMED the count has no number or no close') end
if f[2] and tonumber(f[2]) > tonumber(ARGV[1]) then return {redis.call('HINCRBY', KEYS[1], 'n', 1), f[2]} end
redis.call('HSET', KEYS[1], 'n', 1, 'reset_at', ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return {1, ARGV[2]}`)

// peekScript: KEYS attempt; ARGV now.
var peekScript = newScript("peek", noWrites, `
local f = redis.call('HMGET', KEYS[1], 'n', 'reset_at')
if not f[1] ~= not f[2] then return redis.error_reply('MALFORMED the count has no number or no close') end
if f[2] and tonumber(f[2]) > tonumber(ARGV[1]) then return f end
return false`)

// Hit counts one attempt under key, which is 1 to 256 bytes. It opens a window
// that closes at now+window when none is open at now. A window shorter than a
// microsecond, the unit in which its close is kept, is refused and counts nothing.
// After an error the attempt may have been counted, and the caller refuses it.
func (s *Counter) Hit(ctx context.Context, key string, window time.Duration, now time.Time) (c attempt.Count, err error) {
	defer func() { err = annotate("Counter.Hit", err) }()
	closes := now.Add(window)
	e := encoder{err: s.ready()}
	at, reset := e.instant("now", now), e.instant("close", closes)
	e.key(key)
	if window < time.Microsecond {
		// It would be closed at once, and every attempt the first.
		e.keep("window", errors.New("shorter than a microsecond"))
	}
	if e.err != nil {
		return attempt.Count{}, e.err
	}
	v, err := hitScript.run(ctx, s.client, []string{s.attemptKey(key)}, at, reset, lifetime(closes, now))
	if err != nil {
		return attempt.Count{}, err
	}
	var d decoder
	l := d.list(v, 2)
	c = attempt.Count{N: int(d.integer(l[0])), ResetAt: d.instant("reset_at", l[1])}
	if d.err != nil {
		return attempt.Count{}, d.err
	}
	return c, nil
}

// Peek returns the count of key without adding to it: the zero Count when no
// window is open at now.
func (s *Counter) Peek(ctx context.Context, key string, now time.Time) (c attempt.Count, err error) {
	defer func() { err = annotate("Counter.Peek", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.key(key)
	if e.err != nil {
		return attempt.Count{}, e.err
	}
	v, err := peekScript.run(ctx, s.client, []string{s.attemptKey(key)}, at)
	if err != nil || v == nil {
		return attempt.Count{}, err
	}
	var d decoder
	l := d.list(v, 2)
	c = attempt.Count{N: int(d.number("n", l[0])), ResetAt: d.instant("reset_at", l[1])}
	if d.err != nil {
		return attempt.Count{}, d.err
	}
	return c, nil
}

// Reset forgets key, held or not. It is one DEL, which a full server accepts.
func (s *Counter) Reset(ctx context.Context, key string) (err error) {
	defer func() { err = annotate("Counter.Reset", err) }()
	e := encoder{err: s.ready()}
	e.key(key)
	if e.err != nil {
		return e.err
	}
	_, err = send(ctx, s.client, "del", s.attemptKey(key))
	return err
}
