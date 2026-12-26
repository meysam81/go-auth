package redisstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
)

// rotateScript: KEYS family, index of the next digest, purging; ARGV now,
// presented, next, created, generation, successor, grace, skew, pending for, family
// id. It answers the number of a session.RotateOutcome, and what a replay returns.
var rotateScript = newScript("rotate", allowOOM, luaFinish+luaLeft+luaTaken+`
local now, d, nxt = tonumber(ARGV[1]), ARGV[2], ARGV[3]
local grace, skew, wait = tonumber(ARGV[7]), tonumber(ARGV[8]), tonumber(ARGV[9])
local f = redis.call('HMGET', KEYS[1], 'state', 'expires_at', 'gen', 'cur', 'pend', 'g:' .. d, 'r:' .. d, 'x:' .. d, 'subject', 'e:' .. d)
if f[1] ~= '2' or not (now < tonumber(f[2])) or redis.call('SISMEMBER', KEYS[3], f[9]) == 1 then return {5} end
if not f[6] or taken(KEYS[1], f[7], f[10]) then return {0} end
if f[5] == d then return {5} end
if f[4] == d then
  if f[5] and now < tonumber(redis.call('HGET', KEYS[1], 'c:' .. f[5])) + wait then return {4} end
  if redis.call('EXISTS', KEYS[2]) == 1 then return redis.error_reply('HELD the digest of the next token is in use') end
  local life = left(KEYS[1])
  if not life then return redis.error_reply('MALFORMED the lifetime of the family') end
  if f[5] then redis.call('HDEL', KEYS[1], 'g:' .. f[5], 'c:' .. f[5], 'r:' .. f[5], 'x:' .. f[5]) end
  redis.call('HSET', KEYS[1], 'pend', nxt, 'g:' .. nxt, ARGV[5], 'c:' .. nxt, ARGV[4])
  if ARGV[6] ~= '' then redis.call('HSET', KEYS[1], 'x:' .. d, ARGV[6]) else redis.call('HDEL', KEYS[1], 'x:' .. d) end
  redis.call('SET', KEYS[2], ARGV[10], 'PX', life)
  return {1}
end
local rotated, own, head = tonumber(f[7] or nil), tonumber(f[6]), tonumber(f[3] or nil)
if not rotated or not own or not head or not f[4] then return redis.error_reply('MALFORMED the family') end
if grace > 0 then
  if now < rotated - wait - skew then return {5} end
  if now < rotated + grace + skew and own + 1 == head then
    if f[8] then return {2, f[8], f[4], f[3]} end
    return {5}
  end
end
finish(KEYS[1], ARGV[1])
return {3}`)

// eraseScript: KEYS family; ARGV instant. Only the last rotated row and the
// current one can hold a successor.
var eraseScript = newScript("erase", allowOOM, `
local prev = redis.call('HGET', KEYS[1], 'prev')
if not prev then return 0 end
local f = redis.call('HMGET', KEYS[1], 'r:' .. prev, 'x:' .. prev)
if not f[2] or not (tonumber(f[1]) < tonumber(ARGV[1])) then return 0 end
return redis.call('HDEL', KEYS[1], 'x:' .. prev)`)

// Rotate decides what a presented refresh token gets, by the table of
// [session.Rotator], in one script. A re-used token ends its family in the same
// step. It fails with an error that matches no sentinel when the next digest is
// held. After any error the caller hands out nothing.
func (s *SessionStore) Rotate(ctx context.Context, r session.Rotation, now time.Time) (res session.RotateResult, err error) {
	defer func() { err = annotate("SessionStore.Rotate", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	next := e.digest("next token", r.Next.Digest)
	created := e.instant("created", r.Next.CreatedAt)
	generation := e.number("generation", r.Next.Generation)
	if r.Grace < 0 || r.Skew < 0 || r.PendingFor < 0 {
		e.keep("window", errors.New("negative duration"))
	}
	if e.err != nil {
		return session.RotateResult{}, e.err
	}
	v, err := rotateScript.run(ctx, s.client, []string{s.familyKey(r.Family), s.indexKey(next), s.purgingKey()},
		at, digestText(r.Presented), next, created, generation, []byte(r.Successor),
		r.Grace.Microseconds(), r.Skew.Microseconds(), r.PendingFor.Microseconds(), r.Family)
	if err != nil {
		return session.RotateResult{}, err
	}
	var d decoder
	l := d.list(v, 1)
	n := d.integer(l[0])
	outcome := session.RotateOutcome(n)
	if int64(outcome) != n { // judged before it is narrowed: 257 is no outcome
		return session.RotateResult{}, fmt.Errorf("unknown answer %d", n)
	}
	switch outcome {
	case session.RotateUnknown, session.RotateRotated, session.RotateReuseDetected, session.RotateRetry, session.RotateRefused:
		res.Outcome = outcome
	case session.RotateReplayed:
		l = d.list(v, 4)
		res = session.RotateResult{
			Outcome: outcome, Successor: keyring.Sealed(d.text("successor", l[1])),
			SuccessorDigest: d.digest("current token", l[2]), Generation: d.number("gen", l[3]),
		}
	default:
		return session.RotateResult{}, fmt.Errorf("unknown answer %d", outcome)
	}
	if d.err != nil {
		return session.RotateResult{}, d.err
	}
	return res, nil
}

// EraseSuccessors drops the sealed successors of tokens rotated before the instant
// and returns how many it dropped, also beside an error. It scans the family keys on
// the one node that holds them and runs one script for each family, so a family that
// rotates meanwhile is never held up. While a cluster moves the sessions to another node
// it can pass over some, without an error; a later call erases those.
func (s *SessionStore) EraseSuccessors(ctx context.Context, rotatedBefore time.Time) (erased int, err error) {
	defer func() { err = annotate("SessionStore.EraseSuccessors", err) }()
	e := encoder{err: s.ready()}
	before := e.instant("instant", rotatedBefore)
	if e.err != nil {
		return 0, e.err
	}
	node, err := s.node(ctx)
	if err != nil {
		return 0, err
	}
	for cursor := "0"; ; {
		v, err := send(ctx, node, "scan", cursor, "match", s.familyKey("*"), "count", 1000)
		if err != nil {
			return erased, err
		}
		var d decoder
		page := d.list(v, 2)
		cursor = d.text("cursor of a scan", page[0])
		keys := d.list(page[1], 0)
		if d.err != nil {
			return erased, d.err
		}
		for _, key := range keys {
			v, err := eraseScript.run(ctx, s.client, []string{d.text("key of a scan", key)}, before)
			if err != nil {
				return erased, err
			}
			erased += int(d.integer(v))
		}
		if d.err != nil {
			return erased, d.err
		}
		if cursor == "0" {
			return erased, nil
		}
	}
}
