package redisstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/redis/go-redis/v9"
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

// place is where in the keyspace EraseSuccessors stands. It lies in the store and not on
// the server, so each instance has its own.
type place struct {
	mu     sync.Mutex // held for a whole call
	node   string     // the address of the node that is scanned
	cursor string     // of the next page: "" before the first one, "0" after the last
	left   []string   // the keys of the last page that were not looked at
}

// forget begins again at the first page.
func (p *place) forget(node string) { p.node, p.cursor, p.left = node, "", nil }

// EraseSuccessors drops the sealed successors of tokens rotated before the instant
// and returns how many it dropped, also beside an error. It scans the family keys on
// the one node that holds them and runs one script for each family, so a family that
// rotates meanwhile is never held up. While a cluster moves the sessions to another node
// it can pass over some, without an error; a later call erases those. So it can when a
// failover or a restart puts another server behind the client between two pages. The place
// below is kept then, unless the address of the node has changed, which that of a client of
// redis.NewFailoverClient never does.
//
// A call that fails, or that its deadline cuts off, leaves its place in the store, and the
// next one goes on there, so calls of which none is ever finished still reach every family:
// each within the commands of one pass, about one for a family, whatever part of them one
// call has the time for. A call that is given the time finishes what is left and then goes
// over all families once. A family that the server cannot read is reported and passed. Of
// two calls at once on one store the second goes over all families by itself and leaves no
// place. The place is lost with the process: a program that is started for each sweep must
// give it the time of a whole pass.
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
	p := s.place
	if p.mu.TryLock() {
		defer p.mu.Unlock()
	} else {
		p = new(place)
	}
	if addr := node.Options().Addr; p.node != addr {
		p.forget(addr)
	}
	for whole := p.cursor == ""; ; {
		n, err := s.eraseLeft(ctx, p, before)
		erased += n
		if err != nil {
			return erased, err
		}
		if p.cursor == "0" {
			p.forget(p.node)
			if whole {
				return erased, nil
			}
			whole = true
		}
		if err := s.nextPage(ctx, node, p); err != nil {
			return erased, err
		}
	}
}

// eraseLeft runs the script for each key that is left, and takes a key away once the
// server has answered for it. A family it cannot read is passed: the next call would meet
// it again in the same place. A server that is busy, loading or without memory, a replica
// and a slot on the move answer an error too, which says nothing about the family.
func (s *SessionStore) eraseLeft(ctx context.Context, p *place, before string) (erased int, err error) {
	for len(p.left) > 0 {
		v, err := eraseScript.run(ctx, s.client, p.left[:1], before)
		if err != nil && !answers(err, "WRONGTYPE ") && !answers(err, "ERR ") {
			return erased, err
		}
		p.left = p.left[1:]
		if err != nil {
			return erased, err
		}
		var d decoder
		erased += int(d.integer(v))
		if d.err != nil {
			return erased, d.err
		}
	}
	return erased, nil
}

// answers reports whether err is an answer of the server that begins with prefix.
// redis.HasErrorPrefix does not see an ERR.
func answers(err error, prefix string) bool {
	answer, ok := errors.AsType[redis.Error](err)
	return ok && strings.HasPrefix(answer.Error(), prefix)
}

// nextPage reads the keys of the next page. A cursor that the server refuses is given up.
func (s *SessionStore) nextPage(ctx context.Context, node *redis.Client, p *place) error {
	cursor := p.cursor
	if cursor == "" {
		cursor = "0"
	}
	v, err := send(ctx, node, "scan", cursor, "match", s.familyKey("*"), "count", 1000)
	if err != nil {
		if answers(err, "ERR invalid cursor") {
			p.forget(p.node)
		}
		return err
	}
	var d decoder
	page := d.list(v, 2)
	next := d.text("cursor of a scan", page[0])
	keys := d.list(page[1], 0)
	left := make([]string, len(keys))
	for i, key := range keys {
		left[i] = d.text("key of a scan", key)
	}
	if d.err != nil {
		return d.err
	}
	p.cursor, p.left = next, left
	return nil
}
