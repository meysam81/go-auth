package redisstore

import (
	"context"
	"errors"
	"time"

	"github.com/meysam81/go-auth/v2/store"
)

// putScript: KEYS flow; ARGV now, expires, lifetime, kind, payload.
var putScript = newScript("put", noFlags, `
local e = redis.call('HGET', KEYS[1], 'expires_at')
if not e and redis.call('EXISTS', KEYS[1]) == 1 then return redis.error_reply('MALFORMED the flow has no expiry') end
if e and tonumber(e) > tonumber(ARGV[1]) then return 0 end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'kind', ARGV[4], 'payload', ARGV[5], 'expires_at', ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1`)

// takeScript: KEYS flow; ARGV now, kind.
var takeScript = newScript("take", allowOOM, `
local f = redis.call('HMGET', KEYS[1], 'kind', 'used_at', 'expires_at', 'payload')
if f[1] ~= ARGV[2] or f[2] or not (tonumber(f[3]) > tonumber(ARGV[1])) then return false end
redis.call('HSET', KEYS[1], 'used_at', ARGV[1])
return {f[4], f[3]}`)

// Put stores f under id. It answers [store.ErrDuplicate] while a flow stored under
// id has not expired at now, consumed or not, and changes nothing then. An id whose
// flow has expired is free again.
func (s *FlowStore) Put(ctx context.Context, id string, f store.Flow, now time.Time) (err error) {
	defer func() { err = annotate("FlowStore.Put", err) }()
	e := encoder{err: s.ready()}
	at, expires := e.instant("now", now), e.instant("expiry", f.ExpiresAt)
	e.id("id", id)
	if f.Kind == "" {
		e.keep("kind", errors.New("empty"))
	}
	if e.err != nil {
		return e.err
	}
	ok, err := applied(putScript.run(ctx, s.client, []string{s.flowKey(id)}, at, expires, lifetime(f.ExpiresAt, now), f.Kind, f.Payload))
	if err == nil && !ok {
		return store.ErrDuplicate
	}
	return err
}

// Take fetches and consumes the flow of this kind stored under id. A missing, an
// expired and a consumed flow and one of another kind are [store.ErrNotFound], and
// none of them is changed. After any other error the flow may be consumed: the
// ceremony has failed and starts again.
func (s *FlowStore) Take(ctx context.Context, id, kind string, now time.Time) (f store.Flow, err error) {
	defer func() { err = annotate("FlowStore.Take", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	if e.err != nil {
		return store.Flow{}, e.err
	}
	if checkID("id", id, longestID) != nil { // Put stored none
		return store.Flow{}, store.ErrNotFound
	}
	v, err := takeScript.run(ctx, s.client, []string{s.flowKey(id)}, at, kind)
	if err != nil {
		return store.Flow{}, err
	}
	if v == nil {
		return store.Flow{}, store.ErrNotFound
	}
	var d decoder
	l := d.list(v, 2)
	f = store.Flow{Kind: kind, Payload: []byte(d.text("payload", l[0])), ExpiresAt: d.instant("expires_at", l[1])}
	if d.err != nil {
		return store.Flow{}, d.err
	}
	return f, nil
}
