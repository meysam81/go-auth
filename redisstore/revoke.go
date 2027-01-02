package redisstore

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/session"
)

const (
	// rounds is how often RevokeSubject reads the subject's families. The first round
	// that finds a family it did not pass makes Create wait, so the next one succeeds.
	rounds = 3
	// holdFor is how long Create waits. The server counts it: an instant of the caller
	// that revokes would mean another time to the caller that signs in, whose clock can
	// be ahead by more than any hold.
	holdFor = 5 * time.Second
)

// luaFinish: the writes of a revoke, which do not depend on how often the family
// rotated.
const luaFinish = `
local function finish(key, now)
  local h = redis.call('HMGET', key, 'cur', 'prev', 'pend')
  redis.call('HSET', key, 'state', 3, 'revoked_at', now)
  redis.call('HDEL', key, 'attrs')
  for i = 1, 3 do if h[i] then redis.call('HDEL', key, 'x:' .. h[i]) end end
end`

// revokeScript: KEYS family; ARGV subject, now.
var revokeScript = newScript("revoke", allowOOM, luaFinish+`
local f = redis.call('HMGET', KEYS[1], 'subject', 'state')
if f[1] ~= ARGV[1] or (f[2] ~= '1' and f[2] ~= '2') then return 0 end
finish(KEYS[1], ARGV[2])
return 1`)

// membersScript: KEYS subject. It is a script because a client may send a plain
// ZRANGE to a replica.
var membersScript = newScript("members", noWrites, `
return redis.call('ZRANGE', KEYS[1], 0, -1)`)

// revokeSubjectScript: KEYS subject, hold, then each family; ARGV now, lifetime of
// the hold, what a family key begins with, the family to keep. It answers -1, and holds
// Create, when the subject has a family that was not passed. The key is the hold; its
// value means nothing.
var revokeSubjectScript = newScript("revokeSubject", allowOOM, luaFinish+`
local passed = {}
for i = 3, #KEYS do passed[KEYS[i]] = true end
for _, id in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  if not passed[ARGV[3] .. id] then
    redis.call('SET', KEYS[2], 1, 'PX', ARGV[2])
    return -1
  end
end
local ends = {}
for i = 3, #KEYS do
  local st = redis.call('HGET', KEYS[i], 'state')
  if (st == '1' or st == '2') and KEYS[i] ~= ARGV[3] .. ARGV[4] then ends[#ends + 1] = KEYS[i] end
end
for _, key in ipairs(ends) do finish(key, ARGV[1]) end
return #ends`)

// purgeBeginScript: KEYS subject, purged, purging; ARGV now, subject. From here on
// Create refuses, so the families it answers are all there will be, and no family of
// the subject is usable.
var purgeBeginScript = newScript("purgeBegin", allowOOM, `
local members = redis.call('ZRANGE', KEYS[1], 0, -1)
redis.call('SADD', KEYS[3], ARGV[2])
redis.call('SET', KEYS[2], ARGV[1])
return members`)

// purgeEndScript: KEYS subject, purging, purged, then each family; ARGV subject, what a
// family key begins with. Without the tombstone the server has lost what purgeBegin wrote,
// as after a failover. So it has when the set names a family that was not passed: the
// tombstone is then that of another purge, which began after the sign-in. The script
// leaves the set, which is all that leads to that family. One that was passed and has left
// the set since is no matter. UNLINK frees a large family in the background,
// where DEL holds the server for seconds.
var purgeEndScript = newScript("purgeEnd", allowOOM, `
if redis.call('EXISTS', KEYS[3]) == 0 then return redis.error_reply('LOST the tombstone of the subject') end
local passed = {}
for i = 4, #KEYS do passed[KEYS[i]] = true end
for _, id in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  if not passed[ARGV[2] .. id] then return redis.error_reply('LOST the first script: the subject has a session that began after it') end
end
redis.call('SREM', KEYS[2], ARGV[1])
for i = 4, #KEYS do redis.call('UNLINK', KEYS[i]) end
redis.call('UNLINK', KEYS[1])
return 1`)

// listScript: KEYS subject, then each family; ARGV now. A state it does not know is
// answered too, for the caller to refuse.
var listScript = newScript("list", noWrites, `
local out = {}
for i = 2, #KEYS do
  local f = redis.call('HMGET', KEYS[i], `+recordFields+`)
  local live = f[2] ~= '1' and f[2] ~= '3' and (f[1] or f[2])
  if f[2] == '2' then live = tonumber(f[12]) > tonumber(ARGV[1]) end
  if live then out[#out + 1] = {i - 2, f} end
end
return out`)

// families appends the key of each family in the reply of a ZRANGE to keys.
func (s *SessionStore) families(d *decoder, v any, keys []string) []string {
	for _, id := range d.list(v, 0) {
		keys = append(keys, s.familyKey(d.text("family of a subject", id)))
	}
	return keys
}

// Revoke ends one pending or active family of subject. It reports false for another
// subject's, an unknown and an ended family alike. It is one script on keys that
// follow from the arguments, so a client that rotates without pause cannot delay it.
func (s *SessionStore) Revoke(ctx context.Context, subject, family string, now time.Time) (ok bool, err error) {
	defer func() { err = annotate("SessionStore.Revoke", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.id("subject", subject)
	e.id("family id", family)
	if e.err != nil {
		return false, e.err
	}
	return applied(revokeScript.run(ctx, s.client, []string{s.familyKey(family)}, subject, at))
}

// RevokeSubject ends every pending or active family of subject but except and
// returns how many it ended. It ends all of them in one script or none. When the
// subject signs in meanwhile it makes Create refuse the subject for five seconds, which
// the server counts, and tries again, so nobody who keeps signing in can keep it from
// ending, whatever the clocks of the two instances show. If families still appear after
// three rounds, it fails with an error that matches no sentinel, and the caller repeats
// it. That takes a hold that is gone before the script of the next round, twice in a row:
// the round needed more than those five seconds, or the server lost the hold.
func (s *SessionStore) RevokeSubject(ctx context.Context, subject, except string, now time.Time) (ended int, err error) {
	defer func() { err = annotate("SessionStore.RevokeSubject", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.id("subject", subject)
	if e.err != nil {
		return 0, e.err
	}
	for range rounds {
		v, err := membersScript.run(ctx, s.client, []string{s.subjectKey(subject)})
		if err != nil {
			return 0, err
		}
		var d decoder
		keys := s.families(&d, v, []string{s.subjectKey(subject), s.holdKey(subject)})
		if d.err != nil {
			return 0, d.err
		}
		v, err = revokeSubjectScript.run(ctx, s.client, keys, at, holdFor.Milliseconds(), s.familyKey(""), except)
		if err != nil {
			return 0, err
		}
		n := d.integer(v)
		if d.err != nil {
			return 0, d.err
		}
		if n >= 0 {
			return int(n), nil
		}
	}
	return 0, errors.New("the subject's families kept changing; none was ended")
}

// Purge erases the subject's families and leaves a tombstone, after which Create
// answers [session.ErrPurged]. It writes in two scripts. After the first no family of
// the subject is usable, so a Purge that stops there leaves nobody signed in, and
// repeating it completes the erasure. When the server loses the first before the second
// runs, as in a failover, Purge erases nothing and fails with an error that matches no
// sentinel, also when another Purge has written the tombstone since and a session that began
// in between is still there. Unless that other one holds them out, the subject can then be
// signed in, or sign in, until the caller repeats it.
//
// The tombstone, and the names of index keys until they expire, stay.
func (s *SessionStore) Purge(ctx context.Context, subject string, now time.Time) (err error) {
	defer func() { err = annotate("SessionStore.Purge", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.id("subject", subject)
	if e.err != nil {
		return e.err
	}
	v, err := purgeBeginScript.run(ctx, s.client, []string{s.subjectKey(subject), s.purgedKey(subject), s.purgingKey()}, at, subject)
	if err != nil {
		return err
	}
	var d decoder
	keys := s.families(&d, v, []string{s.subjectKey(subject), s.purgingKey(), s.purgedKey(subject)})
	if d.err != nil {
		return d.err
	}
	_, err = purgeEndScript.run(ctx, s.client, keys, subject, s.familyKey(""))
	return err
}

// List returns the subject's active families that expire after now, the oldest
// first, without their attributes. It takes two trips: a family that begins between them
// is not listed, so when it replaces the only one the list is empty.
func (s *SessionStore) List(ctx context.Context, subject string, now time.Time) (out []session.Record, err error) {
	defer func() { err = annotate("SessionStore.List", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.id("subject", subject)
	if e.err != nil {
		return nil, e.err
	}
	v, err := membersScript.run(ctx, s.client, []string{s.subjectKey(subject)})
	if err != nil {
		return nil, err
	}
	var d decoder
	ids := d.list(v, 0)
	keys := s.families(&d, v, []string{s.subjectKey(subject)})
	if d.err != nil {
		return nil, d.err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if v, err = listScript.run(ctx, s.client, keys, at); err != nil {
		return nil, err
	}
	for _, found := range d.list(v, 0) {
		l := d.list(found, 2)
		i := d.integer(l[0])
		if i < 0 || i >= int64(len(ids)) {
			d.fail("the reply names no family")
			break
		}
		out = append(out, d.record(d.text("family of a subject", ids[i]), d.list(l[1], recordLength-1)))
	}
	if d.err != nil {
		return nil, d.err
	}
	slices.SortFunc(out, func(a, b session.Record) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.Family, b.Family))
	})
	return out, nil
}
