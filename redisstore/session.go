package redisstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/session"
	"github.com/meysam81/go-auth/v2/store"
)

// Pieces of the scripts of a family. A family is one hash; the fields of the row
// of the digest d are g:d (generation), c:d (created), r:d (rotated), x:d (sealed
// successor) and e:d (the epoch of its rotation).
const (
	// recordFields are the fields of a record, in the order decoder.record reads.
	recordFields = `'subject', 'state', 'gen', 'methods', 'proofs', 'fp', 'stand_in', 'auth_time', 'created_at', ` +
		`'activate_by', 'last_seen_at', 'expires_at', 'revoked_at', 'attrs_version', 'attrs_rev'`

	// luaLeft: the milliseconds a family key has left, which the index key of a token
	// that joins the family takes. The instant of the caller has no part in it: an index
	// key that a clock ahead ended early would leave the token unknown, and its reuse
	// would end nothing. It is false for a key without a lifetime, or that is not there.
	luaLeft = `
local function left(key)
  local ms = redis.call('PTTL', key)
  return ms > 0 and string.format('%.0f', ms)
end`

	// luaTaken: a re-key after this rotation took the row. Rekey searches for no row:
	// it notes its cut in k:<epoch>, and a row rotated at or after it is gone.
	luaTaken = `
local function taken(key, rotated, epoch)
  local cut = rotated and redis.call('HGET', key, 'k:' .. (epoch or '0'))
  return cut and tonumber(rotated) >= tonumber(cut)
end`
)

const (
	// oldBatch is how many members of a subject's set one Create looks at to forget them.
	oldBatch = 100
	// setMargin is what the set of a subject outlives the key of its longest-lived family
	// by. The server drops keys by its own clock, and one that steps forward and back can
	// drop the set while the families come back: they would escape RevokeSubject and
	// Purge. A step shorter than this does not reach the end of the set.
	setMargin = 24 * time.Hour
)

// oldScript: KEYS subject; ARGV now - margin, the most to answer. It answers the
// members that expired before that.
var oldScript = newScript("old", noWrites, `
return redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', '(' .. ARGV[1], 'LIMIT', 0, ARGV[2])`)

// createScript: KEYS family, index, subject, purged, hold, then the key of each old
// member; ARGV now, expires, lifetime, family id, margin of the set, how many old
// members, those, then field, value, ...
//
// The instant of one caller does not decide that a family is over: its clock may run
// ahead, and a live family that left the set would escape RevokeSubject and Purge. A
// member goes when the server has dropped its family. Nor does it decide that the hold
// of a revoke is over: Create waits while the key is there. The set is extended to what
// the server says the family has left and the margin of the set, and never shortened.
var createScript = newScript("create", noFlags, luaLeft+`
if redis.call('EXISTS', KEYS[4]) == 1 then return 'purged' end
if redis.call('EXISTS', KEYS[5]) == 1 then return redis.error_reply('HELD every session of the subject is being ended') end
if redis.call('EXISTS', KEYS[1], KEYS[2]) > 0 then return 'duplicate' end
redis.call('ZCARD', KEYS[3]) -- a key of another type fails here, before the first write
redis.call('HSET', KEYS[1], unpack(ARGV, 7 + tonumber(ARGV[6])))
redis.call('PEXPIRE', KEYS[1], ARGV[3])
redis.call('SET', KEYS[2], ARGV[4], 'PX', ARGV[3])
for i = 6, #KEYS do
  if redis.call('EXISTS', KEYS[i]) == 0 then redis.call('ZREM', KEYS[3], ARGV[i + 1]) end
end
redis.call('ZADD', KEYS[3], ARGV[2], ARGV[4])
local life = left(KEYS[1]) + ARGV[5]
if redis.call('PTTL', KEYS[3]) < life then redis.call('PEXPIRE', KEYS[3], string.format('%.0f', life)) end
return 'ok'`)

// activateScript: KEYS family, purging; ARGV now, digest, fingerprint.
var activateScript = newScript("activate", noFlags, `
local f = redis.call('HMGET', KEYS[1], 'state', 'pend', 'cur', 'prev', 'activate_by', 'expires_at', 'subject', 'epoch', 'gen')
local now = tonumber(ARGV[1])
if f[2] ~= ARGV[2] or redis.call('SISMEMBER', KEYS[2], f[7]) == 1 then return 0 end
if f[1] == '1' then
  if not (now < tonumber(f[5])) then return 0 end
  redis.call('HSET', KEYS[1], 'state', 2, 'cur', ARGV[2])
elseif f[1] == '2' then
  if not (now < tonumber(f[6])) then return 0 end
  if not f[3] or not f[9] or (f[8] and not tonumber(f[8])) then return redis.error_reply('MALFORMED the family') end
  redis.call('HINCRBY', KEYS[1], 'gen', 1)
  if f[4] then redis.call('HDEL', KEYS[1], 'x:' .. f[4]) end
  if f[8] then redis.call('HSET', KEYS[1], 'e:' .. f[3], f[8]) end
  redis.call('HSET', KEYS[1], 'r:' .. f[3], ARGV[1], 'prev', f[3], 'cur', ARGV[2], 'last_seen_at', ARGV[1], 'fp', ARGV[3])
else return 0 end
redis.call('HDEL', KEYS[1], 'pend')
return 1`)

// getScript: KEYS family, purging.
var getScript = newScript("get", noWrites, `
local subject = redis.call('HGET', KEYS[1], 'subject')
if subject and redis.call('SISMEMBER', KEYS[2], subject) == 1 then return false end
return redis.call('HMGET', KEYS[1], `+recordFields+`, 'attrs')`)

// indexScript: KEYS the index key of each digest. It is a script because a client
// may send a plain MGET to a replica.
var indexScript = newScript("index", noWrites, `
return redis.call('MGET', unpack(KEYS))`)

// lookupScript: KEYS family, purging; ARGV digest. The row and the family are one
// snapshot.
var lookupScript = newScript("lookup", noWrites, luaTaken+`
local d = ARGV[1]
local subject = redis.call('HGET', KEYS[1], 'subject')
if subject and redis.call('SISMEMBER', KEYS[2], subject) == 1 then return false end
local row = redis.call('HMGET', KEYS[1], 'r:' .. d, 'e:' .. d)
if taken(KEYS[1], row[1], row[2]) then return false end
return redis.call('HMGET', KEYS[1], `+recordFields+`, 'attrs', 'cur', 'pend', 'g:' .. d, 'c:' .. d, 'r:' .. d, 'x:' .. d)`)

// rekeyScript: KEYS family, index of the next digest, purging; ARGV now, subject,
// generation, next digest, cut, family id, then field, value, ...
//
// k:<n> never falls as n grows, because a later cut is appended after every higher
// one was lowered to it. So the loop stops at the first cut that is not higher.
var rekeyScript = newScript("rekey", noFlags, luaLeft+`
local f = redis.call('HMGET', KEYS[1], 'subject', 'state', 'gen', 'expires_at', 'cur', 'pend', 'prev', 'epoch')
if f[1] ~= ARGV[2] or f[2] ~= '2' or f[3] ~= ARGV[3] or not (tonumber(ARGV[1]) < tonumber(f[4])) then return 0 end
if redis.call('SISMEMBER', KEYS[3], f[1]) == 1 then return 0 end
if redis.call('EXISTS', KEYS[2]) == 1 then return 2 end
local epoch, cut, lower = tonumber(f[8] or '0'), tonumber(ARGV[5]), {}
local last = f[7] and redis.call('HMGET', KEYS[1], 'r:' .. f[7], 'e:' .. f[7]) or {}
local rotated, noted = tonumber(last[1] or nil), tonumber(last[2] or '0')
if not f[5] or not epoch or not noted or (f[7] and not rotated) then return redis.error_reply('MALFORMED the family') end
local life = left(KEYS[1])
if not life then return redis.error_reply('MALFORMED the lifetime of the family') end
for n = epoch - 1, 0, -1 do -- a clock that went back: the lower cut takes from the earlier epochs too
  if tonumber(redis.call('HGET', KEYS[1], 'k:' .. n)) <= cut then break end
  if #lower == 10000 then return redis.error_reply('CLOCK the instant is before 10000 re-keys of the family') end
  lower[#lower + 1] = n
end
redis.call('HINCRBY', KEYS[1], 'gen', 1)
local function drop(d) redis.call('HDEL', KEYS[1], 'g:' .. d, 'c:' .. d, 'r:' .. d, 'x:' .. d, 'e:' .. d) end
drop(f[5])
if f[6] then drop(f[6]) end
if rotated and rotated >= cut then -- the one rotated row that can hold a successor
  drop(f[7])
  redis.call('HDEL', KEYS[1], 'prev')
end
if rotated and noted == epoch then -- no rotation since the last re-key: no cut to keep
  redis.call('HSET', KEYS[1], 'k:' .. epoch, ARGV[5], 'epoch', epoch + 1)
end
for i = 1, #lower do redis.call('HSET', KEYS[1], 'k:' .. lower[i], ARGV[5]) end
redis.call('HDEL', KEYS[1], 'pend')
redis.call('HSET', KEYS[1], 'cur', ARGV[4], 'last_seen_at', ARGV[1], unpack(ARGV, 7))
redis.call('SET', KEYS[2], ARGV[6], 'PX', life)
return 1`)

// touchScript: KEYS family; ARGV seen.
var touchScript = newScript("touch", allowOOM, `
local f = redis.call('HMGET', KEYS[1], 'state', 'last_seen_at')
if f[1] == '2' and tonumber(f[2]) < tonumber(ARGV[1]) then redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1]) end
return 1`)

// setAttrsScript: KEYS family; ARGV now, revision, sealed, version.
var setAttrsScript = newScript("setAttrs", noFlags, `
local f = redis.call('HMGET', KEYS[1], 'state', 'expires_at', 'attrs_rev')
if f[1] ~= '2' or not (tonumber(ARGV[1]) < tonumber(f[2])) or f[3] ~= ARGV[2] then return 0 end
redis.call('HINCRBY', KEYS[1], 'attrs_rev', 1)
redis.call('HSET', KEYS[1], 'attrs', ARGV[3], 'attrs_version', ARGV[4])
if ARGV[3] == '' then redis.call('HDEL', KEYS[1], 'attrs') end
return 1`)

// fields are the field and value arguments of an HSET. An absent instant or value
// is an absent field.
type fields []any

func (f *fields) add(name string, value any) { *f = append(*f, name, value) }

func (f *fields) addBytes(name string, value []byte) {
	if len(value) > 0 {
		f.add(name, value)
	}
}

func (f *fields) addInstant(e *encoder, name string, t time.Time) {
	if !t.IsZero() {
		f.add(name, e.instant(name, t))
	}
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// Create inserts the pending family r and its pending token t, or nothing. It
// answers [session.ErrPurged] for a purged subject and [store.ErrDuplicate] for a
// family id or a digest that is held. While a RevokeSubject of the subject waits to
// see every family, it fails with an error that matches no sentinel, whatever now is,
// for five seconds after the last sign-in that the revoke met. It also makes the
// subject's set forget up to 100 sessions that are over, which it reads first.
func (s *SessionStore) Create(ctx context.Context, r session.Record, t session.TokenRow, now time.Time) (err error) {
	defer func() { err = annotate("SessionStore.Create", err) }()
	e := encoder{err: s.ready()}
	if r.State != session.StatePending || t.State != session.TokenPending || t.Family != r.Family {
		e.keep("record", errors.New("not a pending family with a pending token of its own"))
	}
	at := e.instant("now", now)
	e.id("subject", r.Subject)
	e.id("family id", r.Family)
	digest := e.digest("token", t.Digest)
	expires := e.instant("expires_at", r.ExpiresAt)
	expired := e.instant("now", now.Add(-margin))
	var args fields
	args.add("subject", r.Subject)
	args.add("state", uint8(r.State))
	args.add("gen", e.number("generation", r.Generation))
	args.add("methods", e.methods(r.Methods))
	args.add("proofs", e.proofs(r.Proofs))
	args.add("fp", string(r.Fingerprint))
	args.add("stand_in", flag(r.FederatedStandIn))
	args.add("auth_time", e.instant("auth_time", r.AuthTime))
	args.add("created_at", e.instant("created_at", r.CreatedAt))
	args.add("activate_by", e.instant("activate_by", r.ActivateBy))
	args.add("last_seen_at", e.instant("last_seen_at", r.LastSeenAt))
	args.add("expires_at", expires)
	args.addInstant(&e, "revoked_at", r.RevokedAt)
	args.addBytes("attrs", r.Attrs)
	args.add("attrs_version", r.AttrsVersion)
	args.add("attrs_rev", e.number("attributes revision", r.AttrsRev))
	args.add("pend", digest)
	args.add("g:"+digest, e.number("generation", t.Generation))
	args.add("c:"+digest, e.instant("created", t.CreatedAt))
	args.addInstant(&e, "r:"+digest, t.RotatedAt)
	args.addBytes("x:"+digest, t.Successor)
	if e.err != nil {
		return e.err
	}
	touched := []string{s.familyKey(r.Family), s.indexKey(digest), s.subjectKey(r.Subject), s.purgedKey(r.Subject), s.holdKey(r.Subject)}
	v, err := oldScript.run(ctx, s.client, []string{s.subjectKey(r.Subject)}, expired, oldBatch)
	if err != nil {
		return err
	}
	var d decoder
	old := d.list(v, 0)
	touched = s.families(&d, v, touched)
	if d.err != nil {
		return d.err
	}
	args = slices.Concat(fields{at, expires, lifetime(r.ExpiresAt, now), r.Family, setMargin.Milliseconds(), len(old)}, old, args)
	v, err = createScript.run(ctx, s.client, touched, args...)
	switch {
	case err != nil:
		return err
	case v == "ok":
		return nil
	case v == "purged":
		return session.ErrPurged
	case v == "duplicate":
		return store.ErrDuplicate
	}
	return fmt.Errorf("unknown answer %v", v)
}

// applied reads the answer of a script that did its one step, or did not.
func applied(v any, err error) (bool, error) {
	switch {
	case err != nil:
		return false, err
	case v == int64(1):
		return true, nil
	case v == int64(0):
		return false, nil
	}
	return false, fmt.Errorf("unknown answer %v", v)
}

// Activate commits a pending mint or a pending rotation. It reports false when the
// family is revoked, expired, late or of a subject being purged, and when the
// pending token is gone.
func (s *SessionStore) Activate(ctx context.Context, a session.Activation, now time.Time) (ok bool, err error) {
	defer func() { err = annotate("SessionStore.Activate", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	if e.err != nil {
		return false, e.err
	}
	return applied(activateScript.run(ctx, s.client, []string{s.familyKey(a.Family), s.purgingKey()}, at, digestText(a.Digest), string(a.Fingerprint)))
}

// Get returns the family, or [store.ErrNotFound], also when its subject is being
// purged.
func (s *SessionStore) Get(ctx context.Context, family string) (r session.Record, err error) {
	defer func() { err = annotate("SessionStore.Get", err) }()
	if e := s.ready(); e != nil {
		return session.Record{}, e
	}
	v, err := getScript.run(ctx, s.client, []string{s.familyKey(family), s.purgingKey()})
	if err != nil {
		return session.Record{}, err
	}
	if v == nil {
		return session.Record{}, store.ErrNotFound
	}
	var d decoder
	l := d.list(v, recordLength)
	if d.err == nil && empty(l) {
		return session.Record{}, store.ErrNotFound
	}
	if r = d.record(family, l); d.err != nil {
		return session.Record{}, d.err
	}
	return r, nil
}

// Where the values of a record, and of the row after it, stand in a reply.
const (
	recordLength = 16 // recordFields and attrs
	rowLength    = 6  // cur, pend, generation, created, rotated, successor
)

// empty reports whether every value is absent: the hash is not there.
func empty(l []any) bool {
	for _, v := range l {
		if v != nil {
			return false
		}
	}
	return true
}

// record reads the values of recordFields, and those of attrs when they follow.
func (d *decoder) record(family string, l []any) session.Record {
	r := session.Record{
		Family:           family,
		Subject:          d.text("subject", l[0]),
		State:            session.State(d.number("state", l[1])),
		Generation:       d.number("gen", l[2]),
		Methods:          d.methods(l[3]),
		Proofs:           d.proofs(l[4]),
		Fingerprint:      amr.Fingerprint(d.text("fp", l[5])),
		FederatedStandIn: d.boolean("stand_in", l[6]),
		AuthTime:         d.instant("auth_time", l[7]),
		CreatedAt:        d.instant("created_at", l[8]),
		ActivateBy:       d.instant("activate_by", l[9]),
		LastSeenAt:       d.instant("last_seen_at", l[10]),
		ExpiresAt:        d.instant("expires_at", l[11]),
		RevokedAt:        d.optionalInstant("revoked_at", l[12]),
		AttrsVersion:     d.version("attrs_version", l[13]),
		AttrsRev:         d.number("attrs_rev", l[14]),
	}
	switch l[1] {
	case "1", "2", "3":
	default:
		d.fail("state")
	}
	if len(l) >= recordLength {
		r.Attrs = sealed(d.optional("attrs", l[15]))
	}
	return r
}

func sealed(s string) keyring.Sealed {
	if s == "" {
		return nil
	}
	return keyring.Sealed(s)
}

// row reads the row of digest from the values that follow a record. It reports
// false when the family holds no such row.
func (d *decoder) row(family string, digest keyring.Digest, l []any) (session.TokenRow, bool) {
	if l[2] == nil {
		return session.TokenRow{}, false
	}
	t := session.TokenRow{
		Digest:     append(keyring.Digest(nil), digest...),
		Family:     family,
		Generation: d.number("generation of a token", l[2]),
		CreatedAt:  d.instant("creation of a token", l[3]),
		RotatedAt:  d.optionalInstant("rotation of a token", l[4]),
		Successor:  sealed(d.optional("successor", l[5])),
	}
	switch text := digestText(digest); {
	case l[0] == text:
		t.State = session.TokenCurrent
	case l[1] == text:
		t.State = session.TokenPending
	default:
		t.State = session.TokenRotated
		if t.RotatedAt.IsZero() {
			d.fail("rotation of a token")
		}
	}
	return t, true
}

// Lookup returns the token row that matches any digest and its family, or
// [store.ErrNotFound], also when the subject is being purged. It asks for the family
// of each digest first and reads the family and the row together after that.
func (s *SessionStore) Lookup(ctx context.Context, digests []keyring.Digest) (r session.Record, t session.TokenRow, err error) {
	defer func() { err = annotate("SessionStore.Lookup", err) }()
	if e := s.ready(); e != nil {
		return session.Record{}, session.TokenRow{}, e
	}
	if len(digests) == 0 {
		return session.Record{}, session.TokenRow{}, store.ErrNotFound
	}
	keys := make([]string, len(digests))
	for i, digest := range digests {
		keys[i] = s.indexKey(digestText(digest))
	}
	v, err := indexScript.run(ctx, s.client, keys)
	if err != nil {
		return session.Record{}, session.TokenRow{}, err
	}
	var d decoder
	families := d.list(v, len(digests))
	for i, digest := range digests {
		if families[i] == nil {
			continue
		}
		family := d.text("family of a token", families[i])
		v, err := lookupScript.run(ctx, s.client, []string{s.familyKey(family), s.purgingKey()}, digestText(digest))
		if err != nil {
			return session.Record{}, session.TokenRow{}, err
		}
		if v == nil {
			continue
		}
		l := d.list(v, recordLength+rowLength)
		row, held := d.row(family, digest, l[recordLength:])
		if !held {
			continue // the family has gone, or the row in it
		}
		rec := d.record(family, l[:recordLength])
		if d.err != nil {
			return session.Record{}, session.TokenRow{}, d.err
		}
		return rec, row, nil
	}
	if d.err != nil {
		return session.Record{}, session.TokenRow{}, d.err
	}
	return session.Record{}, session.TokenRow{}, store.ErrNotFound
}

// Rekey swaps the head token while the family is active and at k.Generation; it
// reports false otherwise, also when the subject is being purged, and answers
// [store.ErrDuplicate] when the next digest is held. It is one script whose work does
// not grow with the rotations of the family. When the clock went back and
// k.DropRotatedSince lies before those of more than 10,000 earlier re-keys, it
// changes nothing and fails with an error that matches no sentinel.
func (s *SessionStore) Rekey(ctx context.Context, k session.Rekey, now time.Time) (ok bool, err error) {
	defer func() { err = annotate("SessionStore.Rekey", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("now", now)
	e.id("subject", k.Subject)
	e.id("family id", k.Family)
	digest := e.digest("token", k.Next.Digest)
	args := fields{at, k.Subject, e.number("generation", k.Generation), digest, e.instant("cut", k.DropRotatedSince), k.Family}
	args.add("methods", e.methods(k.Methods))
	args.add("proofs", e.proofs(k.Proofs))
	args.add("fp", string(k.Fingerprint))
	args.add("auth_time", e.instant("auth_time", k.AuthTime))
	args.add("g:"+digest, e.number("generation", k.Next.Generation))
	args.add("c:"+digest, e.instant("created", k.Next.CreatedAt))
	if e.err != nil {
		return false, e.err
	}
	v, err := rekeyScript.run(ctx, s.client, []string{s.familyKey(k.Family), s.indexKey(digest), s.purgingKey()}, args...)
	if err == nil && v == int64(2) {
		return false, store.ErrDuplicate
	}
	return applied(v, err)
}

// Touch moves the last visit of an active family forward, never back. An unknown or
// ended family is no error.
func (s *SessionStore) Touch(ctx context.Context, family string, seen time.Time) (err error) {
	defer func() { err = annotate("SessionStore.Touch", err) }()
	e := encoder{err: s.ready()}
	at := e.instant("seen", seen)
	if e.err != nil {
		return e.err
	}
	_, err = touchScript.run(ctx, s.client, []string{s.familyKey(family)}, at)
	return err
}

// SetAttrs writes the attributes of an active, unexpired family still at rev. An
// empty value deletes them.
func (s *SessionStore) SetAttrs(ctx context.Context, family string, rev uint64, value keyring.Sealed, version uint16, now time.Time) (ok bool, err error) {
	defer func() { err = annotate("SessionStore.SetAttrs", err) }()
	e := encoder{err: s.ready()}
	at, revision := e.instant("now", now), e.number("revision", rev)
	if e.err != nil {
		return false, e.err
	}
	return applied(setAttrsScript.run(ctx, s.client, []string{s.familyKey(family)}, at, revision, []byte(value), version))
}
