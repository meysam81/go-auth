// Package redisstore keeps flows, sessions and attempt counts on Redis 7 or later,
// a single node or a cluster: [FlowStore] is a store.FlowStore, [SessionStore] a
// session.Store with rotation, visits, lists, purge and attributes, and [Counter] an
// attempt.Counter with Peek. It is a module of its own, so the library stays free of
// a Redis client.
//
// # What a failover loses
//
// This store is not a durable record of revocation. Redis answers before a replica
// has a write. If a server fails and another takes its place, the last writes can be
// missing although the call that made them succeeded: a session you ended is active
// again, a purged subject is back, a sign-in flow that was used can be used again, a
// counted attempt is not counted. The store cannot detect this.
//
// What you can do:
//
//   - Run the server so that it keeps its data across a restart: appendonly yes and
//     appendfsync always.
//   - Set min-replicas-to-write. While no replica has answered for
//     min-replicas-max-lag seconds, a revoke then fails and says so. A revoke in the
//     seconds before that still succeeds and can still be lost.
//   - After a failover, repeat the revocations your application recorded, or end
//     every session.
//
// The first two narrow the window and do not close it. Where a revocation must never
// be lost, keep sessions in your database: implement session.Store there. Tokens,
// second-step challenges, TOTP secrets, recovery codes, passkeys and attempt.Marks
// have no store here for the same reason.
//
// Measured on Redis 7.4.12 and 8.12.2 with a replica that was cut off and then
// promoted: without min-replicas-to-write a revocation and a consumed flow were
// undone. With it, and a lag of 3 seconds, both calls failed 6 seconds after the
// replica was cut off, and at once after it they succeeded and were undone.
//
// # What a step of the server's clock loses
//
// The clock of a Redis host must be slewed, never stepped, while the server runs. The
// server drops keys by its own clock, and the store cannot detect that it jumped.
//
//   - A step forward drops early what it passes. Sessions and flows are then refused,
//     which fails closed. Counts are forgotten, which does not: the limits on attempts
//     are weaker until the counts have built up again.
//   - A step forward past what is left of a session and a minute, and back before the
//     server has reclaimed the expired keys, can leave a session that List,
//     RevokeSubject and Purge do not find. It can be used until it expires, or until
//     Revoke ends it by its id. A session that comes back can also have lost a token
//     it had before: one that is used again is refused and no longer ends the session.
//
// After such a step, remove every key that begins with p{s}:fam: (see "Keys"), which
// ends every session. Do not remove p{s}:purged:, the tombstones: a purged subject
// could sign in again. Counts that are lost stay lost.
//
// Measured on Redis 7.4.12, a single node, and 8.12.2, a cluster of one node, with
// steps of 40 days and 3,000 sessions. In one run on each, with the clock back within
// 0.2 seconds, RevokeSubject and Purge missed 398 and 463 of them; another run gives
// another number. With the clock back after 0.5 seconds they missed none. The server
// needs longer when it holds more: in one run with 1,000,000 other keys that expired
// too, 719 and 689 sessions were in no subject set after 20 seconds, the longest tried.
// So the window lasts until the server has reclaimed the expired keys, which took from
// under a second to more than 20 seconds here. A clock that is wrong by a constant, 400
// days either way, passed every suite. Steps in one direction only, forward or back, hid
// no session.
//
// # What the application keeps
//
//   - maxmemory-policy noeviction. An evicted revocation, tombstone or count is a
//     bypass, and an evicted subject set hides live sessions from RevokeSubject. Call
//     [CheckServer] at start.
//   - Sessions on a server of their own, apart from flows and counts, which anyone
//     who is not signed in can create. A full server refuses sign-ins, refreshes that
//     finish, step-ups and counts; it still revokes, purges and takes flows.
//   - A revocation that a change of credentials requires is recorded as owed in the
//     commit that makes the change, retried until RevokeSubject succeeds, and run
//     before any further change: the credentials are in another system.
//   - A prefix for each application, none of which begins with another.
//   - The client, with its TLS, credentials and timeouts. After an error the effect of
//     a call is unknown and the request has failed. A connection that was dead when it
//     left the pool costs one failed call: see "What is sent again".
//   - A limit on how often one subject can sign in: see "The sessions of a subject".
//
// Reads go to the server that holds the key, also over a cluster client that is told
// to read from replicas. A server that a failover made a replica still answers reads,
// from data that may be old, and refuses every write.
//
// # What is sent again
//
// Whatever its MaxRetries, the client sends a command of a store again only after an
// answer that proves that the server did not run it: a repeated revoke would report
// that there was nothing to end.
//
//   - A redirect to another node, MOVED or ASK, which a cluster client follows.
//     Measured on a cluster of two masters and a replica, 8.12.2. A replica of that
//     cluster also answers a write with MOVED.
//   - READONLY, the refusal of a read-only replica: a cluster client asks again, as
//     often as its MaxRedirects allows, three times by default. Measured on a single
//     node only, 7.4.12, that was made a replica.
//   - LOADING, the refusal of a server that is still reading its data: the same, by a
//     cluster client that is told to read from replicas. Measured on a single node
//     only, 7.4.12.
//
// # Time
//
// Every instant is the caller's, kept to the microsecond, and no script asks the server
// for the time. Instants beyond the year 2255 are refused.
//
// The server drops a key when its lifetime is over. A lifetime is relative, so a
// constant error of the server's clock does not change it; for a step of that clock see
// "What a step of the server's clock loses".
//
//   - Create sets the lifetime of a session once: what is left of the session at the
//     now of the instance that opens it, and a minute. An instance whose clock is ahead
//     of the others by up to a minute can open sessions that last as long as they say.
//     One that is ahead by more ends the session early, by what is over the minute, and
//     its tokens are refused from then on.
//   - The key of a token that Rotate or Rekey adds takes what the session has left, as
//     the server says it. The clock of the instance that calls them has no part in it,
//     so the store still knows the token when it is used again after it was replaced,
//     which is what ends the session, unless a re-key has dropped its row since.
//   - The set of a subject is given the lifetime of a session that joins it, if that is
//     longer than its own.
//   - A flow, a count and the wait of a sign-in take what is left of them at the now of
//     the call that begins them, and a minute.
//
// The clock of the instance that replaces a token does decide when the reuse of that
// token ends the session, by the table of session.Rotator. With a grace window, the reuse
// ends nothing until the window has closed by the clock of the instance that the token is
// presented to: it is refused before the window and a replay in it. Then it ends the
// session. So when the instance that replaced the token is ahead, detection can lag by
// the difference between the two clocks. With session.NoGrace the reuse ends the session
// at once. Both hold unless a re-key has dropped the row of the token since.
//
// A sign-in by an instance whose clock is wrong takes no session out of reach of
// RevokeSubject and Purge: Create forgets a session of the subject only when the server
// has dropped it.
//
// # Purge
//
// Purge takes two scripts. The first writes the tombstone and marks the subject; from
// then on no session of the subject is usable and none begins. The second erases them
// and the mark. A Purge that failed is repeated: until then the mark holds the
// subject's id. The tombstone holds it for good, so that Create refuses the subject.
//
// # The size of a session
//
// A session is one hash that keeps the digest of every refresh token it had, because
// one that comes back ends it. The cap of session.Rotating bounds the hash, so set it
// from the lifetime of a session and of an access token, not at its maximum: 30 days
// at 15 minutes are 2,880 refreshes.
//
// No script reads the whole hash. Rekey records its cut and searches for no row: the
// rows it takes answer as deleted ones, and stay in the hash until the session goes.
// Measured with 1,000,000 refreshes on Redis 7.4.12, a single node, and 8.12.2, a
// cluster of one node, Rekey held a busy server for less than 0.3 ms, and Purge too.
//
// When the clock went back, Rekey also lowers the cuts of the earlier re-keys that
// now lie after its own, 10,000 at most. Beyond that it fails before it writes anything,
// and succeeds when the clock has caught up. The time grows with the number of cuts: for
// 10,000 it was measured from about 0.04 to about 0.2 seconds on a shared 12-core test
// machine, the higher figure under heavy load, on Redis 7.4.12 and 8.12.2.
//
// # The sessions of a subject
//
// List, RevokeSubject and Purge each read every session of the subject in one script,
// and the server runs nothing else meanwhile, for any user. An ended session counts
// until it would have expired, and a minute more: with 1,300 sign-ins in that time the
// store kept 1,301 (measured on both servers below). One by a clock that is wrong counts
// for as much longer. This store sets no limit, and session has none: limit the
// sign-ins of one subject in the lifetime of a session, also the successful ones.
// The longest script, the higher of two runs on Redis 7.4.12, a single node, and
// 8.12.2, a cluster of one node, on a busy machine:
//
//	sessions   List   RevokeSubject  Purge
//	1,000      14 ms  17 ms          under 10 ms
//	10,000     0.14 s 0.12 s         0.02 s
//	100,000    1.4 s  1.0 s          0.2 s
//	1,000,000  13 s   11 s           2 s            (7.4.12 alone)
//
// After five seconds (busy-reply-threshold) the server answers every other client with
// an error until the script ends.
//
// # Keys
//
// p is the prefix and ":1:", the version of the layout; d is a digest in unpadded
// base64url. All session keys carry the hash tag {s}, so a cluster keeps them on one
// shard: a lookup by token and a revoke of a whole subject are one step each.
//
//	p flow:<id>             hash    a flow                          the flow
//	p attempt:<key>         hash    a count and its close           the window
//	p {s}:fam:<family>      hash    a session and its tokens        the session
//	p {s}:tok:<d>           string  the family of a token           the session
//	p {s}:sub:<subject>     zset    the subject's families          its last session
//	p {s}:hold:<subject>    string  when Create is allowed again    the hold
//	p {s}:purged:<subject>  string  the tombstone                   never
//	p {s}:purging           set     subjects of an unfinished purge never
//
// The last column says with what a key expires.
//
// # Clients
//
// A *redis.Client, a *redis.ClusterClient and a *redis.Ring work. Over another type
// EraseSuccessors and CheckServer fail, because they must reach a particular server.
// Over a ring the sessions are on one shard, and a shard that is down moves its keys
// to another one, where nobody is signed in and nothing is revoked: do not keep
// sessions on a ring.
package redisstore
