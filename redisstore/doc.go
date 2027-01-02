// Package redisstore keeps flows, sessions and attempt counts on Redis 7 or later,
// a single node or a cluster: [FlowStore] is a store.FlowStore, [SessionStore] a
// session.Store with rotation, visits, lists, purge and attributes, and [Counter] an
// attempt.Counter with Peek. It is a module of its own, so the library stays free of
// a Redis client.
//
// # The deadline of a call
//
// Make the client with ContextTimeoutEnabled. By default go-redis does not end a call at
// the deadline of its context, so while the server hangs, a Mint, Refresh, Reauthenticate
// or Restamp lasts as long as the timeouts of the client let it, whatever Config.Deadline
// of session says. Measured with go-redis 9.24.1 on a server that stopped answering, for
// a Deadline of 200 ms: 5 seconds with the default options, 0.2 seconds with the option.
//
// The option is not enough beside a ReadTimeout or WriteTimeout of -2, which tells go-redis
// to put no deadline on the socket: with a ReadTimeout of -2 a call to that server had not
// returned after 30 seconds. -1, no timeout of the client's own, keeps the deadline of the
// context.
//
// Each constructor reads the options of a client, a cluster client and a ring once, also
// when another type embeds one, and refuses it without the option or with a -2. It refuses
// a type that embeds a nil client, and an AutoPipeliner, which waits for its batch whatever
// the context says. The rest it cannot see: give every database of a MultiDBClient the
// option, keep it in a NewClient function of your own in the options of a cluster client or
// a ring, and let a client type of your own end a call when its context ends.
//
// # What a failover loses
//
// This store is not a durable record of revocation. Redis answers before a replica
// has a write. If a server fails and another takes its place, the last writes can be
// missing although the call that made them succeeded: a session you ended is active
// again, a purged subject is back, a sign-in flow that was used can be used again, a
// counted attempt is not counted. A refresh token that was replaced is the current one
// again and the token that replaced it is unknown. A re-key is undone: the session has its
// old token, methods and fingerprint. A session that ended because a token was used twice
// is active again. The store cannot detect this. A restart from a snapshot that is older
// than the last writes undoes the same things.
//
// One loss it does detect. A Purge writes in two scripts, and when a failover or such a
// restart loses the first before the second runs, it answers an error, unless another Purge
// has written the tombstone again and no session that began in between is still there: see
// "Purge".
//
// What you can do:
//
//   - Run the server so that it keeps its data across a restart: appendonly yes and
//     appendfsync always.
//   - Set min-replicas-to-write. While no replica has answered for
//     min-replicas-max-lag seconds, a revoke then fails and says so. A revoke in the
//     seconds before that still succeeds and can still be lost.
//   - After a failover, repeat the revocations and the purges your application recorded,
//     or end every session.
//
// The first two narrow the window and do not close it. Where a revocation must never
// be lost, keep sessions in your database: implement session.Store there. Tokens,
// second-step challenges, TOTP secrets, recovery codes, passkeys and attempt.Marks
// have no store here for the same reason.
//
// Measured on Redis 7.4.12 and 8.12.2 with a replica that was cut off and then
// promoted: without min-replicas-to-write a revocation, a consumed flow, a replaced
// token, a re-key and the end of a session for a reuse were undone. With it, and a lag of
// 3 seconds, a revoke and a Take failed 6 seconds after the replica was cut off, and at
// once after it they succeeded and were undone.
//
// # What a step of the server's clock loses
//
// The clock of a Redis host must be slewed, never stepped, while the server runs. The
// server drops keys by its own clock, and the store cannot detect that it jumped.
//
//   - A step forward drops early what it passes. Sessions and flows are then refused,
//     which fails closed. Counts are forgotten, which does not: the limits on attempts
//     are weaker until the counts have built up again.
//   - A step forward past the end of a session, and back before the server has reclaimed
//     the expired keys, brings the session back. It can have lost a token it had before:
//     one that is used again is refused and no longer ends the session.
//   - A step forward of a day or more, and back in the same way, can also leave a session
//     that List, RevokeSubject and Purge do not find. It can be used until it expires, or
//     until Revoke ends it by its id. A shorter step hides none, and neither do several
//     that add up to less than a day: see "The margin of a subject's set".
//   - A step back while a RevokeSubject keeps the sign-ins of its subject waiting makes
//     them wait for longer, by the step, which fails closed: the subject cannot sign in
//     for that long. Measured on Redis 7.4.12 and 8.12.2, an hour after a step of an
//     hour. Remove p{s}:hold:<subject> to end it.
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
// # The margin of a subject's set
//
// List, RevokeSubject and Purge find the sessions of a subject in one set. The set ends 24
// hours after the key of the session of the subject that lasts longest. This is a constant,
// not a setting.
//
//   - It buys that a step of the server's clock that is shorter than those 24 hours cannot
//     drop the set of a session that comes back with the clock.
//   - It costs that the set, and the subject's id in the name of its key, stay for up to 24
//     hours, and the minute under "Time", after the last session of the subject would have
//     expired, also when it was ended before. Purge removes the set at once.
//
// A set that a build without this margin wrote ends with its sessions. A sign-in of the
// subject extends it, to 24 hours after the session that begins if that is later, so a
// session that ends more than 24 hours before the set leaves it as it is. Until the set
// ends 24 hours after a session that the older build opened, a shorter step can still hide
// that session.
//
// Measured on the same two servers with 3,000 sessions of an hour, in one run on each,
// with the clock back at once and after up to 0.5 seconds, with and without sign-ins while
// it was ahead: after steps of 2, 20 and 23 hours RevokeSubject and Purge missed none in 60
// rounds. After a step of 30 hours, past the end of the sets, they missed up to 752 in a
// round.
//
// # What the application keeps
//
//   - maxmemory-policy noeviction. An evicted revocation, tombstone or count is a
//     bypass, and an evicted subject set hides live sessions from RevokeSubject. Call
//     [CheckServer] at start. For a ring that SetAddrs changes, its comment says when.
//   - Sessions on a server of their own, apart from flows and counts, which anyone
//     who is not signed in can create. A full server refuses sign-ins, refreshes that
//     finish, step-ups and counts; it still revokes, purges and takes flows. A step-up
//     that it refuses signs the person out: the re-key fails, session cannot know that
//     nothing was written and ends the session, and the server takes no new sign-in
//     before it has room again.
//   - A revocation that a change of credentials requires is recorded as owed in the
//     commit that makes the change, retried until RevokeSubject succeeds, and run
//     before any further change: the credentials are in another system.
//   - A prefix for each application, none of which begins with another.
//   - The client, with its TLS, credentials and timeouts, none of them -2, and with
//     ContextTimeoutEnabled: see "The deadline of a call". After an error the effect of a
//     call is unknown and the request has failed. A connection that was dead when it left
//     the pool costs one failed call: see "What is sent again".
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
// One wait is counted by the server alone. A RevokeSubject that met a new session makes
// Create refuse the subject for five seconds, so that nobody who keeps signing in keeps it
// from ending. Two instances have a part in that, the one that revokes and the one that
// signs in, so no instant of either decides it: their clocks may differ by any amount.
//
// The server drops a key when its lifetime is over. A lifetime is relative, so a
// constant error of the server's clock does not change it; for a step of that clock see
// "What a step of the server's clock loses".
//
//   - Create sets the lifetime of a session once: what is left of the session at the
//     now of the instance that opens it, and a minute. An instance whose clock is ahead
//     of the others by up to a minute can open sessions that last as long as they say.
//     One that is ahead by more ends the session early, by what is over the minute, and
//     its tokens are refused from then on. For a session of another system that
//     session.Manager.Adopt moved, the mark that it has ended leaves as early, and a later
//     run can move it again. End the session in the other system too, as Adopt asks, and
//     no run finds it live.
//   - The key of a token that Rotate or Rekey adds takes what the session has left, as
//     the server says it. The clock of the instance that calls them has no part in it,
//     so the store still knows the token when it is used again after it was replaced,
//     which is what ends the session, unless a re-key has dropped its row since.
//   - The set of a subject is given what a session that joins it has left, as the server
//     says it, and 24 hours, if that is longer than its own.
//   - A flow and a count take what is left of them at the now of the call that begins
//     them, and a minute.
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
// The second script looks for the tombstone first. It is not there when a failover or a
// restart from an older snapshot lost the first script, or when something removed the key.
// It also reads again which sessions the subject has. One that the first script did not
// answer began when Create should have refused it, so the first script was lost as well,
// and the tombstone is that of another Purge. In both cases Purge erases nothing and answers
// an error that matches no sentinel. In the first case the subject can be signed in and sign
// in until it is repeated, unless the mark is still there. In the second the mark and the
// tombstone of the other Purge hold them out. The repeated Purge begins again and erases
// every session of the subject, also one that began in between. It fails again only when its
// own first script is lost in the same way. A session that ends or goes in between fails no
// Purge, and neither does another Purge of the subject.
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
// cluster of one node: Rekey and Purge held the server for about 0.3 ms or less on the
// test machine. Single runs under heavy load took longer, up to 2.9 ms (Purge, 7.4.12).
//
// A refresh that is begun and does not finish, because it is refused on the way, its
// request is abandoned, the server is full or a call fails, leaves the key of its new token
// behind when the next refresh takes its place. The key leads to nothing and stays until
// the session ends, and the cap does not count it: there can be one for each
// Config.Deadline of session that passes, and one more for each re-key, since the refresh
// after a re-key waits for no other. So this is what the holder of a session can make the
// server keep: one refresh every 5 seconds for 30 days leaves 518,400 keys. That many,
// written with names of 61 bytes, took 100 MB on Redis 7.4.12 and 77 MB on 8.12.2.
// Revoking the session refuses the next one.
//
// Such a key is not given a shorter life, because an unfinished refresh has no end in the
// contract of session: its token is known for as long as the session lasts and can still
// be activated. A full server takes such refreshes too, because Rotate must be able to end
// a session there. A re-key leaves the keys of the tokens it drops in the same way.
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
// for as much longer. After a pause in the sign-ins the set can still name sessions that
// are gone, and they cost these calls time of the same order as live ones: each sign-in
// forgets 100 of them. This store sets no limit, and session has none: limit the sign-ins
// of one subject in the lifetime of a session, also the successful ones.
// The longest script, the higher of two runs on Redis 7.4.12, a single node, and
// 8.12.2, a cluster of one node, on a busy machine:
//
//	sessions   List   RevokeSubject  Purge
//	1,000      14 ms  17 ms          under 10 ms
//	10,000     0.14 s 0.12 s         0.06 s
//	100,000    1.4 s  1.0 s          0.3 s
//	1,000,000  13 s   11 s           4 s            (7.4.12 alone)
//
// After five seconds (busy-reply-threshold) the server answers every other client with
// an error until the script ends.
//
// List reads which sessions the subject has, and then the sessions, in two trips. A
// sign-in between them is not in the answer, and when it replaces the only session, by
// ending the old one, the answer is an empty list although the subject was signed in all
// the time. List is for showing sessions: to end them call RevokeSubject, which notices.
//
// # Sweeping the sealed successors
//
// EraseSuccessors looks at every session on the server, one command for each: 100,000 took
// from 10 to 26 seconds on a shared machine. A call that its deadline cuts off is no loss.
// The next one goes on where it stopped, so that every session is reached within the
// commands of one pass, whatever part of a pass each call has the time for: with a deadline
// of one second those 100,000 took 15 calls on a single node and 9 on a cluster of one
// (measured on 8.12.2). Until a session is reached its live token can be read by whoever
// holds the server and the ring, so give the calls of a minute the time of a pass, or make
// them more often. The place is kept in the [SessionStore] and lost with it.
//
// The place means something to one server only. When a failover or a restart puts another
// server behind the client between two pages, a sweep can pass over sessions without an
// error, and a later sweep erases those. A call begins again when the address of
// the node has changed since the last one. A client of redis.NewFailoverClient shows one
// address for every server, so there the place of an earlier call is used on the new one.
//
// # Moving the sessions to another node of a cluster
//
// All sessions are in one slot. From the moment that slot is marked as moving to another
// node until the move is over, Create, Activate, Get, Lookup, Rotate, Rekey, RevokeSubject
// and Purge fail with an error that matches no sentinel (TRYAGAIN), for every subject and
// also while no key has moved yet: nobody signs in, is looked up or refreshes. The server
// refuses a call with several keys when one of them is not there, and each of these names
// one that normally does not exist, such as the hold, the tombstone or the mark of an
// unfinished purge. List can fail once keys have moved. Revoke, Touch and SetAttrs have
// one key and work all the time.
//
// While a purge is unfinished its mark is there, and some of these calls can succeed.
// Measured in three runs with the slot only marked as moving: Activate, Get and Lookup
// failed in one and worked in two, and so did a RevokeSubject of a subject that was held.
// The cause of the difference was not established. Create, Rotate, Rekey and Purge failed
// in all three.
//
// So treat a slot move as a maintenance window. Nobody is let in, and a call that failed
// completes when it is repeated after the move: repeat a Purge then, and a RevokeSubject.
//
// EraseSuccessors reads the keys of one node, the one that has the slot as far as the
// client knows. It can pass over sessions that are on the other node, during the move and
// until the client has read the slots again, and it reports no error. A later sweep
// erases what it passed over. A failover and a restart have the same effect without a move:
// see "Sweeping the sealed successors".
//
// Measured on two masters, Redis 8.12.2 with go-redis 9.24.1, with the slot only marked
// and with a part of the keys moved: each of these calls failed or did all of its work,
// and each that failed completed after the move. With a sweep every second and no other
// traffic, the one that erased the rest came 58 to 61 seconds after the move, in five runs.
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
//	p {s}:sub:<subject>     zset    the subject's families          a day after its last session
//	p {s}:hold:<subject>    string  that Create is to wait          five seconds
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
