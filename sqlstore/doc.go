// Package sqlstore keeps what this library persists in SQLite or PostgreSQL, through
// database/sql, and owns the tables for it. It holds [FlowStore], [SessionStore],
// [ChallengeStore], [TokenStore], [Counter], [TOTPStore] and [RecoveryStore],
// [DeleteSubject] and [Sweep] over all of its tables, and the package webauthnstore below
// it holds the WebAuthn stores on the same schema. It imports no driver, keeps no table
// of users, reads no clock and emits no audit event.
//
// It supports PostgreSQL 15 or later and SQLite 3.37 or later, which is the first with
// STRICT tables.
//
//	db, err := sql.Open("pgx", dsn)
//	// ...
//	err = sqlstore.Migrate(ctx, db, sqlstore.Postgres)
//	h, err := sqlstore.New(db, sqlstore.Postgres)
//	flows, err := sqlstore.NewFlowStore(h)
//
// # Opening a database
//
// On PostgreSQL the tables, whose names all start with goauth_, are made in the first
// schema of search_path, and a store finds them in any schema of it. When they stand in
// a later one, [Migrate] refuses: a second, empty set would hide them, and with them
// every passkey. Name the schema that holds them first.
//
// An application that runs its own migrations takes the statements from [Schema], owns
// where they create the tables, has no version table and does not call [Migrate], so
// that refusal is not made for it.
//
// On SQLite, use a file, never :memory:, which gives each connection of a pool a
// database of its own. Set these on every connection, in the data source name: a
// pragma that is run through the pool reaches one connection of it.
//
//	PRAGMA busy_timeout = 60000
//	PRAGMA journal_mode = WAL
//	PRAGMA synchronous = FULL
//
// SQLite has one writer at a time. The calls of a pool with one connection
// (SetMaxOpenConns(1)) wait for it in the pool, and only the deadline of a context ends
// a wait. With a second connection, of the pool or of another process on the file, they
// wait in SQLite until the busy timeout ends, and it does not serve them in turn. One
// second writer is enough. A revoke waits for the write lock like any write, and the busy
// timeout is the one bound of its wait: not every driver ends it at the deadline of the
// context. Beside one holder who refreshed a session without a pause on a connection of
// his own, 17 of 116 calls of [SessionStore.Revoke] did not get through in 5 seconds, and
// without a deadline the longest took 21. With one connection for both, the longest took
// 0.03 seconds. One of 32 that wrote at the same moment on a loaded disk waited out the
// whole 60 seconds (measured on SQLite 3.54.1, under FULL).
//
// A call that waited in vain answers an error, has written nothing and can be made again.
// A request to [session.Manager.Reauthenticate] or [session.Manager.Restamp]
// whose Rekey failed so cannot: the manager does not know that nothing was written, and
// ends the session.
//
// So give the handle that writes to a SQLite database one connection, and a busy timeout
// for the other processes on the file. Where several instances write, use PostgreSQL: a
// revoke must not wait for the luck of the lock. With one connection, a request that holds
// a transaction open makes no other call on the pool, a read included, until it has ended
// it: the call would wait for the connection the transaction holds.
//
// The timeout does not cover the locks of the WAL index, for which SQLite waits ten
// seconds of its own and then answers "locking protocol": a process that stopped with
// one in its hands, or a disk that stands still, shows as that error (measured on SQLite
// 3.54.1).
//
// Nor does it cover the change of a new file to WAL: a connection that opens the file while
// another one writes to it is refused at once (measured on SQLite 3.54.1). The file stays
// in WAL from then on, so let one process open it before the others start, or let them
// start again; [Migrate] says the same.
//
// Without WAL a reader makes a commit fail. Below FULL a power cut can bring a consumed
// flow back. Begin a transaction of your own that will write with BEGIN IMMEDIATE
// (drivers have an option for it): one that reads first and writes later fails at
// once, whatever the timeout is.
//
// # Bound and unbound
//
// A store on a handle from [New] commits each call on its own. On a handle from
// [NewTx] it runs inside the caller's transaction and commits with it or not at all,
// and a call that answers [store.ErrDuplicate], [store.ErrNotFound] or false takes back
// what it wrote and leaves the transaction usable. One call keeps what it wrote beside
// such an answer: [TokenStore.Consume] refuses a secret that has two live records, and
// its marks on both stay, or the second would be granted once the first is gone.
//
// After any other error of a store, make no further call on the handle and end the
// transaction. SQLite may have ended it already, as it does when the context interrupts a
// write (measured on SQLite 3.54.1), and what a later call writes then stays although the
// transaction does not. A bound handle serves one goroutine at a time: the units of two
// are savepoints of one transaction, and one that is taken back takes the other with it.
//
// A write that must survive the failure of the request that made it is refused on a
// bound handle, because the caller's rollback would undo it:
//
//   - [FlowStore.Take], or the flow can be used again. Take it with an unbound store, or
//     with [store.TakeFirst] when the rest of a ceremony runs in a transaction.
//   - [SessionStore.Create], [SessionStore.Activate], [SessionStore.Rekey],
//     [SessionStore.Rotate] and [SessionStore.EraseSuccessors], or a token is handed out
//     that no row knows, or a reuse that was detected ends nothing.
//   - [ChallengeStore.Create], [ChallengeStore.Spend], [ChallengeStore.Charge] and
//     [ChallengeStore.Refund], or the guessing that they limit has no limit.
//   - [Counter.Hit] and [Counter.Mark], for the same reason.
//   - [TOTPStore.AdvanceStep], or a code can be used again.
//   - [TOTPStore.CountAttempt] on an enabled record, or its failures are forgotten. It
//     counts on a pending one, so that a confirmation can commit with the change of the
//     credential. Commit that transaction also when the code was refused.
//
// CountAttempt looks at the record first, and writes nothing. The others refuse before any
// statement.
//
// [Sweep] is refused there too, for another reason: it works in small transactions of its
// own, so that it never holds many rows.
//
// Make no unbound write while the same request holds a transaction open that has
// written: the write waits for a lock of the transaction, which waits for the write to
// return. The database sees no deadlock, and only the deadline of the context ends it.
// Give every call one.
//
// # Refusals and errors
//
// Every method refuses a zero instant, and one that microseconds in 64 bits cannot hold.
// A subject is 1 to 255 bytes of UTF-8 without a NUL byte: PostgreSQL cannot hold the
// other ones and SQLite can, and one rule for both keeps a database movable. The same
// holds for the id of a flow, a session family or a challenge that is stored and, up to
// 256 bytes, for the key of an attempt. Every other text that is not UTF-8 is refused too,
// as is one with a NUL byte, but inside a list, where it is escaped, and so are an empty
// digest of a token or a recovery code, an empty sealed secret and a number above 2^63-1.
// These refusals come before any statement and match no sentinel, except that an id of a
// flow, a family or a challenge that no row can have is not found, as an unknown one is:
// [store.ErrNotFound], or false. Neither does an error of the database match one, after
// which the call has written nothing, unless it was the answer to a commit that got lost.
// Beside an error every other result is the zero value.
//
// Two calls work in several transactions, and what the finished ones wrote stays when a
// later one fails: [SessionStore.EraseSuccessors], and [Sweep], whose counts beside an
// error say how much that is. Call them again.
//
// Instants are kept to the microsecond, rounded towards the past, and come back in
// UTC. A column that does not decode, or a state or a class that this release does not
// know, fails the call. The kind of a proof is given back as it was stored, whatever it is:
// the packages that read the record judge it.
//
// # Atomicity
//
// A method is one statement, judged by the row it affected or returned, or one unit
// ([Handle.Atomic]). A unit that adds a row under a subject or removes one takes the
// subject's row in goauth_subjects before anything else, with
//
//	INSERT INTO goauth_subjects (subject, rev) VALUES (:subject, 1)
//	ON CONFLICT (subject) DO UPDATE SET rev = goauth_subjects.rev + 1
//
// [ChallengeStore.Spend] and [ChallengeStore.Charge] are the exception: they add to their
// counters without that row, so a Charge can leave a counter row beside a [DeleteSubject]
// that runs at the same moment. Such a counter row only restricts.
//
// An application that deletes a subject's rows as a set takes it first too: under READ
// COMMITTED a removal does not see a row that is not committed yet, and what is being
// enrolled at that moment would survive it.
//
// The stores take their locks in one order: the subject, then its session families, then
// their tokens; challenges before counters, and counters as the charges are listed, for
// which package challenge has one order. So calls that commit on their own cause no
// deadlock for one subject, but for one case: a Spend, Charge, Refund or Consume with two
// counters takes no lock for the subject, and can meet a [DeleteSubject].
//
// A transaction of yours that makes several of these calls for one subject keeps that order
// too, and begins with one that takes the subject's row: [SessionStore.RevokeSubject],
// [SessionStore.Purge], or one that enrolls or removes a credential. [SessionStore.Revoke]
// and [ChallengeStore.Consume] take no lock for the subject and come after it.
// [ChallengeStore.Discard] and [DeleteSubject] take one, but delete the challenge that
// Consume is to end, so they come after Consume, and need one of the first calls before it.
// To delete an account behind a challenge: Purge, Consume, DeleteSubject, and roll back when
// Consume answers false. In another order the transaction can meet a call for the same
// subject in a deadlock, as one that writes for several subjects can meet another that does.
//
// Three cases remain in a transaction of yours. The first keeps the order above: Consume
// gives attempts back, so the transaction holds their counters when Discard or
// DeleteSubject wants every challenge of the subject. A Spend or Consume of another
// challenge that is charged to one of these counters, as the step-ups of two sessions are
// to the one of their subject, holds that challenge and waits for the counter. The second
// writes a TOTP record or a passkey with a method of one statement, and then makes a call
// that takes the subject's row, as a transaction does that counts an attempt on a pending
// record and then enables it: it can meet a call that replaces or removes what it wrote.
// The third consumes a token which an Import stored at that moment, and then writes for its
// subject: it can meet another writer of that subject. Two calls of [Counter.Unmark] can
// meet too, since it takes the rows of its keys in no fixed order. [Sweep] and
// [Counter.Sweep] wait for no row that somebody holds, but for one session family at a
// time, with no other lock.
//
// The database ends one side of a deadlock (measured on PostgreSQL 15.20, 17.12 and 19.0),
// which has written nothing: roll back, and make the request again.
//
// A unit is READ COMMITTED on PostgreSQL whatever the server's default is. A method of
// one statement runs at that default: where it is repeatable read or serializable, a call
// that waited for another one's write can answer a serialization failure (measured on
// PostgreSQL 15.20, 17.12 and 19.0). It has written nothing and can be made again.
//
// # Erasing an account
//
//  1. Stop serving it: nothing may enroll a credential or start a session for it.
//  2. [session.Manager.Purge] deletes its sessions and leaves a tombstone, the subject's
//     row in goauth_subjects, which refuses new ones for good. Never reuse the subject.
//  3. [DeleteSubject] deletes its credentials, tokens, challenges and counters.
//  4. The application deletes its own rows.
//
// Steps 2 to 4 may share one transaction. Without one keep the order: a call that fails in
// between then leaves an account without sessions, and the whole can be repeated. No
// column of a flow names a subject, so no deletion finds one: a flow that has begun stays
// until a [Sweep] after it has expired. Its payload can hold the subject's id for that
// long, used or not: that of a registration or a second factor of package webauthn does,
// which expires after webauthn.Config.Timeout, 5 minutes by default and 15 at most. The
// keys of [Counter] name no subject either: their windows close and are swept, and a mark
// stays until [Counter.Unmark].
//
// # Volume
//
// A revoke of a subject writes every session it has in one transaction, and Purge deletes
// them so. For a subject with 1,000,000 sessions the two updates of a revoke took 26 and 4
// seconds (measured on PostgreSQL 17). A refresh reads every token of its family, those
// that were rotated too: after 200,000 rotations 43 to 99 ms for each statement on
// PostgreSQL 17, and 55 to 95 ms on SQLite. [Sweep] keeps both bounded, because it deletes
// a session with its tokens once it has expired: the first by the sign-ins in one lifetime,
// the second by the rotations in one, which session.Rotating bounds too. Neither this
// package nor session limits the sessions of one subject: the application does.
//
// # What the application keeps
//
//   - Call [Sweep] on a schedule, until it deletes nothing. The instant is the present
//     one, less the difference tolerated between clocks, and it alone decides. One that is
//     ahead also takes what ends in between: the id of a flow is freed and the flow can be
//     used again, links, sessions and enrolments of an authenticator end early, and failed
//     attempts are forgotten, so their budgets are full again. A session goes with all of its
//     tokens or not at all. Run what deletes by an instant where the clock is disciplined.
//   - Sweep deletes a pending authenticator once it has expired, when no code can confirm it
//     any more, and never one that was confirmed. No index is on their expiry, so a run goes
//     through every authenticator: about 0.1 seconds or less for 1,000,000 accounts with one
//     (measured on PostgreSQL 15.20 and 19.0). A pending one without an expiry, which only
//     a direct caller of the store can write and [totp.Manager] never does, stays.
//   - Sweep deletes expired tokens, those moved in with [TokenStore.Import] too. The row is
//     what refuses such a secret a second time. While its plaintext can still be read
//     again, give Import the expiry that the secret has and never a later one: package
//     token refuses one that has passed. An application that gives a later one can move a
//     spent secret in again once Sweep has deleted its row, and the secret is good a second
//     time. Nothing here can see that, so it is the application's duty.
//   - [Counter.Sweep] deletes closed windows alone, for an application that wants them gone
//     more often. A key that was hit has a row until a sweep, or until its [Counter.Reset].
//   - Delete no mark of goauth_attempt_marks: it stands until [Counter.Unmark], and
//     without it the step-up it asks for is gone.
//   - Call [session.Manager.Sweep] on a schedule too, more often: it erases the sealed
//     successors of rotated tokens, which Sweep leaves in a family that is alive.
//   - Whoever can write these tables can enroll a credential or relax a ceremony:
//     protect them as the credentials they are.
package sqlstore
