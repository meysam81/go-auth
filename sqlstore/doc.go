// Package sqlstore keeps what this library persists in SQLite or PostgreSQL, through
// database/sql, and owns the tables for it. It holds [FlowStore] today, and the
// package webauthnstore below it holds the WebAuthn stores on the same schema. It
// imports no driver, keeps no table of users, reads no clock and emits no audit event.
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
// a wait. With more connections they wait in SQLite until the busy timeout ends, and it
// does not serve them in turn: under FULL each writer waits for the disk, and one of 32
// that wrote at the same moment on a loaded disk waited out the 60 seconds. Such a call
// answers an error, has written nothing and can be made again (measured on SQLite
// 3.54.1). So give a SQLite database one connection, and a busy timeout for the other
// processes on the file. With one connection, a request that holds a transaction open
// makes no other call on the pool, a read included, until it has ended it: the call
// would wait for the connection the transaction holds.
//
// The timeout does not cover the locks of the WAL index, for which SQLite waits ten
// seconds of its own and then answers "locking protocol": a process that stopped with
// one in its hands, or a disk that stands still, shows as that error (measured on SQLite
// 3.54.1).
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
// and a call that answers [store.ErrDuplicate] or [store.ErrNotFound] takes back what
// it wrote and leaves the transaction usable.
//
// After any other error of a store, make no further call on the handle and end the
// transaction. SQLite may have ended it already, as it does when the context interrupts a
// write (measured on SQLite 3.54.1), and what a later call writes then stays although the
// transaction does not. A bound handle serves one goroutine at a time: the units of two
// are savepoints of one transaction, and one that is taken back takes the other with it.
//
// A write that must survive the failure of the request that made it is refused on a
// bound handle, before any statement, because the caller's rollback would undo it:
// that is [FlowStore.Take]. Take the flow with an unbound store, or with
// [store.TakeFirst] when the rest of a ceremony runs in a transaction.
//
// Make no unbound write while the same request holds a transaction open that has
// written: the write waits for a lock of the transaction, which waits for the write to
// return. The database sees no deadlock, and only the deadline of the context ends it.
// Give every call one.
//
// # Refusals and errors
//
// Every method refuses a zero instant, and one that microseconds in 64 bits cannot
// hold. A subject is 1 to 255 bytes of UTF-8 without a NUL byte: PostgreSQL cannot
// hold the other ones and SQLite can, and one rule for both keeps a database movable.
// The same holds for a flow id, and a kind or an RP ID that is not UTF-8 or holds a NUL
// byte is refused too. These refusals come before any statement and match no sentinel,
// except that [FlowStore.Take] answers [store.ErrNotFound] for an id or a kind that no
// flow can have. Neither does an
// error of the database, after which the call has written nothing, unless it was the
// answer to a commit that got lost. Beside an error every other result is the zero
// value.
//
// Instants are kept to the microsecond, rounded towards the past, and come back in
// UTC. A column that does not decode fails the call.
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
// An application that deletes a subject's rows as a set takes it first too: under READ
// COMMITTED a removal does not see a row that is not committed yet, and what is being
// enrolled at that moment would survive it.
//
// A unit is READ COMMITTED on PostgreSQL whatever the server's default is. A method of
// one statement runs at that default: where it is repeatable read or serializable, a call
// that waited for another one's write can answer a serialization failure (measured on
// PostgreSQL 15.20, 17.12 and 19.0). It has written nothing and can be made again.
//
// # What the application keeps
//
//   - Delete expired flows on a schedule, and only those. The instant is the present
//     one, less the difference tolerated between clocks, in Unix microseconds:
//     DELETE FROM goauth_flows WHERE expires_at < :now
//     A row deleted before its expiry frees its id, and the flow can be used again.
//   - Whoever can write these tables can enroll a credential or relax a ceremony:
//     protect them as the credentials they are.
package sqlstore
