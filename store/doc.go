// Package store defines the single-use [FlowStore] and the error sentinels
// shared by every package that persists state.
//
// Durable credentials the application administers are typed: each package
// declares the narrow interface it calls and the application maps it onto its
// own tables. Short-lived ceremony state only the library reads is opaque: it
// is held as a [Flow] in one FlowStore, whose payload the application never
// interprets.
//
// Every store keeps a [time.Time] as an instant to at least the microsecond,
// the finest PostgreSQL and MySQL keep: it may drop what lies below that, in
// either direction, and return the instant in any location. A store that keeps
// whole seconds, or drops the offset and so moves a time written from another
// zone (PostgreSQL timestamp without time zone, read back as UTC), does not
// meet the contract.
//
// # Flow ids
//
// A library ceremony names its flow by an id that travels to the client and
// back: a [NewFlowID] value, or one of the same shape. An application may keep
// flows of its own in the same store, under ids from [AppFlowID]. The two sets
// are disjoint, and every library function that takes a flow id from a client
// checks it with [ValidFlowID] before it calls the store, so a client that
// names an application's flow can neither consume it nor learn that it exists.
// An application takes its own flows with [FlowStore.Take], building the id
// from state the server holds, never from a string the client sent.
//
// # What the application keeps
//
//   - Take outside any transaction that may roll back, or a failed Finish
//     leaves the flow reusable.
//   - Purge only expired flows, on a schedule of your own: the library never
//     deletes one, and DELETE FROM flows WHERE expires_at < :now is the whole
//     purge. Deleting a consumed flow before its expiry frees its id, which
//     lets a flow under a derived id be stored and taken a second time.
//   - Rate-limit every unauthenticated Begin: each writes a flow.
//   - Protect the flow store like the credential store. A payload carries what
//     the finishing ceremony enforces, so whoever can rewrite it can relax it;
//     and a store that loses an acknowledged write gives back a consumed flow.
package store
