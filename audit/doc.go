// Package audit is the closed event vocabulary the primitives emit, the
// [Logger] each of them requires, the explicit [Discard] and a log/slog
// adapter, [Slog].
//
// It never stores, buffers, retries or enriches an event, never sees an
// http.Request, and has no free-form field a credential could be put into.
//
// # Rules for emitters and loggers
//
// These bind every package of the module that takes a Logger.
//
//  1. The logger is a required constructor argument, checked with [Require]. An
//     application that wants no events passes Discard(), by name: optional
//     wiring must not decide whether security events exist.
//  2. Events go through [Record], and a failure fails the call. Record detaches
//     the context, so a caller who disconnects after a guess cannot erase the
//     event of the guess. A logger without its own deadline can therefore hang
//     the call. The error matches [ErrNotRecorded], which tells a broken sink
//     from a broken store.
//  3. Removal of access is written first and stands. A revocation, a purge, a
//     disable or a one-time spend is written before its event; on a store that
//     commits on its own it is then done, whatever the call returns. A
//     revocation, a purge or a disable in the caller's own transaction is
//     committed by the caller: ErrNotRecorded is no reason to roll it back. A
//     spend that rides the caller's transaction, together with the change it
//     authorizes, rolls back with it: nothing was granted and nothing changed.
//     The caller never keeps part of such a unit.
//  4. A grant is not handed out. When its event cannot be recorded, the caller
//     gets no token, no secret and no verified fact. The section on grants says
//     what becomes of what was already written.
//  5. A refusal stays a refusal. It matches its own sentinel and typed error,
//     and also ErrNotRecorded, so an outage of the sink changes no answer. A
//     verification failure matches exactly one verification sentinel, and
//     ErrNotRecorded is the only thing joined to it; an error that matches only
//     ErrNotRecorded is an infrastructure failure. A call that answers with a
//     value and not a sentinel returns the zero value and the error.
//  6. A dropped level is not a failure. Slog asks its handler Enabled before
//     Handle; a level raised at run time drops the events it disables and
//     counts them, because a changed log level must not stop every sign-in. An
//     error from Handle does fail the call, and [NewSlog] refuses a handler
//     that starts disabled at info.
//  7. Events carry no credential material: no token, digest of a secret, key,
//     signature, code, address, email, username, claim, session attribute or
//     password. Subject is the application's opaque subject id, and a WebAuthn
//     credential is named by its [CredentialRef] (OWASP ASVS 16.2.5). Family
//     names a session record; no operation accepts it as proof of anything. A
//     slice handed to an event is a copy the emitter does not modify
//     afterwards.
//  8. Request facts are the application's. Its middleware puts the address, the
//     user agent and the request id on the context, and its Logger or its
//     slog.Handler reads them. The password events carry no identifier; an
//     application that wants to know which account was tried puts its subject
//     id there too.
//  9. The vocabulary grows. A new event, field or reason may arrive in a minor
//     release, so a Logger that switches on event types keeps a default arm
//     that records the [Kind].
//
// # Grants whose event cannot be recorded
//
// What becomes of the write, by rule 4:
//
//   - Session mint, re-authentication, restamp: the family is revoked; a family
//     being replaced stays live.
//   - Refresh: not activated, so the presented token stays current. A refresh is
//     never revoked for this: a short sink outage would sign out every session
//     that refreshed during it.
//   - One-time token issue and consume: the plaintext is discarded; a consumed
//     token stays spent (rule 3).
//   - Challenge start and completion: the started record is consumed; a consumed
//     challenge stays consumed (rule 3).
//   - TOTP enrollment and verification, recovery codes: nothing is returned; a
//     spent code stays spent (rule 3).
//   - TOTP confirmation: the enrollment stands. Undoing it would leave no factor
//     or restore a replaced secret.
//   - Passkey registration: logged before the write, so nothing is written.
//   - Passkey assertion, federation: nothing is returned.
//   - The password guard's success and lift: logged before the write, so counts
//     and mark stay.
//
// # What it does not do
//
// There is no asynchronous or batching logger: a Logger that queues makes its
// own loss decision. Tamper evidence and retention are the sink's job.
//
// The adapter cannot stop an application from using an email address as its
// subject id, or from adding personal attributes with slog.With;
// slog.HandlerOptions.ReplaceAttr redacts. A sink that fails blocks sign-in,
// and one that hangs holds the request until the logger's own deadline: that is
// the price of not losing events. Refusals on unauthenticated paths are logged
// at the rate requests arrive, which the application's request rate limit
// bounds.
package audit
