// Package session keeps the server-side session record, the source of truth for every sign-in.
//
// It mints, verifies, rotates, re-authenticates, restamps, revokes, lists and
// erases sessions. It never creates or looks up a user, never verifies a
// credential, never writes a cookie, and never treats a session's attributes as
// authorization.
//
// # Families and tokens
//
// A family is one sign-in on one browser or client. Its row holds all mutable
// state, and its id survives rotation and is the sid of an access token. Token
// rows are its children and hold a keyed digest of each token, never the token.
// An application with one long-lived cookie implements [Store] and passes
// [NoRotation]; one that refreshes implements [Rotator] as well. A store, a
// [CredentialReader] and an [Admitter] arrive with each call, and so does now:
// nothing here reads the time of day, and a zero now is an error everywhere.
//
// # The fingerprint
//
// A session is stamped with a keyed digest of everything that can sign its
// subject in: the ids of every credential held, suspended ones included, and the
// epoch, a counter the application raises by one in every unit that changes any
// of them. The stamp is compared at the mint, at each refresh and on each
// request, so a credential change whose revoke was lost still refuses the old
// sessions. The revoke is what ends them; the stamp is the fence until it does.
// Read it with [Manager.Fingerprint] before the credential of a sign-in and pass
// it as MintRequest.Since.
//
// # Minting
//
// [Manager.Mint] reads the credential state and asks the account check, writes
// the family as pending, reads and asks again, activates it, records it, ends the
// session it replaces, and only then returns the token. A credential change or a
// block that commits before the second reading is seen by it. A revoke of the
// subject ends a family that is written, and a revoke that lands before Create
// finds none: without a change or a block beside it, that Mint goes on, as a
// sign-in that starts after the revoke does. Each reading is judged in one order: that every proof is still held and
// backs its method, the stamp, the account check, and the strength the held credentials and
// the application require. A refresh, a re-authentication and a restamp make the
// same two readings.
//
// Mint, Refresh, Reauthenticate and Restamp each run under Config.Deadline.
// Nothing is activated and no token is returned once it has passed.
//
// # Requests
//
// [Manager.Verify] checks the cookie of a request and [Manager.VerifyFamily] the
// sid and sub of an access token: the family is active and inside both limits,
// its stamp matches what the subject holds now, and every credential it rests on
// is held. A refusal is [ErrInvalidSession] and writes nothing. A record the store
// returns damaged is a fault, not a refusal; one that belongs to somebody else
// answers as one that is not there.
//
// # Refresh
//
// [Manager.Refresh] writes the next token as pending and activates it last, so a
// crash or a fault on the way leaves the client a token that works. A second
// refresh meanwhile is [ErrRetry]. Inside the grace window a rotated token gets
// the same successor; past it, or once that successor was rotated, it ends the
// family, however many rotations ago it was the head. That departs from RFC 9700,
// section 4.14.2, which invalidates a rotated token at once: [NoGrace] is the
// strict reading, and a client must then serialize its refreshes. The refresh
// after the last rotation the policy allows ends the family.
//
// # Keeping a session across a change
//
// [Manager.Reauthenticate] follows a proof made in this request, and
// [Manager.Restamp] a credential this session has just added without one. Both
// replace the token and keep the family, its expiry and what it may no longer
// prove. A subject's first passkey raises the floor above the session that added
// it: [Manager.ConfirmTicket] and a second request that asserts the key carry it
// over.
//
// # Sessions of another system
//
// [Manager.Adopt] moves a live session of another system in, so that its client goes on
// with the cookie it holds. It moves each one once: a backfill can run again after a key
// rotation, and on several instances, and brings no session back that was ended here. Until
// every session was moved, end one in the other system as well: one that was not moved yet
// cannot be ended here. Adopt asks no account check and does not see a session that ends
// while it is moved; its comment has the order to keep.
//
// # Errors
//
// A refused Verify, VerifyFamily or Refresh matches [ErrInvalidSession]; a refused
// mint, re-authentication, restamp or ticket is a [*RefusedError], which matches
// [ErrRefused]. ErrRetry and [ErrConflict] ask for another try. Any other error is an
// infrastructure failure: answer it as a fault, never as a sign-out, whatever it
// wraps. A stored state or proof kind, and an outcome of Rotate, that this release
// does not define is one, and so is a value under a key the ring lacks. An error of a store, the reader or the account check that
// carries a sentinel of any package of this module but store.ErrNotFound is kept as
// text only, so an outage matches none of them. Two errors of Create are answers, with
// no other sentinel beside them: ErrPurged, and to Adopt also store.ErrDuplicate. An
// event that cannot be recorded also matches audit.ErrNotRecorded; a grant is then not
// handed out, and a removal stands.
//
// When the answer of a store write is lost, nobody holds the token it made. After
// Create, Rotate and Activate the token the client presented is judged as before, or,
// if a rotation was activated, gets the same successor inside the window; such a call
// revokes no session that somebody holds. A re-key whose answer is lost is followed by a
// revoke of the session, because its record may hold the new stamp by then and nobody
// can tell which token is live: the user signs in again. If that revoke fails too, the
// error says that the family may still be live. After a re-key that was written it is
// then live under its new stamp, so an access token that names it is judged by that
// one: see [Manager.Reauthenticate].
//
// # What the application keeps to
//
//  1. Read Since before the credential. For a discoverable passkey or a federated
//     sign-in, whose subject is known only after the proof, read it then; the
//     proofs close the gap.
//  2. The stores and the reader behind a mint, a refresh, a re-authentication, a
//     restamp and a ticket read their own writes, never a replica or a cache. No
//     test can find a violation, so Config.Reads states it.
//  3. Give those methods stores outside any transaction.
//  4. Call [Manager.RevokeSubject] on every credential change, keeping at most the
//     acting family, and raise the epoch in the unit of the change. In one
//     database commit both together. Otherwise record the revoke as owed in the
//     commit of the change and retry until it succeeds, before any further change
//     of that subject's credentials. A new clone mark needs no revoke: the
//     raised epoch refuses every session by its stamp.
//  5. Set MintRequest.Replaces to the session the request arrived with. If it
//     belongs to another subject, end it with [Manager.End].
//  6. Clear a clone mark only after a RevokeSubject that keeps nothing succeeded,
//     and raise the epoch with it.
//  7. Block an account, then revoke its sessions. The account check refuses the
//     next mint and refresh and is not asked per request. Withdrawing a federated
//     stand-in is such a block: turn the setting off, commit, then RevokeSubject
//     for every linked subject. Never pick the sessions from [Manager.List], which
//     leaves out those that are about to become active.
//  8. Write the cookie only from a returned [Issued], and clear it only at logout:
//     a slower tab would delete the one a faster tab has just written.
//  9. Log out with End, then clear the cookie.
//  10. Give Reauthenticate the session's own surviving proofs and what this
//     request proved, never a list built from what is held now. Move AuthTime only
//     when this request verified a credential held before the change. Name the passkey
//     that verified the user in this request, if one did, as UserVerified: a session
//     gains MFA only so, and keeps it only so once one of its passkeys is gone. Give
//     Restamp a Before read before the write.
//  11. Call [Manager.Sweep] at least once a minute: until then the newest rotated
//     token of a family keeps the live one sealed beside it. A run that its deadline cut
//     off is repeated, and the stores of this module go on from what it did. Instances that share
//     a store use one rotation policy.
//  12. Use one Manager per session store. After a credential store was restored
//     from a backup, revoke every session: it brought old epochs back.
//
// Removing expired and ended families and stale pending ones is the application's
// housekeeping. Never remove the tombstone of an erased subject, nor a rotated
// token of a live family, which is what reuse is detected by, nor an adopted family before
// its ExpiresAt, ended or not: the row is what refuses to adopt the session again.
//
// # Persisted formats
//
//	token                32 random bytes, unpadded base64url; never stored
//	token digest         keyring.Digest of the token string, purpose session.token
//	family id            16 random bytes, unpadded base64url; of an adopted session the first
//	                     16 of SHA-256 over Frame("go-auth/session/adopted/v1", token)
//	fingerprint          base64url of a keyring.Digest, purpose session.fingerprint, of
//	                     Frame(subject, epoch as 8 bytes, one part per kind that holds something),
//	                     each part Frame(kind as 1 byte, ids in byte order)
//	sealed successor     purpose session.successor, for Frame(family, old digest, new digest)
//	sealed attributes    purpose session.attrs, for Frame(subject, family, version as 2 bytes)
//	confirmation ticket  purpose session.confirm, for Frame(subject, family), of
//	                     Frame(1 as 1 byte, generation as 8 bytes, expiry in Unix microseconds as
//	                     8 bytes, fingerprint, then per added proof its kind as 1 byte and its id)
//
// Integers are big-endian. The numbers of State, TokenState and amr.InputKind are
// persisted. Deploy a new ring key to every instance as verify-only before it
// becomes active. An instance whose ring lacks the key of a stored value, or of a value a
// request carries, answers an infrastructure failure: it refuses nobody, writes nothing and
// records nothing. A token names no key, so there it is unknown: Verify and Refresh refuse
// it, and End answers nil and ends nothing, so the session lives until another instance
// ends it or it expires. Only in a confirming request does something beside the token name
// a key: a token that is not found, next to a Ticket under a key the ring lacks, is that
// failure too, while one that is found is judged. The rule stops at access tokens: one
// signed under a ring key the instance lacks is refused by package jwtx, as Unauthorized
// and not Unavailable, and that ends no session. Retire a key only when every session that began or was refreshed under
// it has expired. A session that goes on under a newer key is no reason to go sooner: the
// tokens it rotated under the old one are unknown from then on, and the reuse of a stolen one
// ends nothing.
//
// # Limits
//
// A stolen cookie works until the session ends or its reuse is detected: tokens
// are not bound to a key or a device. There is no limit on concurrent sessions,
// no cache and no second lifetime profile; the first is built from List and
// Revoke, the last from a second Manager and store. Have such a limit: RevokeSubject and
// List work through every session of the subject, ended ones too until they are swept. A response lost after a
// re-authentication, or for longer than the grace window after a refresh, signs
// the user out. The revision of the attributes is not authenticated: whoever
// writes the database can put back an older sealed value of the same family.
package session
