// Package token issues one-time and short-lived secrets and hands a store only their keyed digests.
//
// They are the secrets behind a password reset, an address verification, an
// invitation and similar links. The package returns each plaintext once. It
// never looks up or changes an account, never sends a message and never performs
// the action a token permits.
//
// # Construction
//
// A [Manager] serves one [Purpose]. Every field of [Config] but Prefix is
// required and has no default; [New] refuses a zero or out-of-range value. A
// zero [Older] is refused too, so whether a new link ends the last one is always
// a written choice. Every method of a nil or zero Manager returns an error.
//
// Every method refuses a zero now, against which every expired token would pass
// as live. [Manager.Issue], [Manager.Import] and [Manager.Invalidate] refuse a
// subject that is empty, longer than 255 bytes, not valid UTF-8 or holding a NUL
// byte, and a binding over 1 KiB. These are errors that match no sentinel, and
// the store is not called.
//
// # The token
//
// A token is Config.Prefix followed by 32 random bytes in unpadded base64url.
// Its digest covers that whole string under the ring purpose token.<purpose>, so
// a reset token is never a verification token, even in one table. The digest is
// keyed, so a leaked table permits no precomputation; a password KDF would only
// let a stranger spend the server's time, because the value is random already.
// The prefix lets secret scanners and log redaction recognize a token.
//
// A presented token is digested only if it is 22 to 256 printable ASCII bytes
// other than the space (0x21 to 0x7E) that start with the prefix. Anything else
// is [ErrInvalidToken] without a store call. The rule is wider than what Issue
// mints, so that a secret an application issued before, and moved in with Import,
// still verifies; 22 characters are the shortest spelling of 128 bits.
//
// # Answers
//
// [Manager.Consume] and [Manager.Check] ask the store with one digest per key of
// the ring, because a token carries no key id, and check the record that comes
// back again: one of those digests, this purpose, a subject, an issue time, an
// expiry after now and, for Check, no mark of use. A record that fails is a fault
// of the store: an infrastructure failure, never a pass.
//
// Every refused token matches ErrInvalidToken. Unknown, used and expired are one
// answer, because the difference tells a stranger that a link existed. A secret
// with more than one live record is refused the same way: nothing says whose it is,
// and picking one would let its holder into an account that may not be theirs (a
// confused deputy, CWE-441). The refused Consume spends them all; in a caller's
// transaction that lasts only if the caller commits.
//
// An infrastructure failure wraps the error of the store and matches no sentinel of
// any package of this module but store.ErrNotFound, which passes through where it is
// no answer: an error that carries another one is kept as text only. So a failed
// Invalidate does not read as one that stands. From Import, store.ErrDuplicate is an
// answer, unless another sentinel is beside it.
//
// # Events
//
// Issue logs token_issued, Consume token_consumed, and both Consume and Check
// token_refused with the reason malformed or unknown. A good Check logs nothing,
// and neither does Import or Invalidate: the change that called for the
// invalidation is the event, and the application records it. No event carries a
// token, a digest or a binding.
//
// When an event cannot be recorded, no call answers as if it had been:
//
//   - Consume returns no [Grant], and an error that matches audit.ErrNotRecorded
//     alone. With a store that commits on its own the token stays spent. A spend
//     that rides the caller's transaction rolls back with it, and the link stays
//     good: nothing was granted and nothing changed.
//   - Issue returns no token and the same kind of error. With a store that commits
//     on its own, the links that RevokeOlder spent stay spent.
//   - A refusal stays one: it matches ErrInvalidToken and audit.ErrNotRecorded.
//
// A caller's transaction can also roll back after token_consumed was logged. The
// event says that the token was accepted, not that the action committed; the
// application records the action.
//
// # When Check is safe
//
// Check is for an action that grants nothing and may be repeated without harm:
// showing a form or an invitation to the holder of the link, choosing the
// password rule before the key derivation, or setting a flag that may stay set.
// Opening a verification link a second time must not fail, and mail scanners open
// links first. Check is never what stands in front of a sign-in, a session, a
// password, an address or a credential change: those Consume.
//
// Check takes no lock, so the value a token was issued for, carried in Binding,
// can change between the comparison and the write, and an Invalidate on that
// change comes too late for a token already checked (CWE-367). The action does
// one of two things. It writes in one statement that names the compared value:
//
//	UPDATE accounts SET verified = 1 WHERE id = ? AND address = ?
//
// Or it reads, compares and writes in one transaction whose first statement locks
// the account row. A write that finds no row because the value changed is
// answered as a refused link. A second opening with an unchanged value succeeds.
//
// # Moving in older secrets
//
// Import takes a secret that the application issued itself and still holds in
// plaintext. It hands the store the digest under every key of the ring, and the
// store refuses when any is held, spent or not: a digest names its key, so a
// second run after a rotation would otherwise bring a spent secret back to life.
// The check sees only the keys in the ring, so remove no key while the plaintext
// source of a moved secret can still be read again. Import a secret and delete its old row
// in one unit of work, or it works in both places; see [Manager.Import]. A digest in another format
// cannot be moved; its links expire on their own.
//
// Move one secret in for exactly one subject. The store locks the subject and not
// the secret, so two moves of one secret at once, for two subjects, can both
// succeed; see [Manager.Import]. An Import ends no other token, so a subject can
// have two live ones until the next Issue, also under RevokeOlder.
//
// # The store
//
// [Store] is the core, [Finder] what Check needs and [Importer] what Import needs.
// Each method names its atomicity, its SQL shape and its shape without
// transactions. Every writing method first takes a lock of one row per subject.
// The suite that proves a store is authtest/tokentest.
//
// Used and expired records are garbage. The application deletes rows whose expiry
// is at or before now; nothing in this package reads them.
//
// # Persisted formats
//
//	stored digest  keyring.Digest under token.<purpose>
//	plaintext      Prefix and 43 base64url characters; never stored
//
// Dropping a key of the ring voids the links still made under it. Changing the
// prefix voids the links in flight, unless a second Manager with the old prefix
// still verifies them. A release that stops writing this format cannot verify the
// links it issued: they are requested again.
//
// # What an application keeps
//
//  1. One Manager per purpose. A purpose is one action: two actions under one
//     purpose let either link perform the other.
//  2. The subject is what the application invalidates by: the account or, for an
//     invitation to someone without one, the invitation's own id. It is an opaque
//     identifier, not an address.
//  3. Issuing, completing the action and changing what it guards all invalidate.
//     A password change, an address change, a disabled account and a completed
//     reset each Invalidate the purposes they make stale, in the same
//     transaction. Otherwise a link mailed before the change still works after it.
//  4. Read the delivery address after Issue returns, in the same transaction, and
//     compare it again when the link is spent. A store bound to the caller's
//     transaction holds the lock of the subject to the commit, so an address
//     change either waits and then invalidates the new link, or has committed and
//     the new address is read. A store that commits each method on its own
//     releases the lock inside Issue, and no order of calls is safe there. Either
//     way a mailed link carries its address in Binding, and the action takes
//     effect only on the value it compared.
//  5. A password reset runs in this order. Check the token: garbage costs no key
//     derivation, and the subject decides the password rule. Check the new
//     password against policy and hash it. Then, in one transaction, lock the
//     account row, Consume, write the password, Invalidate the other reset tokens
//     and revoke the sessions of the subject. Every credential change takes the
//     account row before this package's lock, so none can deadlock another. A
//     refused password does not burn the link, and the key derivation never runs
//     under a write lock. A reset therefore needs a store with Finder.
//  6. With split stores, consume first. A crash between Consume and the write
//     leaves a dead link and nothing changed; the other order leaves a link that
//     works again.
//  7. A link carries its token in the URL fragment, and a POST that the page makes
//     after a user action spends it. A mail scanner that fetches the link then
//     spends nothing, and the token stays out of server logs, history and Referer.
//  8. A link is built from a configured origin, never from the Host or a
//     forwarding header of the request. A forged header would mail the owner a
//     link that hands their token to a stranger.
//  9. A request for a link is answered the same, and in the same time, whether or
//     not the address has an account. Issue and send off the request path.
//  10. Budget the sending, not the guessing, and ask the budget before Issue: 256
//     random bits are not guessed, and the abuse is mail to someone else's
//     address. A refused request then ends no earlier link.
//  11. A queued message that holds a token is a secret for as long as the token
//     lives. A queue or an archive that keeps bodies longer keeps them without it.
//  12. A record is data about its subject, and erasing an account removes it. Store
//     has no delete, so the application deletes the rows. Where Binding would hold
//     personal data, it holds a keyed digest of it under an "app." purpose,
//     compared with Ring.Verify.
//
// A Consume rides the caller's transaction: if the action rolls back, the link is
// still good. A deadlock against locks the application takes on its own rows is
// an infrastructure failure: nothing was written, and the request is repeated.
//
// # What it does not do
//
// Sending, routing and the link itself are the application's. API keys and other
// long-lived credentials need revocation, scopes and last-use records that this
// type does not carry. A short code that a person types needs an attempt budget
// bound to its row.
//
// Whoever can write the token table can change the subject or the binding of a
// record: the digest covers the plaintext only. The store is trusted as the
// credential store is.
package token
