// Package recovery generates single-use recovery codes and keeps only keyed
// digests bound to their subject.
//
// A person writes the codes down and uses one when another factor is gone. The
// package makes the sheet, stores nothing that a code can be read from, and
// spends a code atomically. It delivers no codes and signs nobody in: it returns
// the fact that a code was spent, and the application decides what that is worth.
//
// # Construction
//
// Every field of [Config] is required and has no default; [New] refuses a zero or
// out-of-range value. Every method of a nil or zero [Manager] returns an error,
// and so does every method given a nil store, a zero now, or a subject that is
// empty, longer than 255 bytes, not valid UTF-8 or holding a NUL byte. These
// errors match no sentinel, and the store is not called.
//
// The store is passed per call. So is now, which is truncated to the microsecond,
// the precision a store keeps. A sheet has no expiry: now is recorded and decides
// nothing.
//
// # Codes
//
// A code is 80 bits from crypto/rand, as 16 characters of the Crockford Base32
// alphabet, the digits and the capital letters without I, L, O and U, shown in
// four groups of four with hyphens. [Normalise] reads what a person typed back to
// the 16 characters: full width, spaces, dashes, lower case, O for 0, and I or L
// for 1. It looks at 256 bytes at most and uses no Unicode normalization library.
//
// # Answers
//
// [ErrInvalidCode] answers a wrong, spent and malformed code, one of another
// subject or of a sheet that was replaced, and a subject without a sheet, all
// alike. A store that fails is never one of these: its error comes back wrapped
// and matches neither ErrInvalidCode nor audit.ErrNotRecorded, store.ErrDuplicate
// or keyring.ErrOpen, whatever it carries. A stored sheet without an id or a time,
// or with an impossible count, is a fault of the same kind. A sheet has 20 codes
// at most, so more than 20 left, or more than 19 after a spend, is impossible. A
// Spend that ends in such a fault has spent the code; it returns no fact and logs
// no event.
//
// # The sheet, not the codes left
//
// [FingerprintInputs] answers a sheet that exists as held, whatever remains on it.
// Spending a code changes no id, so it ends no session, and a sign-in with the
// last code still completes. Every new sheet has a new id, so every session minted
// while the old sheet was held stops verifying; the application re-authenticates
// the acting one if it is to go on.
//
// # The store
//
// [Store] holds one sheet per subject. Each method states its guarantee, its SQL
// shape and its shape without transactions, and the comment of Store says why the
// subject's lock comes first. Without that lock, two overlapping Replace
// transactions leave both sheets valid only when the codes are deleted before the
// sheet row is written, and a removal that overlaps a subject's first sheet can
// leave the sheet without its codes (measured on PostgreSQL 17.12 at READ
// COMMITTED). The suite that proves a store is authtest/recoverytest.
//
// Spend rides whatever store it is given. A caller that wants the code unspent
// when a later write fails passes one bound to its transaction. The budget of
// attempts is not kept here, and it commits on its own.
//
// # Persisted formats
//
//	digest    keyring.Digest under recovery.code, of keyring.Frame(subject, the 16
//	          characters)
//	sheet id  16 random bytes in base64url
//
// The version and the key id travel with the digest, and a digest copied to
// another subject matches nothing.
//
// # Rotation
//
// A presented code is digested under every key of the ring. A key reaches every
// instance before it becomes active: an instance without it refuses the codes of
// a sheet made under it. Dropping a key voids the sheets made under it, and there
// is no other way to re-key one than to generate it again, because the codes are
// not known. Keep the key until the sheets have been regenerated. A code names no
// key, so one of a dropped key is refused as a wrong one is.
//
// # Events
//
// recovery_generated (subject, count), recovery_used (subject, what remains),
// recovery_removed (subject), and recovery_refused (subject, and malformed or
// unknown). Check logs a refusal and nothing else. Remove logs its event also for
// a subject without a sheet.
//
// When an event cannot be recorded, a refusal keeps ErrInvalidCode and also
// matches audit.ErrNotRecorded, and a removal stands. Any other call fails with an
// error that matches audit.ErrNotRecorded and not ErrInvalidCode: Generate returns
// no code, the old codes are void and the subject holds a sheet that nobody has, so
// it generates again; Spend returns no fact, and the code stays spent unless the
// caller's transaction rolls it back.
//
// # What an application keeps
//
//  1. Generating and removing a sheet each need a fresh proof: a password alone
//     must not obtain new codes (NIST SP 800-63B-4). On an account without a second
//     factor, generating one also needs a proof of the mailbox, because a sheet
//     planted by someone who knows the password survives a reset. Both are
//     credential changes under the contract of package amr.
//  2. Spend an attempt of the sign-in's budget before Check or Spend.
//  3. Where a message must be queued before a code is burned: Check, queue, Spend.
//  4. Show the codes once, and neither cache nor log the response.
//  5. Tell the owner when a code is used and when a sheet is replaced (NIST SP
//     800-63B-4 section 4.6), and have them generate a new sheet after a use.
//  6. A recovery code is not a floor: it never raises what a sign-in requires.
//
// # Departures from the standards
//
// The digest is a keyed function and not a password hash. OWASP ASVS 6.5.2 and
// NIST SP 800-63B-4 section 3.1.2.2 ask for a salted password hash for look-up
// secrets under 112 bits, against an attacker who reads the database. Here that
// attacker also needs the key, which is not in the database, and cannot test one
// guess without it. A work-factor hash would cost one derivation per code on every
// attempt.
//
// NIST SP 800-63B-4 section 4.2.1.1 puts saved codes under the throttle of section
// 3.2.2, which counts consecutive failures. Only the windowed budget of the
// sign-in applies here: against 80 bits it never comes near a guess, and a
// consecutive cap would let anyone who knows the password destroy the sheet. The
// same section asks for a new code after one is used. None is issued here: a new
// sheet needs a fresh proof, and a code minted by using one would hand the next to
// whoever used it.
//
// # Limits
//
// No older format is verified: an application keeps its own verifier beside
// Normalise until those sheets are gone. An unused sheet found with a lost device
// stays valid until it is replaced.
package recovery
