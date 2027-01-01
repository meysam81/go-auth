// Package hash hashes and verifies passwords under one policy value built at start-up.
//
// argon2id is written; bcrypt is read, so that existing rows keep working. The
// package never stores, looks up or changes anything, never applies a lockout or
// counts an attempt, never rewrites a stored string by itself, and never decides
// which minimum length a subject needs.
//
// Build one [Policy] per process: the bound on concurrent calls is per value, so
// two values double the memory it may take. A nil or zero Policy returns an error
// from every method and runs nothing. The bytes of a password stay the caller's:
// the package neither keeps nor changes them. A [Blocklist] is given a copy, which
// it must not keep.
//
// # Errors
//
// [Policy.Verify] and [Policy.Equalise] answer every refusal with [ErrMismatch]:
// a wrong password, an empty or over-long one, an unreadable stored string, and
// no stored string at all. [Policy.Check] and [Policy.Hash] refuse a password
// with a [RejectedError], which matches [ErrRejected] and carries the reason a
// person must be told. [Policy.ValidateImported] answers [ErrUnsupported].
//
// An error that matches none of the three is a failure of the infrastructure or
// a mistake in the call: a context that ended while the call waited for a slot
// or before its first run (errors.Is still finds context.Canceled or
// context.DeadlineExceeded), an error of the Blocklist, after which the
// password is not stored, or a MinRunes out of range. An error of the Blocklist
// that carries a sentinel of any package of this module but store.ErrNotFound
// is kept as text only. Error text names the failed check for logs, never the
// password or the stored string.
//
// # Setting a password
//
// Check refuses, in this order, a password longer than MaxBytes bytes, one that
// holds a NUL byte (bcrypt and many clients take it for an end or a repeat), one
// of fewer than MinRunes Unicode code points (a byte that is not valid UTF-8
// counts as one), and one the Blocklist refuses. There are no composition rules
// (NIST SP 800-63B-4 3.1.1.2). Hash runs Check to its end before it takes a slot,
// so an outage of a service behind the Blocklist stops no sign-in.
//
// NIST asks for 15 characters where the password is the only factor and allows 8
// where it is one of two. The application knows what the subject holds, so it
// passes MinRunes. When a subject drops its last second factor, count the code
// points at the next password sign-in, the only time the password is in hand.
//
// # Stored strings
//
//	Written by        Exact form
//	Hash, NewEncoded  $argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<tag>
//	imported only     $2a$, $2b$ or $2y$, a two-digit cost, $, 53 characters of ./A-Za-z0-9
//
// A written string has 16 random salt bytes, a tag of 32 bytes, standard base64
// without padding, and decimal numbers without leading zeros.
//
// Verify reads a string only if it has exactly one of these forms. For argon2id:
// at most 255 bytes; v=19; m, t and p in that order and no other parameter; p
// from 1 to 16, t from 1 to 10, m from 8p to MaxStoredMemoryKiB; a salt of 8 to
// 64 bytes and a tag of 16 to 64, in canonical base64. For bcrypt: 60 bytes, a cost
// from 04 to 15 and the two unused bits of the last character zero, because bcrypt
// compares the tag as text and no password matches a tag that has one set. Anything
// else is unreadable: it answers like a wrong password and no KDF runs with its
// parameters. To see such a row, call ValidateImported after a mismatch and log the
// result.
//
// NeedsRehash is true for every bcrypt match but one (below), and for an argon2id
// match whose m, t, p, salt length or tag length differs from what Hash writes
// now, in either direction. An operator who wants stronger imported strings kept
// raises Params.
//
// # The work of a call
//
// The runs a call makes depend on the stored string and on the length of the
// input, never on whether the password matches. One attempt has fixed places, each
// filled once, in this order: an argon2id run at Params, one for each set of
// [StoredAlso], and, under [ImportBcrypt], a bcrypt run at dummyCost.
//
//	Input                              At Params         StoredAlso places          bcrypt place
//	argon2id as Hash writes it         the string        dummies                    dummy
//	argon2id at a listed set           a fresh string    the string, dummies        dummy
//	bcrypt                             a fresh string    dummies                    the string
//	any other readable argon2id        a fresh string    dummies                    dummy, then the string
//	unreadable, none, and Equalise     dummy             dummies                    dummy
//	empty, or longer than MaxBytes     nothing           nothing                    nothing
//
// The fresh string is the password under a new salt, which is how NewEncoded is
// made. The result of a dummy is discarded. Under [NoBcrypt] there is no bcrypt
// place and a bcrypt string is unreadable.
//
// Every bcrypt run gets the first 72 bytes, and a longer password never matches a
// bcrypt string (the class of CVE-2025-22228). A string from a writer that cut a
// longer password at 72 bytes therefore refuses its owner, who resets;
// ValidateImported cannot find it.
//
// Input to which bcrypt gives the key of a shorter input never matches a bcrypt
// string. bcrypt puts a NUL after its input and repeats the whole to 72 bytes, so
// the password, a NUL and the password again has the key of the password, and NUL
// bytes alone have the key of the empty password. One input at most therefore
// matches a bcrypt string, and none matches the string of an empty password.
// ValidateImported cannot find that string either.
//
// A password that really holds a NUL still matches the bcrypt string made from it,
// and reports no rehash, because Check would refuse to set it.
//
// One slot of Concurrency covers a whole call, its runs made one after another. A
// call refused for its length takes no slot. A client that hung up while queued
// costs no KDF; a call whose runs have started finishes them.
//
// So an unknown identifier, a subject without a password, an unreadable string, a
// current string, one at a listed set and a bcrypt string at dummyCost cannot be
// told apart by time. A string that no place matches can, until the next
// successful sign-in rewrites it: argon2id at parameters that are not listed, or
// at Params with another salt or tag length, and bcrypt at a cost other than
// dummyCost. Set dummyCost to the cost most rows have, and list the parameters
// the imports use. What the application does around the call is its own.
//
// # The two writes of the application
//
// The password string and a password version sit on the subject's own row and take
// two writes, each one atomic step judged by its affected-row count:
//
//	rehash
//	  UPDATE subjects SET password = :new WHERE id = :id AND password = :old
//	set, change, reset, invalidation, removal
//	  UPDATE subjects SET password = :new, password_version = password_version + 1 WHERE id = :id AND password_version = :v
//
// Each write of the second kind also raises the subject's credential epoch
// (package amr) in the same unit. A rehash changes the string and nothing else.
// The version never restarts, also not when a password is removed and set again.
// authtest/hashtest is a suite for both.
//
// # Signing in
//
//  1. Read the session fingerprint first, then the string and the version in one read.
//  2. Call Verify, or Equalise where there is no such identifier, where the
//     subject has no password, and past the stop of the attempt budget, where the
//     stored string is never compared. An attempt the budget has blocked calls
//     neither: it is answered before the account is looked up.
//  3. Answer and count a password the application has invalidated exactly as
//     ErrMismatch. Any other answer confirms a leaked password.
//  4. Apply every other refusal of the account only after a match. Before it, the
//     refusal tells a stranger that the account exists.
//  5. Write NewEncoded after that, after the attempt is counted as a success, and
//     before a second factor is asked. Past the sign-in ceiling write nothing: a
//     write there happens only for a right password.
//  6. The rehash fails closed. Unless one row changed without an error, read the
//     row again. Go on only if the version is the one verified, the string is
//     unchanged or Verify accepts the new one, and the account checks pass.
//  7. Bind the session to the version of the row the sign-in went on with. After
//     the store is restored from a backup, revoke every session: a version may
//     come round again.
//
// # Setting, changing, removing and resetting
//
//   - A signed-in person proves first: the current password, under a budget of its
//     own, and a second factor where there is one. Without a password, a sign-in is
//     no proof, however recent: the proof is a passkey assertion that verified the
//     user, or the mailed single-use link of the reset path, which sets a first
//     password and never creates or removes a factor.
//   - Call Hash outside any transaction. A reset checks its token without spending
//     it and reads the version before Hash, so a bad token costs no KDF and a
//     refused password leaves the link working.
//   - In one transaction, invalidate the reset tokens, write on the version read
//     before the proof, raise the epoch and end the other sessions. No row changed
//     refuses the whole change. This holds for an operator's write too.
//   - A reset does the same in one transaction that locks the account row first, as
//     every change of credentials does, and consumes its token: of concurrent
//     callers one wins. It ends every session. It also serves an account without a
//     password.
//   - Stores that cannot share a transaction go in this order: consume (a reset),
//     invalidate, write, revoke. The commit of the write records that the revoke is
//     owed; retry it until it is acknowledged, and before any further change of the
//     subject's credentials. Report the change as done only then. Every error, and a
//     write that changed no row, fails the request.
//   - Tell the subject at an address on record.
//   - Where registration answers a known address like a new one, both call Hash,
//     with a NewPassword built from the request alone. An attempt budget stands in
//     front, because registration reaches the KDF without a password to guess.
//   - A bulk import calls ValidateImported on every string. Verify and a rehash
//     never apply Check.
//
// # Changes take two releases
//
// During a rolling deployment, or after a rollback, an older instance reads what a
// newer one wrote. Each change below is safe to roll back by one release, not by
// two.
//
//   - From another writer to argon2id: first verify with Policy, still set with the
//     old writer and write no NewEncoded; then set with Hash and write the rehash.
//   - New Params or a larger MaxBytes: first raise MaxStoredMemoryKiB and MaxBytes,
//     and go on refusing to set a longer password; then change Params, list the old
//     set in StoredAlso and accept longer passwords.
//
// A set stays in StoredAlso until no string uses it, or until the operator accepts
// that the remaining accounts can be told apart by time. Lowering
// MaxStoredMemoryKiB locks out the owners of the strings above the new value, and
// NoBcrypt locks out the owners of the bcrypt strings that remain.
// ValidateImported over the column finds the strings before a release does.
// Lowering MaxBytes locks out whoever has a longer password, and nothing stored
// shows who that is.
//
// # What remains
//
//   - Concurrency times MaxStoredMemoryKiB is the least memory a hostile set of
//     rows can claim: memory that is used and not yet collected comes on top.
//   - Waiting callers are not bounded, so a request carries a deadline and an
//     attempt budget sits in front.
//   - Whoever can write the stored string can set a password.
//   - A bcrypt string made from the form password, NUL, password is matched by the
//     single password alone, not by the form it was made from.
//   - The bytes given are the bytes hashed. An application that normalizes Unicode
//     does so before every call, from its first password.
//
//nolint:misspell // Equalise is the published name of a method
package hash
