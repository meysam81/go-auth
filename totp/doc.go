// Package totp enrolls and verifies RFC 6238 codes with a durable replay guard.
//
// A secret is pending until a code proves possession, each time step is accepted
// once, and consecutive failures disable the secret. The package draws no QR
// code, hands a store nothing but sealed secrets and never decides who may
// enroll or remove one. It signs nobody in: it returns the fact that a code
// proved, and the application decides what that is worth.
//
// # Construction
//
// Every field of [Config] is required and has no default; [New] refuses a zero
// or out-of-range value. Every method of a nil or zero [Manager] returns an
// error, and so does every method given a nil store, a zero now, or a subject
// that is empty, longer than 255 bytes, not valid UTF-8 or holding a NUL byte.
// These errors match no sentinel, and the store is not called.
//
// The store is passed per call. So is now, which is truncated to the
// microsecond, the precision a store keeps. A thing is valid until its expiry,
// not at it.
//
// # The profile
//
// It is fixed: HMAC-SHA-1, 6 digits, 30-second steps counted from the Unix
// epoch, the current step and one on either side (RFC 4226, RFC 6238). This is
// what authenticator apps implement, and a configurable profile is a way to
// enroll a secret that then never verifies. All candidates are computed and
// compared in constant time with no early exit, and the highest matching step
// wins, so that the guard retires every step the code could stand for. An
// instant before the epoch matches nothing.
//
// A presented code is at most 64 bytes. Spaces and format characters are
// removed, because apps display "123 456", and what remains must be six ASCII
// digits. The guard is keyed on the time step and never on the string, so a
// respaced code is the same code.
//
// # The order of a verification
//
//  1. A malformed code is refused and writes nothing: it cannot be a guess.
//  2. The current record is read. None is [ErrInvalidCode]. A disabled one, or
//     one with no attempt left under the present MaxFailures, is [ErrLocked].
//  3. The secret is opened. One that does not open is a fault of the store or of
//     the ring, never a wrong code.
//  4. The attempt is counted, before anything is compared, so that concurrent
//     guesses cannot pass the cap. One that found no place is ErrInvalidCode.
//  5. The code is compared. No match is ErrInvalidCode, or ErrLocked when this
//     attempt was the last one allowed.
//  6. The step is accepted. A step already used, or a record that changed, is
//     ErrInvalidCode. A success clears the count.
//
// [Manager.Confirm] follows the same order on the pending record. It then seals
// the secret again as an enabled one and stores it with the matched step, so the
// confirming code cannot be used a second time. Failures on a pending record
// never touch the current one. A record that another Confirm has just promoted is
// the current one, and a late attempt at it counts there. So a Confirm whose
// attempt took the last place and did not succeed reads Current once more, to
// learn whether it disabled that record. The read does not end with the request.
//
// The answers do not tell a subject without an authenticator from a wrong code,
// but the time does: nothing is compared for the former. It is not equalized,
// because the caller has already proved a first factor.
//
// # Disabled is not absent
//
// [FingerprintInputs] answers a disabled record as held. The account still needs
// two factors, so a password alone does not sign in; no new proof can be made
// from the secret; and the sessions it already proved go on. Failed guesses show
// that someone is guessing, not that the secret is known, and ending sessions on
// them would let whoever holds the password sign the owner out.
//
// It can be enrolled over. Every enrolment gets a new id, so once a confirmed
// enrolment replaces a secret, every session minted while the old one was held
// stops verifying.
//
// # Clocks
//
// Two instances may disagree about the time, and a clock may be set back. A step
// is accepted once whatever the clocks say, and the stored step never falls. A
// clock that runs behind therefore refuses codes until it passes the last
// accepted step, and those refusals count as failures.
//
// # The store
//
// [Store] holds at most one pending and one current record per subject, and
// [Importer] is what [Manager.Import] needs. Each method states its atomicity,
// its SQL shape and its shape without transactions. The suite that proves a
// store is authtest/totptest. It races CountAttempt, AdvanceStep, Enable, Reseal
// and Insert.
//
// CountAttempt and AdvanceStep are committed when they return, whatever happens
// to the request: a failure that rolls back is a free guess, and a step that
// rolls back is a replayable code. Give Verify a store outside the request's
// transaction. Confirm counts too: give it such a store, or commit the
// transaction when it answers ErrInvalidCode or ErrLocked. A Delete may ride a
// transaction.
//
// A store that fails is never "not enrolled". Its error comes back wrapped and
// matches no sentinel of any package of this module but store.ErrNotFound, whatever
// it carries: a removal that failed does not read as one that stands. From Import,
// store.ErrDuplicate is an answer, unless another sentinel is beside it. A record
// that breaks a rule of the contract is a fault of the same kind.
//
// # Persisted formats
//
//	sealed secret  keyring.Sealed under totp.secret, over the raw bytes, with the
//	               associated data keyring.Frame(subject, record id, state byte)
//	state byte     1 for the pending record, 2 for the current one, disabled
//	               included
//	record id      16 random bytes in base64url
//	State          1 pending, 2 enabled, 3 disabled; 0 is never stored
//	secret         20 bytes when written; 16 to 64 are accepted
//	LastStep       Unix seconds divided by 30
//	URI            otpauth://totp/{issuer}:{account}?secret=...&issuer={issuer}
//	               &algorithm=SHA1&digits=6&period=30, percent-encoded
//
// A secret copied to another subject or another record does not open, and a
// pending secret does not open as an enabled one. The state, the count and the
// last step are plain fields the store is trusted with.
//
// # Rotation
//
// A key reaches every instance before it becomes active: an instance without it
// cannot open what another one sealed. Removing a key loses the secrets sealed
// under it, so run [Manager.Reseal] over every subject first. It answers nil only
// when no secret of the subject needs an older key. A secret that changed while
// it ran is an error that asks to run it again. A store that fails ends it: the
// secret after that one is not tried.
//
// # Events
//
// totp_enrolled, totp_confirmed, totp_verified and totp_removed name the
// subject. totp_refused adds malformed, replayed, locked, or unknown for no
// record, an expired pending one, a wrong code and a record that changed before
// the attempt was counted or the secret enabled. One that changes later in Verify
// is logged as replayed: AdvanceStep answers both alike.
//
// totp_disabled is logged whenever a call took the last place of the current
// record and did not then clear the count, whether its code was wrong, replayed,
// or right and lost to a store that failed. Reseal and Import log nothing.
//
// When an event cannot be recorded, a refusal keeps its sentinel and also matches
// audit.ErrNotRecorded; a disabling stands. A Confirm in the last place that
// cannot read back whether it disabled the current record adds
// audit.ErrNotRecorded too: to the refusal, or to the error of a failed Enable.
// Any other call fails with an error that matches audit.ErrNotRecorded and
// neither sentinel. Enrol then returns no secret and Verify no fact. Confirm
// returns no fact, and the enrolment stands: undoing it would leave no factor or
// restore a secret that was replaced. A removal stands; in the caller's own
// transaction, the caller commits it.
//
// # What an application keeps
//
//  1. Enrolling, replacing and removing an authenticator each need a fresh proof,
//     or a stolen session plants or drops a factor. The first second factor of an
//     account also needs a proof of its mailbox: otherwise someone who knows only
//     the password plants one that a reset does not remove, and the owner is
//     locked out.
//  2. Spend an attempt of the sign-in's own budget before Verify. The cap here is
//     per secret and lasts; that budget is per window. Verify no code before the
//     password, or a session alone can disable the secret, and do not step up an
//     account without a password on a code.
//  3. Enrol returns the secret once. The response that carries it is neither
//     cached nor logged.
//  4. Confirm, Remove and Import are credential changes, under the contract of
//     package amr: raise the epoch in the same unit, revoke the subject's other
//     sessions and move the acting one.
//  5. The reader of the credential state returns an error of Current as an error,
//     and answers no record only for store.ErrNotFound.
//  6. After Remove leaves no second factor, decide what becomes of the recovery
//     codes. Clear a placeholder that a migration left in the same unit, and
//     refuse a removal that would leave only second factors that cannot prove
//     anything.
//  7. On totp_disabled, tell the owner: someone holds the first factor. The event
//     is lost if the process dies between the count and the comparison, so the
//     settings page also shows a Disabled state from Current.
//  8. The first enrolment leaves the subject with recovery codes. A disabled
//     secret keeps the need for two factors, and without a passkey or a code
//     there is no way in.
//
// # Limits
//
// One step on either side means a code is usable for up to 90 seconds. RFC 6238
// section 5.2 permits one step for delay; OWASP ASVS 6.5.5 asks for 30 seconds.
// The window keeps people with a drifting phone clock in.
//
// Whoever holds the first factor can spend the attempts and disable the secret;
// NIST SP 800-63B-4 section 3.2.2 requires the disabling. The owner signs in by
// another factor and enrolls again. A subject with none is locked out until an
// operator has verified the person and called Remove.
//
// A change of the record that races the count of a Confirm can leave a disabling
// unlogged, or logged twice.
//
// SHA-256, eight digits and other periods are left out, because apps support
// them unevenly. TOTP does not resist phishing.
package totp
