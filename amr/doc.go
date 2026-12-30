// Package amr is the vocabulary of authentication methods, factor classes and
// credential state: which methods proved a sign-in, what each is worth, and
// which credentials a subject holds now. It verifies nothing, stores nothing
// and reads nothing.
//
// # Strength
//
// A session records which methods proved it. A [Policy] classifies that set
// and [Policy.Satisfies] says whether it reaches a [Requirement]. The verdict
// is derived from the methods every time it is needed and is never stored: a
// stored one goes stale.
//
// The policy fails closed: a method it does not classify counts for nothing,
// and an unset or undefined Requirement is never met.
//
// The set holds only methods this application verified itself. Never copy an
// upstream identity provider's amr claim into it: record a federated sign-in as
// [FED] alone. Freshness is a separate question from strength; see [Fresh].
//
// # Backing
//
// [Policy.Backed] answers another question: whether every method of the set
// still rests on a credential the subject holds. A method has a credential
// behind it or it is not a method: a step with none, such as an emailed code
// that slows a recovery down, never enters a set. An application's own method
// backs a session only once its [Factor] names an Input.
//
// [MFA] is part of the assertion that verified the user, and a set does not say which
// one that was. Backed cannot tell when it is gone: whoever takes a passkey out of the
// proofs takes MFA out too, unless another assertion gave it.
//
// A recovery code is a method only while its sheet is held, so an exchange that
// used a code does not replace the sheet before its session is minted. A
// session that rests on a sheet ends when the sheet is replaced or removed. The
// acting session is kept only by authenticating it again with the methods of
// the fresh proof that the replacement asked for, without the recovery code.
//
// # Suspension
//
// A credential in doubt, such as a passkey that may have been cloned, is
// suspended ([Inputs.Suspend]) and not left out. Left out, it would lower
// [CredentialState.Floor] to [AnyFactor], and a password alone would sign the
// subject in. Suspended, it still raises the floor and proves nothing. A
// subject whose only second factor is suspended cannot sign in; offer a way out
// that does not lower the floor on a password alone: recovery codes, another
// enrolled factor, or an operator who verifies the person and replaces the
// credential.
//
// A credential that merely takes no new proof for now, such as one throttled
// after wrong attempts, is a different case. Answer it as held, not suspended:
// whether the sessions it already proved go on is the rule of the package that
// owns it.
//
// # The credential-state contract
//
// The application answers [CredentialState]. The library cannot check that an
// answer is true or fresh; it relies on these rules.
//
//  1. Answer every kind and the epoch. A kind left at its zero value, or an
//     epoch of zero, is an incomplete state: it meets nothing, and it is a fault
//     of the reader, not a refusal of the subject. For a subject id that no
//     account holds, answer every kind with [NoneHeld] or [NotOffered] and a
//     constant epoch that is not zero, so that an unknown identifier is not
//     answered apart from a wrong password (CWE-204).
//  2. Read the writer, at one instant, never a replica or a cache that may lag.
//     Several statements need a transaction whose statements see one snapshot,
//     which READ COMMITTED does not give. A read error is an error, never an
//     empty state.
//  3. Held means usable as this subject's credential. One that waits for its
//     confirmation, such as a TOTP secret whose first code has not arrived, is
//     not held: it would raise the floor with nothing able to meet it. A
//     recovery sheet is held from its generation until it is replaced or
//     removed, spent codes included.
//  4. An id is new on every change to what it names. A password's is
//     [PasswordVersion] of a counter kept with the subject, not on a row that
//     can be deleted. A passkey's is its credential id with its creation
//     instant, because an authenticator chooses the credential id and may
//     choose it again. TOTP and recovery use the id of the secret and of the
//     sheet, and a federated link the id of its record, new on every linking. A
//     row id that the database may reuse is not such an id. An application that
//     cannot give a new id revokes the subject's sessions on that change itself.
//  5. Commit a federated link before reading the state for the sign-in that
//     names it. A sign-in without a link record has no proof and is refused.
//  6. Suspend a credential that is in doubt or that cannot be verified at
//     present; never omit it. Before lifting a suspension, revoke every session
//     of the subject, the requester's included, and lift it only once that
//     succeeded.
//  7. Revoke the subject's sessions on every credential change: every add,
//     change, invalidation and removal, keeping at most the acting session. A
//     rehash, a spent recovery code and a suspension are not such changes. Where
//     credentials and sessions share a database, commit both together. Where
//     they do not, record the revoke as owed in the commit that makes the
//     change, retry it until it is acknowledged, report the change as done only
//     then, and run an owed revoke before any further change to that subject's
//     credentials. Keep the acting session by authenticating it again with
//     methods that meet the floor of the new state. Where it already meets that
//     floor and added the credential itself, it may be kept with its own methods,
//     proofs and authentication time, which raises nothing it proves. A passkey
//     registration does not prove the key, so a subject's first passkey needs an
//     assertion before the acting session can be kept.
//  8. Raise the epoch with every credential change, in the unit that writes it
//     (or that records the revoke as owed), exactly once and by one, however
//     many credentials the unit writes. A change here is a password set,
//     change, reset, invalidation or removal; an enrolment or a removal of any
//     other credential; a link or an unlink; and a clone mark set or cleared. A
//     ceremony that finds a possible clone writes the mark itself, so raise the
//     epoch in the transaction that commits it. A rehash, a spent recovery code,
//     a passkey counter and an accepted TOTP step raise nothing. The epoch never
//     falls and is never zero for a subject: a set of ids returns to an earlier
//     value when what was added is removed again, and a number that only rises
//     does not. After a restore from a backup, revoke every session.
//
// # Persisted values
//
// The strings of [Method], the numbers of [Class], [InputKind] and
// [Requirement] ([Unmeetable] is 255), the 8 big-endian bytes of
// [PasswordVersion], and the epoch, written into a [Fingerprint] as 8 big-endian
// bytes, are stored by other packages and by applications and never change. A
// new credential kind is appended.
//
// # Out of scope
//
// No assurance level is computed or claimed: nothing here attests an
// authenticator.
package amr
