// Package challenge holds a second-factor or step-up exchange in a typed store: spend before compare.
//
// A challenge is the record of an exchange that needs one more proof: the second
// factor of a sign-in, a proof for one action of a live session, or a recovery
// exchange. The package spends an attempt before anything is compared, budgets
// attempts per subject and class, and applies one rule to decide that the proofs
// are enough. It never verifies a credential, never sends a message, never mints
// a session and never keeps a session "elevated": a completed challenge
// authorizes the request that completed it and nothing later.
//
// The record is a typed store and no store.Flow. A flow is taken once; a
// challenge survives several attempts, counts them, and moves forward by
// compare-and-set.
//
// Every [Manager] method on a nil or zero Manager returns an error. Stores are
// passed per call. Every method that records or compares a time takes now,
// truncated to the microsecond before it reaches a store, and refuses a zero one.
// A thing is valid until its expiry, not at it.
//
// # The exchange
//
//	Start         after the first proof: writes the record, hands out a token
//	Peek          reads it and spends nothing
//	Open          spends an attempt; compare the proof after it returned
//	OpenRecovery  the same for a recovery code and the steps after it
//	Recheck       before a step writes a credential
//	Advance       records a step and rotates the token; the old one is dead
//	Complete      consumes the challenge when the rule is met
//	SpendOneShot, CompleteOneShot
//	              a step-up whose proof arrives with the action itself
//	Discard       drops every open challenge of a subject
//
// An endpoint says what it serves with [Expect]. A challenge of another class,
// action, session or stage is refused, and costs no attempt. The zero Expect
// refuses everything.
//
// # Which budget a call spends
//
// Each counter is named (subject, class, session) and takes the Window of the
// budget whose limit it applies. There is one attempt count per challenge, and
// the call decides which PerChallenge it is compared with.
//
//	Call          Accepts                            Counters charged, in order, and their limit             PerChallenge
//	Open          SignIn, FederatedSignIn            (subject, the class, none): PerSubject of the class      the class
//	Open          StepUp                             (subject, StepUp, session): PerSession; then
//	                                                 (subject, StepUp, none): PerSubject                      StepUp
//	OpenRecovery  SignIn, FederatedSignIn, Recovery  (subject, Recovery, none): PerSubject of Recovery        Recovery
//	SpendOneShot  no record                          as Open of a StepUp                                      none
//
// Peek compares the count with the PerChallenge of the class of the record. A
// window is fixed: it starts at the first attempt after the previous one ended,
// and later attempts do not extend it, so up to twice the limit passes across one
// boundary. OpenRecovery while Recovery is [Unused], and SpendOneShot while
// StepUp is, are programming errors. A live record of a class that is Unused in
// this process, as another release beside it may write, is refused.
//
// # The recovery slot
//
// A subject has at most one open challenge per class and session. An Advance that
// records a proof of kind amr.RecoveryInput on a sign-in moves the record to
// class [Recovery] and replaces an older one there. A later sign-in then creates
// its own record beside it and does not destroy an exchange whose code is
// already spent. Only a spent code makes such a record: Start refuses the class,
// and a step that proves nothing moves none.
//
// # The rule
//
// [Manager.Satisfied] is true only when all of these hold: methods is not empty;
// the credential state is complete; every recorded proof is still held and not
// suspended, and backs its method; and the methods meet the floor of the state.
// A subject who holds a second factor therefore needs a first factor and a
// possession factor, or one WebAuthn assertion that verified the user. A security
// key that only tested presence is one factor. A subject who holds no second
// factor needs any one factor, as at first enrollment. The recovery code of the
// application counts as possession only if its policy says so, with
// amr.RecoveryInput as Input. Recheck applies the first three and not the fourth.
//
// The rule is the floor only. An application whose admission asks for more checks
// that with amr.Policy.Satisfies over the recorded and new methods before it
// calls Complete.
//
// # After ErrProofRequired
//
// Nothing is written, the attempt stays spent, the token stays current, and the
// same [Attempt] may be passed to Advance. A proof that needs a second request, a
// password then a security key, is therefore Complete, then Advance with
// Step.Proven, then Open and Complete with the second proof. A one-time code
// already accepted is recorded by that Advance and never presented again.
//
// A [OneShot] and every copy of it complete once and give back one attempt. A
// completion that ends in ErrProofRequired does not use it up.
//
// # Errors
//
// A bad, unknown, expired, superseded, consumed, unexpected or exhausted
// challenge is [ErrInvalidChallenge], and so is a step or completion that lost its
// compare-and-set. A full counter is a [*LockedError], which matches [ErrLocked].
// A rule that is not met, and a method that is recorded already (mfa excepted), is
// [ErrProofRequired]: a second code of one sheet is not a second proof. A failure
// matches exactly one of the three.
//
// Everything else matches none of them. A failing store, and a store that answers
// a record or a receipt that breaks the contract, is an infrastructure failure
// that grants nothing and refuses nobody. So is a spend whose record is not the
// one found, does not count the attempt or is past the limit of the budget, and a
// record with a proof of a kind this release does not know. An error of a store
// that carries a sentinel of any package of this module but store.ErrNotFound is
// kept as text only, also where it comes beside that one from Find. A programming
// error reaches no store and records no event: a missing or oversized field
// (Subject and Session 1 to 255 bytes, Action 128, Stage 64, Facts 2 KiB), Action
// or Session on a sign-in or missing on a StepUp, a [Proven] without a method,
// without a credential or with a method the policy does not classify with the
// kind of its proof, mfa without hwk or swk, a federated method on a SignIn or a
// StepUp or none on a FederatedSignIn, a recovery code at Start or, for a
// sign-in, on an attempt of Open, any other proof on an attempt of OpenRecovery
// before a recovery code is spent, a step that changes nothing, a credential
// state that is not complete.
//
// Three of these keep a budget or a factor honest. A recovery code that opened a
// challenge would never have met the Recovery budget. A one-time code taken on
// both kinds of attempt could be guessed on two budgets. A step-up is proved with
// the application's own factors, not with what an identity provider asserted.
//
// # Order of operations
//
//  1. Read the credential fingerprint as soon as the subject is known, before any
//     credential of that subject is read, and pass it as Since. A credential
//     changed while the exchange is open then refuses the mint.
//  2. After a first proof, decide with the state: if Satisfied is true, or the
//     admission of the application waives the floor for this federated sign-in,
//     mint at once; otherwise Start. An application that cannot read the state
//     answers a server error and does neither. The class follows from the methods:
//     FederatedSignIn when one of them is federated.
//  3. Every Proven was verified for the subject of the challenge. Proven names no
//     subject, and two subjects can hold the same password version, so the
//     package cannot check this.
//  4. Open before comparing anything, or a guess is free.
//  5. A sign-in endpoint passes ExpectSignIn, a step-up endpoint ExpectStepUp with
//     the action it is about to perform and the family of the request's own
//     session.
//  6. A passkey as second factor: Peek, then begin the ceremony with
//     [Record.Binding] as its purpose; on the response Open, finish the ceremony
//     for the same purpose and subject, then Complete with the methods and the
//     proof it returned, unchanged. A one-shot has no record: the same order holds
//     with [OneShotRequest.Binding], so the action is known when the options are
//     issued. Neither string is written by hand, and the application never builds
//     a passkey proof: its id is more than the credential id.
//  7. A step-up settles its first step before it verifies a one-time code, because
//     wrong codes count toward a permanent disable of the authenticator. It uses
//     the application's own factors. A sign-in is never a proof, however recent:
//     not the time of the session, not what an identity provider asserted, and no
//     method or proof the acting session records. An account with a password
//     proves it, behind a limiter of its own that is no sign-in budget, and only
//     then a code; before totp.Verify, recovery.Check or recovery.Spend it asks a
//     second limiter, keyed on the subject. An account without a password is never
//     stepped up on a factor alone, a passkey assertion that verified the user
//     excepted: the person first sets a password through a mailed single-use link,
//     which never creates or removes a factor.
//  8. Read the state after the proof and pass it to Complete. Complete checks every
//     recorded proof against it, so a password changed or a passkey removed since
//     Start refuses the exchange.
//  9. A refused completion does not undo what a step already wrote, so a step that
//     writes a credential, a pending enrollment included, checks first. Where
//     credentials and challenges share a database, one transaction locks the
//     application's own row of the subject, as every change of a credential of
//     that subject does before it takes the lock of the session store, calls
//     Recheck, writes, calls Complete if it is the last step, and rolls back when
//     either refuses. A totp.Confirm in that transaction commits on ErrInvalidCode
//     and ErrLocked: rolled back, the wrong guess is not counted. Where they do
//     not, call Recheck immediately before the write. If Complete then refuses,
//     delete a passkey just registered, which would otherwise sign in alone; keep
//     a secret just confirmed, because removing it would lower the floor for
//     whoever holds the password; and tell the owner. Recheck refuses a step-up
//     that has recorded no proof yet, because nothing backs an empty set: Advance
//     with the first proof before a step that writes.
//  10. Stages guard exchanges of several steps. The first Advance sets a stage and
//     every later endpoint names it with [Expect.At]; one that does not cannot
//     open the challenge. The package does not order stages: the endpoint of a
//     stage does only the work of that stage, and only the last calls Complete.
//     The recorded methods can meet the rule before the last stage.
//  11. A recovery code is spent and recorded together: where the stores share a
//     database, in one transaction with the Advance that records it, rolled back
//     when Advance fails. A sign-in that replaces the record between the two would
//     otherwise burn the code.
//  12. A step that proves a method gives back its attempt and resets the attempt
//     count of the challenge. A step without one, a mailed code checked or a
//     message sent again, does neither, so repeating it is bounded.
//  13. Mint after Complete. A crash between the two costs a new sign-in; the other
//     order would let one proof mint twice. A fault after a proof was spent (a recovery
//     code, a mailed link, a hand-off code, a flow) likewise costs that proof and gives
//     no session: the person starts again with another.
//  14. A step-up authorizes the request that completes it. Perform the action in
//     that request. Pass the completion to session.Reauthenticate when the token of
//     the session is to be renewed, and always after a change of a credential that
//     keeps the acting session. If a passkey verified the user in it, name that
//     passkey as UserVerified of the request, or the session does not gain MFA.
//  15. Before spending, answer from the state an account that cannot finish: one
//     without a password that offers no passkey that verifies the user, and one
//     whose every second factor is suspended with no recovery code left. The first
//     is offered the mailed link that sets a password, once it has a verified
//     address; a new password does not help the second. A request that cannot
//     succeed must not use up the budget of one that can.
//  16. Call Discard on every change of a password, every replacement of a recovery
//     sheet and every removal of a factor made outside the exchange concerned, and
//     when something that is no credential changes, such as the address a mailed
//     code went to. An exchange that changes a credential named in its own proofs
//     cannot complete afterwards: it calls Recheck, writes, calls Discard and sends
//     the person to sign in.
//
// Start, Open, OpenRecovery, SpendOneShot and CompleteOneShot take a store that
// commits on its own, whatever becomes of the request: an attempt that rolls back
// with it is a guess nobody counted. Complete may ride the transaction that
// performs the action, so that the challenge is spent only if the action commits.
//
// # The store
//
// The comment of each [Store] method gives its contract, its SQL shape and its
// shape without transactions. Create writes every column, to an empty value too,
// and an empty field of an Advance replaces the old value like any other: a column
// that kept its old value would let a new token stand for another action or stage.
// Seven methods are raced, by callers and by the suite of authtest/challengetest:
// Create, Spend, Advance, Consume, Charge, Refund and Discard.
//
// # Persisted formats
//
//	Hand-off token  32 random bytes, base64url without padding, 43 characters; held by the client only
//	Stored token    keyring.Digest of the token string under purpose challenge.token
//	Challenge id    16 random bytes, base64url, 22 characters
//	Class           SignIn 1, FederatedSignIn 2, StepUp 3, Recovery 4; 0 is never stored
//	Instants        microseconds
//
// The token carries no claim and is not signed: the record is the source of truth.
// Dropping a key of the ring ends the challenges opened under it. A store may
// delete records whose HardExpiresAt is past, and counters whose window has ended.
//
// # Events
//
// challenge_started from Start; challenge_completed from both completions;
// challenge_refused with a reason: malformed (the shape of a token), unknown,
// input (what the endpoint expects), used (no attempt left, or the
// compare-and-set was lost), locked, factor_required and credential_changed
// (Recheck). A refusal of a budget names the class of that budget. A refusal whose
// event cannot be recorded keeps its error and also matches
// audit.ErrNotRecorded. A start or a completion whose event cannot be recorded
// fails: Start removes the record it wrote, a completion returns nothing.
//
// # Residual risks
//
// A person who holds the password can fill the sign-in budget of the subject every
// window and keep the owner out of the second step, supersede the owner's open
// sign-in by signing in again, and fill the recovery budget on purpose. Passkey
// sign-in stays open, and LockedError names the subject so that the application
// can tell the owner. A person who holds a session can fill the step-up counter of
// that session and, from several stolen ones, that of the subject. No method
// clears a counter: a full budget stays full until its window ends. There is no
// email or SMS factor, a mailed code being a stage and never a method, and no
// "remember this device".
//
// The authtest/challengetest package proves a [Store] and has one in memory.
package challenge
