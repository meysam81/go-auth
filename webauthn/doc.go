// Package webauthn is a thin, opinionated layer over go-webauthn: it decides
// what is allowed, binds every ceremony to its purpose, and owns the checks
// go-webauthn leaves to its caller.
//
// The package never sees a user record. A subject is an opaque string the
// application chooses, and credentials and user handles live in the stores the
// application supplies. It never mints a session, and a registration proves
// nothing about who is signed in: no signature of the new key is checked.
//
// # What a response must be
//
// A Finish reads the PublicKeyCredential.toJSON() of a browser and nothing looser.
//
// Origins are compared byte for byte with the configured ones, before go-webauthn
// compares them its own way, which ignores letter case, a default port, a path, a
// query, a fragment and user information. [New] refuses an origin that no browser
// sends.
//
// Every base64url member has one spelling: no padding, no white space or line
// break, no non-zero trailing bits. toJSON() sends it that way; client code that
// encodes by itself must do the same.
//
// No Finish accepts a response whose clientExtensionResults carries key
// material: PRF results (prf.results) or hmac-secret output (hmacGetSecret).
// A client may keep that output as an encryption key of its own, so a server
// must never receive it, whatever go-webauthn's unsolicited-output policy
// would decide. Names match under Unicode simple case folding
// (strings.EqualFold), the rule encoding/json uses to bind names, and every
// duplicated name counts. Only the top-level clientExtensionResults member is
// inspected: key material anywhere else in the response is ignored by
// go-webauthn and never stored. A response that holds clientExtensionResults
// more than once is refused whatever the copies hold, since go-webauthn would
// read only the last. Such a response is ErrInvalidCredentials, and it
// consumes the flow, unless it is over 64 KiB, which is refused before the
// flow is read.
//
// Every Finish refuses extension output its ceremony did not request, so a
// client must post a clientExtensionResults holding only the outputs the
// ceremony requested: credProps at registration, none at sign-in or step-up.
// No ceremony requests the prf or hmac-secret extension, so a response
// holding a prf, hmacCreateSecret or hmacGetSecret member is refused even
// when the member carries no key material. PublicKeyCredential.toJSON()
// includes every output, so a client that evaluates either extension must
// delete the prf, hmacCreateSecret and hmacGetSecret members before it posts
// the response.
//
// # What a registration may bring
//
// No attestation is requested, and none is accepted: only the format none with an
// empty statement, or packed self attestation without an AAGUID, which a client
// passes through unchanged and whose statement is dropped unverified. So no parser
// of certificates or TPM structures ever runs on client input. An RSA key has 2048
// to 8192 bits: below, it is weak; above, each verification costs the server more
// than whoever registered the key pays for it. An Ed25519 key is not a point of
// small order, zeroed bytes among them: under one, a signature made of public
// values verifies, so whoever knows the credential id could answer for its owner.
//
// The upper bound and the order also hold for a key that is already stored, from
// an earlier release or an import. Its assertions are ErrInvalidCredentials, with
// the reason input in the event and "stored ... key" in the error's text, and
// record nothing. The other credentials of the subject still sign in. The
// credential stays held, in [FingerprintInputs] too, so the floor does not fall:
// the application deletes it as it removes any other, and the owner registers a
// new one.
//
// # What an assertion is worth
//
// Verified.UserVerified is the flag of the assertion. Verified.Methods holds mfa
// only when the credential's UVInitialized was true as well, which a registration
// that verified the user sets, and otherwise only a second-factor ceremony begun
// with TrustUserVerification. A key registered without a PIN and then stolen can be
// given one by the thief, and would else pass for two factors. The cost: such a
// credential signs in as one factor until its owner has once used it beside the
// password.
//
// A credential created conditionally, which asks nobody for anything, is stored
// [Unconfirmed]. Its assertions verify, and [FingerprintInputs] answers it as held
// and suspended: it proves nothing until the application has confirmed it, behind a
// step-up it cannot satisfy itself and an assertion of that very credential.
//
// The signature counter of a device-bound credential must advance past a non-zero
// stored one; one that does not marks the credential, which stays refused until the
// application clears the mark. The mark is written even when the client hangs up:
// the request's cancellation does not reach the store's MarkCloneSuspected, which
// has ten seconds of its own. A backup-eligible credential is copied between
// devices by design and is never marked; its counter never falls in the store, and
// the event says that it did not advance.
//
// The backup eligibility of an [ImportedVersion] credential was never recorded. An
// assertion records it and adopts the credential, but not when the stored counter
// is not zero and the assertion claims backup eligibility: then the counter and the
// last use are recorded, and UVInitialized as for any credential under
// TrustUserVerification, but the credential keeps its version and its stored backup
// flags and is judged as bound to its device, so that a copy of its key cannot exempt
// itself. The cost: a synced passkey that was imported with a non-zero counter stays
// judged so.
//
// # Events
//
// Every ceremony that is decided leaves one event with the [audit.Logger] New
// requires, which names the subject where it is known and never a credential by its
// own id (audit.CredentialRef); only webauthn_refused names the purpose. A registration
// is logged before the credential is inserted, because the store
// has no delete: a credential never exists without its event. An Insert that then
// finds the id taken is followed by a refusal. An assertion is logged after it is
// recorded, and a clone suspicion after the mark. When an event cannot be recorded,
// a success returns nothing but an error that matches audit.ErrNotRecorded alone,
// and a refusal keeps its own sentinel and matches that one as well. An
// infrastructure failure and a programming error leave no event.
//
// # What the application does around a ceremony
//
//   - Put every Finish behind a check of the request's own origin. A flow is not
//     bound to a browser, so an attacker's own assertion, posted from another site,
//     would sign the victim in to the attacker's account.
//   - Raise the subject's credential epoch (package amr) with every registration,
//     every removal and every clone mark set or cleared, in the unit that writes it,
//     and revoke the subject's other sessions with every registration and removal.
//   - Enroll behind a step-up, with a purpose that names the session, so that a
//     stolen session plants no key. A subject's first second factor also needs a
//     proof sent to a verified address, or whoever knows the password plants one that
//     a password reset does not remove.
//   - Remove behind a step-up, and never leave a subject with nothing but suspended
//     second factors.
//   - Commit the transaction around an assertion on [ErrCloneSuspected], or write
//     the mark again after a rollback, and tell the owner of a new mark. Begin that
//     transaction with a context that outlives the request: database/sql rolls back
//     one whose context ends. To clear a mark, step up with something else, revoke
//     every session of the subject and clear only when that succeeded.
//   - Turn [ErrUnknownCredential] into the browser's signalUnknownCredential only
//     while the credential store is known to be complete. After a restore it would
//     make browsers delete passkeys that work.
//   - Cap the credentials of a subject, ten to twenty is ample: every ceremony loads
//     all of them. Rate-limit BeginPasskey, which anybody can call and which writes a
//     flow.
//   - Pass a FlowStore outside any transaction that is rolled back on failure, or
//     take the flow first with [store.TakeFirst].
//
// # Errors
//
// Every verification failure matches exactly one of ErrInvalidCredentials,
// ErrUnknownCredential and ErrCloneSuspected; branch on those with errors.Is. A store
// that fails matches none of them, whatever its error carries: one that carries a
// sentinel of any package of this module but store.ErrNotFound is kept as text only.
// From Insert, store.ErrDuplicate is an answer, unless another sentinel is beside it.
// An error's text carries the reason for logs only; never send it to a client.
package webauthn
