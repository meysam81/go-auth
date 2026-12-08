// Package webauthn is a thin, opinionated layer over go-webauthn: it decides
// what is allowed, binds every ceremony to its purpose, and owns the checks
// go-webauthn leaves to its caller.
//
// The package never sees a user record. A subject is an opaque string the
// application chooses, and credentials and user handles live in the stores the
// application supplies.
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
// Every verification failure matches exactly one of ErrInvalidCredentials,
// ErrUnknownCredential and ErrCloneSuspected; branch on those with errors.Is.
// An error's text carries the reason for logs only; never send it to a client.
package webauthn
