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
// would decide; names match case-insensitively and every duplicated name
// counts. PublicKeyCredential.toJSON() includes the results, so a client that
// evaluates the prf extension must remove them before it posts the response.
// Such a response is ErrInvalidCredentials, and it consumes the flow.
//
// Every verification failure matches exactly one of ErrInvalidCredentials,
// ErrUnknownCredential and ErrCloneSuspected; branch on those with errors.Is.
// An error's text carries the reason for logs only; never send it to a client.
package webauthn
