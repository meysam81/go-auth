// Package webauthntest proves a [webauthn.CredentialStore] and a
// [webauthn.HandleStore], and signs real WebAuthn responses without a browser.
//
// [Suite] runs both storage contracts against your stores; [NewMemoryStore] is a
// correct store of both kinds to write tests and examples with.
//
// [Authenticator] is a software WebAuthn authenticator: ES256, Ed25519 or RS256
// keys, flags and a signature counter set by configuration, attestation "none"
// or any shape a test names, and [Tamper] hooks that edit what it is about to
// sign. It produces the responses a browser's PublicKeyCredential.toJSON()
// would, so a relying party is tested end to end against real signatures, and
// every security check can be shown to refuse a forged origin, challenge,
// ceremony type, RP ID hash, flag, counter or attestation rather than a mock
// that pretends to.
//
// The authenticator models a client an attacker may control: it signs
// whatever its configuration and Tampers say, never what the relying party
// asked for. Never use it outside tests.
package webauthntest
