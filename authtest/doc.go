// Package authtest is the root of go-auth's test support and holds no code. Each
// sub-package is for one contract, so a test that imports one compiles only what
// it tests. Use them in tests only:
//
//   - flowtest: a conformance suite for a store.FlowStore, and one in memory.
//   - hashtest: a conformance suite for the two password writes of an
//     application, and a store in memory.
//   - totptest: a conformance suite for a totp.Store, one in memory, and the
//     codes an authenticator app shows.
//   - webauthntest: a conformance suite for the two WebAuthn stores, both in
//     memory, and a software authenticator.
//   - sessiontest: a conformance suite for a session.Store and its optional
//     capabilities, and one in memory.
//   - attempttest: a conformance suite for an attempt.Counter, Peeker, Sweeper and
//     Marks, and one in memory.
//   - challengetest: a conformance suite for a challenge.Store, and one in memory.
//   - tokentest: a conformance suite for a token.Store, and one in memory.
//   - recoverytest: a conformance suite for a recovery.Store, and one in memory.
//   - oidcrptest: a mock identity provider that attacks a relying party.
package authtest
