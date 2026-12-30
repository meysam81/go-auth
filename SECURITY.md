# Security Policy

## Supported versions

| Version             | Supported                                                  |
| ------------------- | ---------------------------------------------------------- |
| 2.0.0 (prereleases) | best effort                                                |
| 1.x                 | security fixes for twelve months from the `v2.0.0` release |
| < 1.0               | no                                                         |

## Reporting a vulnerability

Report privately through GitHub's
[security advisory form](https://github.com/meysam81/go-auth/security/advisories/new).
Please do not open a public issue or pull request for a security defect.

Include what you have: the affected package and version, a description of the
impact, and — if you have one — a minimal reproducer. A failing Go test is the
most useful thing you can send.

Expect an initial response within seven days. Confirmed issues are fixed on a
branch, released, and then disclosed in an advisory crediting the reporter
unless anonymity is requested.

## Scope

In scope: every package in this repository. A way around a rule that a package
states is a defect, and so is a documented order of calls that is unsafe.

Out of scope: defects that require a compromised Go toolchain or physical access
to the running process.

## What the library does not protect against

These are known, and the documentation of the packages says more about each:

- **A stolen session or access token works from anywhere** until it expires or is
  revoked: no token is bound to a key that the client holds.
- **An access token that is trusted without reading its session** outlives a
  revocation until it expires. `session.Stateless` allows at most 15 minutes. A
  `jwtx.Verifier` that you call yourself takes a `Lifetime` of up to 24 hours. The
  leeway of a verifier adds at most 60 seconds.
- **A script that runs in the application's own page** acts as the user while it
  runs.
- **Whoever can write the tables behind the stores** can enrol a credential or relax
  a ceremony under way.

The threat model is in [section 1.3 of the design](docs/design.md#13-threat-model).

## Design boundaries a consumer must respect

go-auth verifies credentials and emits verified facts. It does not own identity.
Several security properties are therefore the consuming application's
responsibility, and the library cannot enforce them on your behalf:

- **Storage confidentiality.** A store is handed one-time tokens, session tokens and
  recovery codes as keyed digests, and authenticator secrets sealed. The database, its
  backups and the secret of the `keyring` are yours to protect: keep the secret apart
  from the database.
- **Credential state.** Whether a sign-in needs a second factor, and whether a
  session still stands, is judged from what your `session.CredentialReader` answers.
  Read the primary database, answer an error as an error, and raise the epoch and
  revoke the other sessions with every credential change.
- **Refused attempts.** A counted attempt, a consumed flow, a code accepted from an
  authenticator app and a clone mark must stay when the request fails. Give those calls
  a store that no rollback of the request reaches.
- **Rate limits.** Every sign-in, reset request and unauthenticated `Begin` needs a
  budget in front of it.
- **Transport.** Use HTTPS. The cookie of `httpmw.NewCookie` is `Secure` and
  `HttpOnly`; set both on any other cookie that carries a credential, and put an origin guard before
  every request that changes something.
- **Identity decisions.** Whether an assertion refers to an existing user, which
  tenant they belong to, and whether they may be provisioned on first sight are
  application decisions.

Security notes for v1 are on `main` until `v2.0.0`, then on the `v1` branch.
