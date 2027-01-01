<p align="center">
  <img src="assets/logo/go-auth.svg" alt="" width="120" height="120">
</p>

<h1 align="center">go-auth</h1>

<p align="center">
  <strong>Authentication primitives for Go. Each package verifies one kind of credential and returns a verified fact; your application owns its users and every identity decision.</strong>
</p>

<p align="center">
  <a href="https://github.com/meysam81/go-auth/actions/workflows/ci.yml?query=branch%3Av2"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/meysam81/go-auth/ci.yml?branch=v2&label=CI&logo=githubactions&logoColor=white&style=flat-square"></a>
  <a href="https://github.com/meysam81/go-auth/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/meysam81/go-auth?include_prereleases&sort=semver&label=release&logo=github&style=flat-square"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/meysam81/go-auth?style=flat-square"></a>
  <a href="https://developer.mend.io/github/meysam81/go-auth"><img alt="Renovate" src="https://img.shields.io/badge/renovate-enabled-1f8b4c?logo=renovatebot&logoColor=white&style=flat-square"></a>
  <br>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/meysam81/go-auth/v2?logo=go&logoColor=white&style=flat-square"></a>
  <a href="https://codecov.io/github/meysam81/go-auth/tree/v2"><img alt="Coverage on the v2 branch" src="https://img.shields.io/codecov/c/github/meysam81/go-auth/v2?logo=codecov&logoColor=white&style=flat-square"></a>
  <a href="https://pkg.go.dev/github.com/meysam81/go-auth/v2"><img alt="Go reference" src="https://img.shields.io/badge/pkg.go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square"></a>
</p>

**v2 has no stable release yet. Expect breaking changes until `v2.0.0`.** Alphas ship while packages are added, betas
once the library is feature-complete, then release candidates, and `v2.0.0` after a period in use. This is the `v2`
branch. `main` keeps v1 (`github.com/meysam81/go-auth`) until `v2.0.0`, when `v2` merges into it.

A full auth framework brings its own user table and HTTP routes, and a hosted identity provider
holds your users for you. go-auth does neither. It checks a credential (a password, a passkey
assertion, a code, a bearer token), hands back what that proved, and keeps the session that follows
from it. It never creates, changes or owns an identity: there is no user store, account lookup,
provisioning, account linking or ceremony HTTP handler in it. You keep your users and your routes,
and decide what a verified fact means for a user (the reasoning is in
[`docs/design.md`](docs/design.md)).

What that means in practice:

- Stores are narrow interfaces, passed on every call and never held, so a credential and your own
  writes can commit in one transaction. Implement them over your own tables, or take
  [`sqlstore`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/sqlstore) for SQLite and PostgreSQL.
- It fails closed: unknown is never a pass, and a missing dependency is a constructor error.
- A verification failure matches exactly one sentinel error, and an error that matches none is an
  infrastructure failure to answer as a server error.
- The cost is that you write the HTTP handlers yourself and call the packages in the right order. The
  documentation of the packages states that order, and [`examples/complete`](examples/complete) is an
  application that keeps it.

## Packages

The module is `github.com/meysam81/go-auth/v2`. The rules of each package are in its documentation,
the reasons for them in [`docs/design.md`](docs/design.md).

| Package                                                                    | What it does                                                                                                                                                                                     |
| -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`webauthn`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/webauthn)   | Registration, passkey sign-in and second-factor ceremonies over [go-webauthn](https://github.com/go-webauthn/webauthn), with extra checks.                                                       |
| [`amr`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/amr)             | Authentication methods (RFC 8176), factor classes, a policy for multi-factor and phishing-resistant sets, and a subject's credential state.                                                      |
| [`store`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/store)         | The single-use `FlowStore` for short-lived ceremony state, the flow id grammar, `TakeFirst`, and the shared `ErrNotFound` and `ErrDuplicate` sentinels.                                          |
| [`audit`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/audit)         | The closed vocabulary of security events, the `Logger` that receives them, and an adapter for `log/slog`.                                                                                        |
| [`keyring`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/keyring)     | One ring of keys for keyed digests and sealed values, a subkey per use, two-phase rotation, and a `Secret` type that never prints.                                                               |
| [`httpx`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/httpx)         | Outbound clients with a timeout and a body cap: one for public addresses only, checked at connect time, one pinned to a single address.                                                          |
| [`token`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/token)         | One-time secrets for resets, verification links and invitations: a store sees only keyed digests, one caller wins, and issuing can end the older links.                                          |
| [`hash`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/hash)           | Password hashing: argon2id written, bcrypt imported, bounds on every stored string, and equal work for every kind of account.                                                                    |
| [`attempt`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/attempt)     | Attempt budgets: fixed-window counters under keys that name nobody, the hit order of password sign-in, step-up marks, client networks.                                                           |
| [`jwtx`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/jwtx)           | JSON Web Tokens, one typed issuer and verifier per token family: the key decides the algorithm, `iss`, `aud`, `sub`, `jti`, `iat`, `exp` and `gav` are required, a maximum lifetime.             |
| [`session`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/session)     | Server-side sessions: minting against a credential fingerprint, refresh rotation with reuse detection, re-authentication, revocation, device lists.                                              |
| [`challenge`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/challenge) | The second step of a sign-in, a step-up for one action, a recovery: an opaque token, attempts spent before the compare, budgets per subject and session.                                         |
| [`recovery`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/recovery)   | Single-use recovery codes: a sheet per subject, stored as keyed digests bound to it, each code spent atomically and once.                                                                        |
| [`totp`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/totp)           | Codes of authenticator apps (RFC 6238): enrolment, single-use verification, sealed secrets and a cap on failures.                                                                                |
| [`sqlstore`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/sqlstore)   | Stores on SQLite and PostgreSQL through `database/sql`, schema, migrator, erasure, and sweeps: flows, sessions, challenges, tokens, attempts, TOTP, recovery codes; passkeys in `webauthnstore`. |
| [`httpmw`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/httpmw)       | The HTTP edge: one hardened cookie, two origin guards, the client address behind proxies, and middleware for session and access tokens.                                                          |
| [`oidcrp`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/oidcrp)       | Sign-in through an identity provider: the relying party of OpenID Connect and plain OAuth 2.0, bound to one browser, with presets as data.                                                       |
| [`oauthrs`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/oauthrs)     | The protected-resource side of OAuth 2.0: bearer tokens (RFC 6750), token introspection (RFC 7662), resource metadata (RFC 9728), challenges.                                                    |
| [`hydra`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/hydra)         | A client for the Ory Hydra admin API: login and consent answers, session revocation, registered clients.                                                                                         |
| [`authtest`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/authtest)   | Test support, one sub-package per contract: conformance suites, stores in memory, a software authenticator, a mock provider. Use it in tests only.                                               |

`amr`, `store`, `audit`, `httpx`, `oauthrs` and `hydra` import the standard library and this module only;
`keyring`, `token`, `attempt`, `jwtx`, `session`, `recovery`, `totp`, `challenge`, `httpmw`, `sqlstore`,
`authtest/tokentest`, `authtest/attempttest`, `authtest/sessiontest`, `authtest/totptest`,
`authtest/recoverytest`, `authtest/challengetest` and `sqlstore/webauthnstore` also build
`golang.org/x/crypto/chacha20poly1305`; `hash` also builds `golang.org/x/crypto/argon2` and `/bcrypt`;
`webauthn`, `sqlstore/webauthnstore` and `authtest/webauthntest` also build go-webauthn and its
dependencies (`.dependency-footprint` lists them); `oidcrp` and `authtest/oidcrptest` also build go-oidc,
go-jose, `golang.org/x/oauth2` and `golang.org/x/crypto/chacha20poly1305`.

[`redisstore`](https://pkg.go.dev/github.com/meysam81/go-auth/redisstore) holds flows, sessions and
attempt counts on Redis 7 or later, a single node or a cluster. It is a module of its own, so the library
pulls in no Redis client, and it is versioned and released by itself, with tags of the form `redisstore/v...`. Read what a failover and a step of the server's clock
lose before you use it.

## Install

Go 1.26.12 or newer.

```sh
go get github.com/meysam81/go-auth/v2@latest
```

Until v2 has a stable release, `@latest` resolves to its newest prerelease; the
[releases](https://github.com/meysam81/go-auth/releases) list them all. To pin one, ask for
`@v<version>`. Unreleased work sits on the `v2` branch.

## Example

A passkey registration and sign-in with no browser: a software authenticator from `webauthntest`
stands in for the user's key, and in-memory stores stand in for your tables. Save it as `main.go`
in a module that has run the `go get` above, then run `go mod tidy` and `go run .`.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/meysam81/go-auth/v2/amr"
	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/flowtest"
	"github.com/meysam81/go-auth/v2/authtest/webauthntest"
	"github.com/meysam81/go-auth/v2/webauthn"
)

func main() {
	ctx := context.Background()
	const origin = "https://app.example.com"

	rp, err := webauthn.New(webauthn.Config{
		RPID:    "example.com",
		RPName:  "Example",
		Origins: []string{origin},
		Audit:   audit.Discard(), // audit.NewSlog(logger) writes the events to your log
	})
	if err != nil {
		log.Fatal(err)
	}

	// In-memory stores for a demonstration. In your application these are
	// tables you own.
	flows := flowtest.NewMemoryStore()
	creds := webauthntest.NewMemoryStore()

	// A software authenticator stands in for the browser and the user's key.
	key, err := webauthntest.NewAuthenticator(webauthntest.AuthenticatorConfig{
		Discoverable: true,
		UserVerified: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Enrol a passkey for a user your application has already authenticated.
	sub := webauthn.Subject{ID: "user-42", Name: "alice@example.com", DisplayName: "Alice"}
	begun, err := rp.BeginRegistration(ctx, flows, creds, creds, sub,
		webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
	if err != nil {
		log.Fatal(err)
	}
	body, err := key.Register(begun.Options, origin)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := rp.FinishRegistration(ctx, flows, creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: sub.ID}, body); err != nil {
		log.Fatal(err)
	}

	// Sign in with no identifier. The result is a fact, not a session.
	begun, err = rp.BeginPasskey(ctx, flows, webauthn.PasskeyOptions{Purpose: "login"})
	if err != nil {
		log.Fatal(err)
	}
	body, err = key.Assert(begun.Options, origin)
	if err != nil {
		log.Fatal(err)
	}
	verified, err := rp.FinishPasskey(ctx, flows, creds, creds,
		webauthn.Expect{FlowID: begun.FlowID, Purpose: "login"}, body)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("subject:", verified.Subject)
	fmt.Println("methods:", verified.Methods)
	fmt.Println("phishing-resistant:", amr.Standard().Satisfies(verified.Methods, amr.PhishingResistant))
}
```

It prints:

```text
subject: user-42
methods: [hwk mfa]
phishing-resistant: true
```

Which user that subject is, and whether a session follows, is your application's decision.

[`examples/passkeys`](examples/passkeys) is a runnable demonstration of the same ceremonies in a
real browser (`go run ./examples/passkeys`, then open `http://localhost:8080`). It is not production
code. Its stores are in memory; [`sqlstore`](https://pkg.go.dev/github.com/meysam81/go-auth/v2/sqlstore)
keeps them in SQLite or PostgreSQL, proven by the `authtest` suites on both.

[`examples/complete`](examples/complete) is a runnable application on `sqlstore`: sign-up, password
sign-in, an authenticator app, recovery codes, passkeys, a sign-in through an OpenID Connect provider with
linking and unlinking, step-ups before changes of the account, password resets and account deletion. It shows in code the orders that the packages ask of their caller, and has
tests that fail when a step of one is left out. The link that verifies an address also takes the password of
the sign-up, so a password that somebody else chose for your address is never a way in. Where a
password is the only factor and is shorter than today's minimum, it still signs in, and the answer advises a
longer one. Run it with `cd examples/complete && go run .`, then open `http://localhost:8080`; its mail is
printed to the terminal. The provider is a stand-in that the program serves itself, so the browser warns of its
certificate. It is not production code: it speaks plain HTTP on your own machine, and sends no
mail.

## Where to start

The file names are those of [`examples/complete`](examples/complete).

| To build                                  | Take                                   | See                                                           |
| ----------------------------------------- | -------------------------------------- | ------------------------------------------------------------- |
| password sign-in                          | `hash`, `attempt`, `session`, `httpmw` | `signin.go`                                                   |
| sign-up, address verification, resets     | `token`, `hash`                        | `signup.go`, `account.go`                                     |
| a second factor, a proof before a change  | `challenge`, `totp`, `recovery`        | `signin.go`, `stepup.go`, `account.go`                        |
| passkeys                                  | `webauthn`                             | [WebAuthn in detail](#webauthn-in-detail)                     |
| sign-in through an identity provider      | `oidcrp`, `httpx`                      | the examples of `oidcrp`                                      |
| an API that takes your own access tokens  | `jwtx`, `httpmw`                       | the examples of `httpmw`                                      |
| an API that takes another server's tokens | `oauthrs`                              | [A protected resource](#a-protected-resource)                 |
| stores of your own                        | `authtest`                             | [Implement the stores](#implement-the-stores-then-prove-them) |
| a move from v1                            |                                        | [the migration guide](docs/migration.md#from-v1-to-v2)        |

## WebAuthn in detail

Configure the relying party once. The RP ID is fixed for the life of every
credential. Origins are compared byte for byte, so write them as a browser does:
no trailing slash and no default port. A logger is required, because every
ceremony leaves an event; `audit.Discard()` says that you want none.

```go
events, err := audit.NewSlog(slog.Default())
if err != nil {
	log.Fatal(err)
}
rp, err := webauthn.New(webauthn.Config{
	RPID:    "example.com",
	RPName:  "Example",
	Origins: []string{"https://app.example.com"},
	Audit:   events,
})
```

You supply three stores, passed on every call and never held: a
`store.FlowStore` (single-use ceremony state), a `webauthn.CredentialStore` and
a `webauthn.HandleStore`. Each `Begin` returns `Begun`: send `Options` to the
browser (`PublicKeyCredential.parse*OptionsFromJSON`), pass `Mediation` to the
`navigator.credentials` call when it is set (`"conditional"`), and keep
`FlowID` beside the session. Each `Finish` takes the browser's `toJSON()`
output and an `Expect` naming the flow, the purpose and, where the ceremony has
one, the subject.

```go
// Add a credential for a subject you have already authenticated.
sub := webauthn.Subject{ID: userID, Name: "alice@example.com", DisplayName: "Alice"}
begun, err := rp.BeginRegistration(ctx, flows, creds, handles, sub,
	webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
// ... browser round trip ...
cred, err := rp.FinishRegistration(ctx, flows, creds,
	webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: userID}, body)

// Sign in with no identifier. The result is a verified fact: you decide
// what it means for your user.
begun, err = rp.BeginPasskey(ctx, flows, webauthn.PasskeyOptions{Purpose: "login"})
verified, err := rp.FinishPasskey(ctx, flows, creds, handles,
	webauthn.Expect{FlowID: begun.FlowID, Purpose: "login"}, body)

// A second factor, or a step-up, for a subject you have already identified.
begun, err = rp.BeginSecondFactor(ctx, flows, creds, handles, userID,
	webauthn.SecondFactorOptions{Purpose: "stepup", RequireUV: true})
verified, err = rp.FinishSecondFactor(ctx, flows, creds,
	webauthn.Expect{FlowID: begun.FlowID, Purpose: "stepup", Subject: userID}, body)
```

Every verification failure matches exactly one of `webauthn.ErrInvalidCredentials`,
`webauthn.ErrUnknownCredential` and `webauthn.ErrCloneSuspected` (a duplicate
credential ID on registration is `store.ErrDuplicate`). Branch with
`errors.Is`. An error that matches none of them is an infrastructure failure,
such as a store outage or a store answering against its contract: answer it as
a server error (500), never as a failed sign-in. An error's text is for logs
only: never send it to a client.

A credential carries two facts that decide what its sign-in is worth.
`UVInitialized` says that user verification was established for it: at a
registration that verified the user, or later in a second-factor ceremony begun
with `TrustUserVerification`, which you set only when you verified another
factor, such as the password, in the same exchange. Until then `Methods` holds no
`mfa`, whatever the assertion's flags say. `Confirmation` says whether the owner
stands behind it: a passkey created with `Conditional: true` is stored
`Unconfirmed`, because nobody was asked for anything. Its assertions verify, but
it proves nothing: `webauthn.FingerprintInputs` answers it as suspended. Set it to
`Confirmed` in your store only after a step-up and an assertion of that same
passkey.

`ErrCloneSuspected` is a `*webauthn.CloneSuspectedError` (`errors.As`). It is
for a key bound to one device, whose signature counter went back or stood
still. A synced passkey is copied between devices by design, so it is never
marked for its counter; the audit event says when that counter did not advance.
The exception is one imported from v1 with a non-zero counter, which stays
judged as bound to its device. When its `New` is true, that ceremony marked the
credential: tell its `Subject` that the key may have been cloned. Two
concurrent ceremonies can both report `New`, so deduplicate the notices by
`CredentialID`. `Subject` and `CredentialID` stay on the server: answer the
refused client exactly as any failed sign-in. A marked credential is refused
until you clear its `CloneSuspectedAt` in your store after the owner confirms,
or delete it.

Decide whether a subject needs a second factor from your own records, never
from `BeginSecondFactor`'s error: its `ErrInvalidCredentials` means the
subject holds no credential to assert, and a subject your records hold as
enrolled whose `Begin` fails, for any reason, is refused, not let through.

If you import subjects from v1, seed their user handles through your
`HandleStore` before the first `BeginRegistration` or `BeginSecondFactor`:
both call `Ensure`, which creates a handle for a subject that has none.
`BeginPasskey` takes no `HandleStore`. The
[migration guide](docs/migration.md#passkeys-and-security-keys) maps the other fields.

### Implement the stores, then prove them

Map `CredentialStore` and `HandleStore` onto your own tables, and `FlowStore`
onto a table or cache with an atomic take. Pass stores bound to your request's
transaction, so a new credential and your own writes commit together, with two
writes that must persist even when a `Finish` fails: the flow `Take` and
`MarkCloneSuspected` (commit it, or give it a store of its own, before rolling
back, and begin the transaction with a context that outlives the request, or a
client that hangs up rolls the mark back). For the first, call `store.TakeFirst` with a `FlowStore` outside the
transaction, naming the ceremony (`webauthn.KindRegistration`,
`webauthn.KindPasskey` or `webauthn.KindSecondFactor`), and pass the store it
returns to the `Finish` inside it.

The library never deletes a flow, so purge expired ones on a schedule, and only
those: `DELETE FROM flows WHERE expires_at < :now`. A consumed flow holds its id
until it expires. Give a flow of your own an id from `store.AppFlowID`, which no
client can name to a `Finish`. `BeginPasskey` is unauthenticated and
writes a flow per call: rate-limit it.

Keep every time as an instant to at least the microsecond (`TIMESTAMPTZ`,
`DATETIME(6)` or integer microseconds), never whole seconds.

Then run the conformance suites in your tests; they exercise the contract a
database can get wrong, such as a single-use `Take` under concurrency and a
conditional `RecordAssertion`.

```go
func TestStores(t *testing.T) {
	t.Run("FlowStore", flowtest.Suite(flowtest.Harness{
		New:    func(t *testing.T) store.FlowStore { return newFlowStore(t) },
		Atomic: []string{"Put", "Take"},
	}))
	t.Run("WebAuthnStore", webauthntest.Suite(webauthntest.Harness{
		New: func(t *testing.T) (webauthn.CredentialStore, webauthn.HandleStore) {
			s := newCredentialStore(t)
			return s, s
		},
		NewSubject: func(t *testing.T) string { return uuid.NewString() },
		Atomic:     []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"},
	}))
}
```

`Atomic` names the methods your store runs as one statement or one script. For
any other, give `Seam`: a constructor of a store that calls `between` after the
method's first data access and before its second, so the suite can run a
competing call there.

`flowtest.NewMemoryStore` and `webauthntest.NewMemoryStore` are in-memory
implementations for tests, and `webauthntest.NewAuthenticator` signs real
registrations and assertions so your handlers are tested end to end.

## A protected resource

Build the resource, its introspector and the Hydra admin client once, with an
`*http.Client` that carries a timeout. Serve `res.Metadata()` at
`res.MetadataPath()` on the resource's host.

```go
res, err := oauthrs.NewResource(oauthrs.ResourceConfig{
	Resource:             "https://api.example.com/mcp",
	AuthorizationServers: []string{"https://auth.example.com"},
	ScopesSupported:      []string{"read", "write"},
})
if err != nil {
	log.Fatal(err)
}
in, err := oauthrs.NewIntrospector(oauthrs.IntrospectorConfig{
	Endpoint: "http://hydra-admin:4445/admin/oauth2/introspect",
	Issuer:   "https://auth.example.com",
	// Its own transport, so no proxy from the environment sees a token.
	HTTPClient:      &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}},
	Audience:        oauthrs.RequireAudience("https://api.example.com/mcp"),
	Auth:            oauthrs.NoIntrospectionAuth(), // an admin endpoint on a network you control
	TokenUse:        oauthrs.RequireAccessTokenUse,
	ClientTokens:    oauthrs.RefuseSubjectIsClientID,
	MaxConcurrent:   64,
	CacheTTL:        30 * time.Second,
	RefusalCacheTTL: 10 * time.Second,
	Leeway:          30 * time.Second,
})
if err != nil {
	log.Fatal(err)
}

// In a middleware: every refusal is ErrInvalidToken; any other error is a
// server failure.
raw, err := oauthrs.BearerToken(r)
var tok oauthrs.Token
if err == nil {
	tok, err = in.Verify(r.Context(), raw)
}
switch {
case errors.Is(err, oauthrs.ErrInvalidToken) && !oauthrs.HasBearer(r):
	err = res.WriteAuthRequired(w) // no token sent: no error code
case errors.Is(err, oauthrs.ErrInvalidToken):
	err = res.WriteChallenge(w, oauthrs.InvalidToken)
case err != nil:
	http.Error(w, "unavailable", http.StatusServiceUnavailable)
case !tok.HasScopes("write"):
	err = res.WriteChallenge(w, oauthrs.InsufficientScope, "write")
default:
	next.ServeHTTP(w, r)
}
if err != nil {
	log.Printf("auth: %v", err) // for logs only, never for the client
}
```

`hydra.New` takes a `hydra.Config` with the admin URL and the same kind of client. Every login or
consent challenge Hydra says it no longer holds is `hydra.ErrInvalidChallenge`; a 404 from anything
else is a server failure. Grant the audience `oauthrs.RequireAudience` asks for with
`AcceptConsent.GrantAudience`, and choose it yourself: never copy `ConsentRequest.RequestedAudience`.

## v1

v1 is on `main` until `v2.0.0`, then on the `v1` branch. Its module path is unchanged; import its
packages, such as `session`:

```go
import "github.com/meysam81/go-auth/session"
```

v1 receives security fixes as described in [`SECURITY.md`](SECURITY.md). The
[migration guide](docs/migration.md#from-v1-to-v2) says in which order to move, what becomes of stored
data, and where each identifier of v1 went.

## Contributing and security

Until `v2.0.0`, branch from `v2` and open pull requests against it. A pull request title follows
[Conventional Commits](https://www.conventionalcommits.org): the squash commit is the title, and
release-please reads nothing else. Run `golangci-lint run` and `go test -race ./...` before
opening one. [`docs/ci.md`](docs/ci.md) describes CI, branches and releases.

Report vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) describes.

## License

[Apache-2.0](LICENSE).

---

If go-auth saved you from writing this yourself, a [star](https://github.com/meysam81/go-auth)
helps other people find it. If you want to back the work, you can
[sponsor it](https://github.com/sponsors/meysam81).
