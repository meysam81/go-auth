// Package oauthrs is the protected-resource side of OAuth 2.0: it reads a
// bearer token from a request (RFC 6750), verifies it at an introspection
// endpoint (RFC 7662), publishes the resource's metadata document (RFC 9728)
// and writes the challenge a refused request carries.
//
// The package never issues a token, never verifies a JWT itself, never sees a
// user record and never decides what a subject may do. A verified [Token] is a
// fact about a token; the application decides what its subject, client and
// extension claims mean.
//
// # Choices
//
// [NewIntrospector] refuses every choice left at its zero value, because a
// default would answer a security question nobody asked:
//
//   - Audience: [RequireAudience], or [AudienceCheckedByCaller] when the
//     application compares a binding claim of its own.
//   - Auth: [NoIntrospectionAuth], [BasicIntrospectionAuth] or
//     [BearerIntrospectionAuth].
//   - TokenUse: [RequireAccessTokenUse], or [TokenUseNotReported] for a server
//     that sends no token_use.
//   - ClientTokens: [RefuseSubjectIsClientID] or [AcceptSubjectIsClientID].
//   - MaxConcurrent: 1 to 1024 requests in flight.
//   - RefusalCacheTTL: [NoRefusalCache], or up to a minute.
//   - Leeway: [NoLeeway], or up to a minute, for nbf only.
//
// CacheTTL is the exception: 0 is no cache and no shared request, which is the
// safe side.
//
// An https endpoint is always accepted. An http one is accepted on a loopback
// host (localhost, 127.0.0.1 or ::1), and on any host only with
// NoIntrospectionAuth, which declares a network the application controls: a
// client credential is never sent in clear. That second case departs from
// RFC 7662 section 4, which requires TLS. On such a path every token travels
// in clear, and whoever can answer in the server's place makes any token
// active for any subject.
//
// # Verification
//
// [Introspector.Verify] runs in this order:
//
//  1. A token that is not a b64token of at most 4096 bytes is refused without
//     a request.
//  2. The cache of verified tokens answers, then the cache of refusals. Both
//     are keyed by the token's SHA-256 and live in this process.
//  3. With a CacheTTL a token already being asked about is joined: one request
//     per distinct token at a time. Without one no call joins another, because
//     the answer may be older than the call: each sends a request of its own.
//  4. A new request takes one of MaxConcurrent slots. With none free Verify
//     fails at once and never queues. The slot is held until the request
//     ends, also when every caller has gone; the client's Timeout bounds it.
//  5. One POST carries the token and the credential. At most 64 KiB of the
//     answer is read, and a redirect is never followed. Members are read by
//     their exact names: an answer that repeats one of them, or spells it in
//     another case, is unreadable.
//  6. The answer is refused, in this order, when it is not active; when it has
//     a cnf member that is not null, or the token_type DPoP in any case (a
//     token bound to a key, whose proof this package cannot check: RFC 9449,
//     RFC 8705); when token_use breaks its rule; when iss is not the
//     configured issuer; when sub or client_id is missing; when sub equals
//     client_id under RefuseSubjectIsClientID; when aud does not hold the
//     required audience; when exp is missing or not after now; and when nbf is
//     after now plus Leeway.
//  7. A verified token is cached until the earlier of CacheTTL and its exp,
//     unless it weighs over 8 KiB. That is everything of it whose length the
//     server decides: sub, client_id, scope, aud and ext, and 16 bytes for each
//     scope and each audience element, an empty one too. A refusal is cached for
//     RefusalCacheTTL, except one for nbf alone. The two caches are bounded
//     separately, so bad tokens cannot push verified ones out.
//
// # Errors
//
// Every extraction and verification failure matches [ErrInvalidToken] and
// nothing else: a missing or malformed header and a bad token are refused
// alike. Only the challenge tells them apart: a request that presented no
// bearer token ([HasBearer] false) gets one without an error code
// ([Resource.WriteAuthRequired], RFC 6750 section 3.1), any other refusal
// invalid_token.
//
// An error that matches nothing is an infrastructure failure: the endpoint was
// unreachable or slow, answered a status other than 200 or something
// unreadable, the HTTP client panicked, every slot was in use, or Now returned
// the zero time. It is never cached. An error of the HTTP client, or the cause of
// the caller's context, that carries a sentinel of any package of this module but
// store.ErrNotFound is kept as text only, so it does not read as a refusal. An
// error's text is for logs only and never carries the token or the credential.
//
// [Introspector.Verify], [Resource.WriteChallenge] and [Resource.WriteAuthRequired]
// of a nil or zero value return a plain error and write nothing. [Resource.Metadata],
// [Resource.MetadataURL] and [Resource.MetadataPath] have no error to return: they
// panic on a nil Resource and answer empty on a zero one.
//
// # What the application must do
//
//   - Use RequireAudience with its resource identifier whenever the
//     authorization server grants audiences (RFC 8707, RFC 9068). With
//     AudienceCheckedByCaller, compare its own binding claim on every call: a
//     token for another resource is otherwise accepted. Ory Hydra puts in aud
//     the audience granted at consent, and does not require the client to have
//     requested or registered it.
//   - Know what the server answers for a client's own token. The client-token
//     rule sees only sub equal to client_id, as Ory Hydra answers for client
//     credentials; a machine client named another way passes as a user under
//     either value. Under AcceptSubjectIsClientID, compare the two before
//     treating a subject as a person.
//   - Under TokenUseNotReported, tell refresh tokens apart by an audience the
//     server does not put on them, or by the token's shape.
//   - Choose CacheTTL as the time a revocation may lag, to which the time of one
//     request comes on top, at most the client's Timeout. Under CacheTTL 0
//     choose MaxConcurrent for every call at once, repeats of one token
//     included.
//   - Choose a Leeway of a few seconds to a minute: servers set nbf to the issue
//     time, so NoLeeway refuses a fresh token when this host's clock runs behind.
//   - Give a private endpoint an HTTP client that ignores the environment's
//     proxies, such as one with its own &http.Transport{}; the default
//     transport would send tokens to a proxy.
//   - Answer an infrastructure failure as a server error, never as a refused
//     token, and rate-limit unauthenticated requests: the refusal cache answers
//     repeats, not a flood of distinct tokens, and such a flood makes Verify
//     fail for uncached tokens while the slots are full.
package oauthrs
