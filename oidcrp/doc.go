// Package oidcrp runs the relying-party handshake of OpenID Connect and of a
// plain OAuth 2.0 profile, and returns what the provider proved.
//
// It never looks up, creates or links an account, never turns a provider's
// statement into a session method, never refreshes a provider's tokens, and
// serves no HTTP route. A provider is data: a [Provider] from a preset or a row.
//
// # One flow
//
// [Client.Begin] writes one flow and returns the redirect with a cookie. The
// state parameter is a hash of the cookie, so the binding is checked by
// computation, before the store is touched: whoever saw the state cannot make the
// cookie, and no request of theirs spends the flow.
//
// Begin refuses what the rules forbid with [ErrRefused] and then has written
// nothing. For OpenID Connect it reads the discovery document. It draws the
// binding, the PKCE verifier and the nonce, 32 random bytes each, writes the
// flow, records the event and returns the redirect.
//
// [Client.Complete] judges in this order. Every refusal matches
// [ErrInvalidCallback].
//
//  1. The request is a GET whose query parses, with state, code, error and iss at
//     most once each. A form_post answer is refused: a SameSite=Lax cookie does
//     not come back with it.
//  2. state has the grammar of a library flow id.
//  3. A cookie of the request hashes to state. Nothing before this reads a store.
//  4. The flow is taken, once.
//  5. The provider is resolved by the id in the flow, never by the request, and
//     the answer came to its route (RFC 9700 section 4.4.2.2).
//  6. Nothing about the provider changed since Begin: protocol, source, issuer,
//     endpoints, client id and redirect URI.
//  7. A link comes back to the subject and the session that began it.
//  8. iss in the response, on success and on error alike, names the issuer, and is
//     there when it must be (RFC 9207 section 2.4).
//  9. An error is returned as a [*ProviderError].
//  10. The code is exchanged once, with the verifier.
//  11. The ID token or the account is checked.
//  12. The event is recorded.
//
// # The ID token
//
// go-oidc verifies the signature and the algorithm, over only the published keys
// that fit the token. Its claim checks are switched off with SkipIssuerCheck,
// SkipClientIDCheck and SkipExpiryCheck, and no other skip setting is used. They
// are not the rules of this package (measured with v3.22.0): they allow five
// minutes on nbf and none on exp, never judge iat, accept accounts.google.com for
// the issuer https://accounts.google.com, know no other alias and refuse a
// templated issuer. What it cannot read into fields of its own it refuses all the same,
// whatever the letter case of the name: an aud that is a number, a claim of
// _claim_names whose source is missing.
//
// What holds is this list, judged against the now of the call, with ClockSkew as
// the only tolerance and IssuerAliases as the only other spellings:
//
//   - one signature, an alg in Algorithms, a key of the provider that fits it and
//     is not published for another use; with a kid only keys of that id; when more
//     than 4 keys fit, no signature is checked and the token is refused;
//   - under a template, tid is a tenant, and the issuer of the signing key is the
//     issuer of the token;
//   - iss is Issuer or an alias byte for byte, or the template with tid, and is
//     the iss of the response;
//   - aud holds the client id; azp, when it is a non-empty string, is the client id.
//     Any other azp counts as missing, and one is required beside a second audience;
//   - now is before exp, and iat and nbf are not after now, each within ClockSkew;
//     iat is not before the flow began;
//   - nonce is the one of the flow;
//   - sub is 1 to 255 printable bytes; tid is not in RefusedTenants.
//
// The OAuth 2.0 profile has no signed statement and no nonce: PKCE, the binding
// and the single-use state are the whole defense.
//
// # What the provider proved
//
// [Verified.Email] is set only when the claim the profile names says that the
// address is verified; any other address is UnprovenEmail. AuthorityDomain is set
// only with Email, by the rule of Provider.Authority, and, with
// MemberOfIssuingTenant, never for a domain of Provider.ConsumerDomains in any
// letter case. Upstream is information: it is never copied into the methods of a
// session.
//
// # Outbound requests
//
// Every request goes through [httpx.Client.Do] of Config.HTTP, which follows no
// redirect and caps the body. Discovery documents and key sets are cached per URL
// for MetadataTTL, and concurrent fetches are joined. MetadataTTL is therefore the
// longest a withdrawn signing key stays trusted, while the clock does not step back. A
// key set is read again before its age when no held key fits a token, at most
// once a minute for each provider and URL, and for at most four URLs of one provider.
// That minute goes by the now that the callers pass: see "Limits". The client remembers
// 4096 such requests, each with a provider id of at most 64 bytes and a URL of at most 2048,
// and promises no other bound in bytes for them. One that is due and finds no room is an
// infrastructure failure and no refusal. While the last request for it failed, whichever
// provider made it, a token whose key the newest set lacks cannot be judged: it is an
// infrastructure failure until a set has been read, and no refusal.
//
// The cache holds at most 1024 documents and 16 MiB, by what is kept of them: their
// strings, which a provider may make as long as Config.HTTP lets a body be, and their
// keys. Those one provider asked for take at most 256 KiB of it; one document over that
// is used and not kept, and is then read for every call. A provider over its share loses
// its own documents, and when all is full the one that holds the most gives way, so no
// provider drives out another that holds less. A document remembers eight providers that
// use it: when more share one, it is not protected for the others. What is too old leaves with a later
// call that reads or stores a document; reads sweep at most once a minute. A document in
// flight is not counted: it is bounded by the cap of the body and by how many flows the
// application lets begin.
//
// An object of more than 1024 members or a list of more than 1024 entries, at any depth
// of any answer, the header and the claims of the ID token included, refuses that answer
// before anything is decoded. So does a header of an ID token over 64 KiB. A key set
// has at most 128 keys, and a key that holds such a list is passed over like any key
// that cannot be used: one that does not parse, a private or symmetric one, an RSA key
// under 2048 or over 4096 bits, one whose use is not sig or whose key_ops lack verify.
//
// A token is checked against at most 4 keys of a set: those with its kid, or, when it
// has none, those whose type, use and algorithm fit its header. A set is read again at
// most once for one sign-in, so one refused sign-in costs at most 8 checks. Each costs
// memory in proportion to the token, so without a bound a set of 128 keys would multiply
// the cost of a long token by 128. A rotation overlaps two or three keys with distinct
// ids, and a provider whose set has several keys must send a kid (OpenID Connect Core
// section 10.1), so an honest one stays under it.
//
// # What the application keeps
//
//  1. Begin with [SameOriginPost] sits behind the origin guard. [ExternalEntry] is
//     an exposure accepted by name: whoever first signs the browser of a victim
//     into an account of theirs at the provider, and then sends the entry link,
//     leaves the victim signed in to that account here.
//  2. [Link] changes how an account can be signed in to, so a step-up with the
//     application's own factors comes first. A recent sign-in proves nothing, here
//     or at the provider. An account that signs in only through a provider and has
//     no passkey that verifies the user first sets a password through a mailed
//     single-use link. Callback.Session comes from a session the application
//     verified on the callback request, so its session cookie must reach that
//     request: SameSite=Lax, or a page of the same site that forwards the query.
//  3. Each provider has its own redirect URI, and its route passes its id. A
//     resolver that reads rows keeps the URIs distinct. SharedRedirect is only for
//     connections already registered on one URI, never for a new one.
//     SharedRedirectWithoutIssuer is set by the operator, for one such connection
//     whose provider sends no iss, never at the request of its administrator, and
//     is cleared when its issuer changes.
//  4. A federated identity is keyed by provider id, issuer and subject, never by
//     an address. A sign-in that collides with a verified account is refused, not
//     linked. The Email of a RequestChosen provider is an assertion of that
//     connection, acted on only inside domains the tenant has proven.
//  5. [Client.Handoff] is used whenever the outcome travels to another request. No
//     URL ever holds a value that any browser could turn into a session.
//     [Client.Redeem] sits behind the origin guard.
//  6. A provider sign-in passes admission and the factor floor like any other first
//     factor. What a hand-off payload records is what the callback saw, not an
//     admission: what can be withdrawn is read again.
//  7. Begin is rate limited: it writes a flow and may fetch a document.
//  8. Complete and Redeem get a store outside any transaction that may roll back.
//  9. A RequestChosen provider is never served with a pinned HTTP client.
//
// # Stored formats
//
// Two kinds of [store.Flow], each private to its kind: oidcrp.flow.v1, a JSON
// object with the verifier and the nonce in clear, and oidcrp.handoff.v1, the
// payload of the application under AES-256-GCM with a key made of the code. The
// flow store is trusted like the credential store, so AppData is no place for a
// credential.
//
// # Events
//
// federation_started, federation_verified and federation_refused, with the
// provider once the resolver or the flow named it. A grant whose event cannot be
// recorded is not handed out, and the error matches audit.ErrNotRecorded and no
// sentinel of this package. A refusal stays one and matches both. What was spent
// stays spent.
//
// # Deliberately out
//
//   - A preset for every provider: one that speaks OpenID Connect needs only a
//     [Provider] value. One that insists on form_post does not work, because the
//     cookie does not come back with it.
//   - Client authentication by a signed assertion or mutual TLS, pushed
//     authorization requests, DPoP, back-channel logout and dynamic registration.
//   - prompt and max_age: no step-up rests on a provider.
//   - Parameters, scopes and redirect URIs chosen per request: each widens what
//     request input decides.
//   - The UserInfo endpoint of OpenID Connect.
//
// # Limits
//
//   - The administrator of a connection marked SharedRedirectWithoutIssuer can take
//     over an account at another provider on the same URI that sends no iss, by
//     mixing the two up. Neither PKCE nor the client secret prevents it. A redirect
//     URI per connection does (RFC 9700 section 4.4.2).
//   - A sign-in shows that the browser holds a session at the provider, not that
//     the person proved anything again. It is no proof for a step-up.
//   - The list of consumer domains cannot be complete.
//   - A person whose ID token lists more than 1024 entries in one claim, such as
//     groups, cannot sign in, whether or not the application reads the claim.
//   - Nobody can sign in at a provider while more than 4 of its keys fit a token: one
//     that gives many keys one id, or publishes many of one type and sends no kid.
//   - Whoever saw a state can send the victim's browser to the callback with an
//     error, which spends the flow. With ExternalEntry, a page that opens the entry
//     link again replaces the cookie of the entry flow under way.
//   - A proven address is one the provider verified at some time.
//   - A flow that was taken and then failed for an infrastructure reason is spent.
//   - The age of a cached document is the distance between two instants the application
//     passed. When its clock steps back once after a fetch, a withdrawn signing key
//     stays trusted for up to three times MetadataTTL.
//   - A step back of less than a minute makes the minute between two early reads of a key
//     set last for up to two: a sign-in that finds no room for its read is an infrastructure
//     failure for as long. A step of less than two minutes can make it last for up to three.
//     A longer one ends it for the next call, unless none comes before the clock is within a
//     minute of that read again.
//   - The minute between two early reads holds for calls whose now is less than a minute
//     apart. [Client.Complete] is given its now before it asks anybody, so the now of a
//     sign-in that has lasted for a minute is that old when it reads the key set. Such a
//     sign-in reads it again although another one just did, and so does the next one after
//     it: a provider that delays its own answers has a key set, also that of another provider
//     which it names, read as often as such sign-ins are made. In the same way a now that is
//     MetadataTTL or more from that of a cached document has the document read again.
//     Before the early read come at most three requests, for the discovery document, the
//     tokens and the key set, each within the Timeout of Config.HTTP, and the flow store and
//     the resolver, which only the context and the application bound.
//   - 1024 providers that each name four URLs for their keys within a minute leave no room
//     to read a key set again, for as long as they ask again each minute. Meanwhile a sign-in
//     of another provider under a key it has just rotated to is an infrastructure failure.
package oidcrp
