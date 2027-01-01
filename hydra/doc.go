// Package hydra is a client for the Ory Hydra admin API: it reads and answers
// login and consent requests, revokes consent and login sessions, and lists
// and deletes OAuth 2.0 clients.
//
// Hydra is the authorization server; the application owns the user and every
// identity decision. The client carries the application's answer to Hydra
// and never chooses a subject, a scope or an answer itself.
//
// # What counts as an answer
//
// A 404 is Hydra's answer only with the error body it sends for that call:
// "Not Found" with "Unable to locate the requested resource" for a login or
// consent challenge it does not hold, "Unable to locate the resource" for a
// client. Those are the bodies of Ory Hydra v26.2.0; no other version was
// checked. Any other 404 (a wrong base path, the public port, a proxy) is an
// infrastructure failure, and so is that of a release that rewords the error:
// it fails closed.
//
// An unknown challenge and one that has expired (Hydra v26 answers 401 with
// the error request_unauthorized) match [ErrInvalidChallenge], and so do 409
// and 410, defensively: Ory Hydra v26.2.0 was not seen to send either. Answer
// the browser alike in every case. Every other failure, any other 401 included,
// matches no sentinel and is an infrastructure failure. An error of the HTTP client
// that carries a sentinel of any package of this module but store.ErrNotFound is kept
// as text only, so a server that was not reached never reads as an unknown challenge.
// An error's text is for logs only.
//
// Each answer to a challenge has a redirect of its own, and the one the browser
// follows counts (measured on Ory Hydra v26.2.0). An accept is therefore final
// once issued: run every check before it, never after.
//
// A revocation or a deletion is done only on 204: a server or proxy that
// answers 200 to everything removed nothing. The redirect an accept or reject
// returns is an absolute http or https URL with a host, or an error.
// [Client.ListConsentSessions] refuses a next page it has already read and
// stops at 100 pages. [Client.ListClients] refuses only a page that names itself
// as the next one: a caller that loops over it bounds its own loop.
//
// A sign-in or a grant begins when the browser follows the accept's redirect,
// and a revocation covers those that have begun. The redirect is refused once
// ttl.login_consent_request has passed since the accept (measured on Ory Hydra
// v26.2.0).
//
// [Client.ListConsentSessions] lists fewer: Hydra leaves out every grant whose
// consent request had Skip true, and every grant accepted with a remember_for
// once that has run out, live tokens or not (measured on Ory Hydra v26.2.0).
// This package never sends a remember_for; another caller of the admin API may.
// A sweep driven by the listed ids misses those grants. End what a subject
// granted by the subject: [RevokeConsent] with Subject and All, or with Subject
// and Client.
//
// Every method of a nil or zero [Client] returns an error that matches no
// sentinel.
//
// # What the application must do
//
//   - Before it accepts a consent, require ConsentRequest.Subject to equal the
//     signed-in subject, and finish every other check: a challenge names a
//     request, not a person, and an accept is final.
//   - Run its account check again when Skip is true: Hydra remembers a sign-in,
//     not whether the account may still use it.
//   - Choose AcceptConsent.GrantAudience from its own resources, and never copy
//     ConsentRequest.RequestedAudience: the grant is the application's decision.
//   - Choose what [Reject] carries: Ory Hydra v26.2.0 passes both fields to the
//     OAuth client.
//   - Revoke consent sessions when a credential change should end delegated
//     access, by Subject and All and never from a list: a login session is the
//     browser's sign-in, and the tokens belong to the consent. A grant begins
//     when the browser follows the accept's redirect, and a revocation covers
//     those that have begun: when it must also cover what was accepted just
//     before it, revoke again once ttl.login_consent_request has passed since
//     the accept (measured on Ory Hydra v26.2.0).
//   - Bound the body of a registration in front of Hydra when its dynamic client
//     registration is on: anyone can then register a client, and Ory Hydra
//     v26.2.0 was seen to store one of 17 MiB.
//
// # Large records
//
// The two lists repeat what clients chose: a client's whole registration and,
// for each consent, that registration again and the URL of its authorization
// request, which may be close to 1 MiB (measured on Ory Hydra v26.2.0). They read
// up to 16 MiB of a page and ask for 50 records; a page over that is asked for
// again with 10, then with one. Large records so take more pages, and
// [Client.ListConsentSessions] reaches its stop of 100 pages, an error, with
// fewer grants. One record that alone is over 16 MiB is an
// [*OversizedRecordError] with its id, "" when the part read does not show it, to remove, and the
// next page. Revoking by Subject needs no list and works all the same.
//
// The Timeout of the *http.Client covers one request, so it must leave Hydra the
// time to build a page of 50 records, however large, and to send the 16 MiB that
// are read of it. One that is too short ends as a timeout: the page is not asked
// for again with fewer records, and no record is named. The same goes for an
// answer that Hydra itself cuts because it was not sent within 10 seconds
// (measured on Ory Hydra v26.2.0), whatever the Timeout. The context bounds the
// whole of [Client.ListConsentSessions], which may send many such requests.
//
// # Requests
//
// The admin API has no authentication of its own: reach it only over a
// network the application controls. Requests go through the *http.Client the
// application supplies, which must carry a Timeout; the client never follows
// a redirect and never reads more than 1 MiB of an answer, or 16 MiB of a page
// of a list.
//
// The recommended client is that of httpx.NewPinned with the host and port of the
// admin API: it dials nothing else, uses no proxy and follows no redirect. Give it a
// MaxResponseBytes above 16 MiB. A client with a cap of its own at 16 MiB or below ends
// the call at the first page over that cap, after one request and with the error of the
// cap: no smaller page is asked for, and no record is named.
//
// [Client.DeleteClient] is the only method that puts a caller's id into a
// request path. It refuses an empty id, a dot segment ("." or "..") and an id
// that ends in a slash before it sends anything: such an id does not survive as
// a path segment, so the request would not name that client. The error matches
// no sentinel.
package hydra
