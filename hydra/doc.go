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
// matches no sentinel and is an infrastructure failure. An error's text is for
// logs only.
//
// Each answer to a challenge has a redirect of its own, and the one the browser
// follows counts (measured on Ory Hydra v26.2.0). An accept is therefore final
// once issued: run every check before it, never after.
//
// A revocation or a deletion is done only on 204: a server or proxy that
// answers 200 to everything removed nothing. The redirect an accept or reject
// returns is an absolute http or https URL with a host, or an error.
// [Client.ListConsentSessions] refuses a next page it has already read and
// stops at 50 pages. [Client.ListClients] refuses only a page that names itself
// as the next one: a caller that loops over it bounds its own loop.
//
// A sign-in or a grant begins when the browser follows the accept's redirect,
// and a list or a revocation covers those that have begun. The redirect is
// refused once ttl.login_consent_request has passed since the accept (measured
// on Ory Hydra v26.2.0).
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
//     access: a login session is the browser's sign-in, and the tokens belong
//     to the consent. A grant begins when the browser follows the accept's
//     redirect, and a revocation covers those that have begun: when it must also
//     cover what was accepted just before it, revoke again once
//     ttl.login_consent_request has passed since the accept (measured on Ory
//     Hydra v26.2.0).
//
// # Requests
//
// The admin API has no authentication of its own: reach it only over a
// network the application controls. Requests go through the *http.Client the
// application supplies, which must carry a Timeout; the client never follows
// a redirect and never reads more than 1 MiB of an answer.
//
// [Client.DeleteClient] is the only method that puts a caller's id into a
// request path. It refuses an empty id, a dot segment ("." or "..") and an id
// that ends in a slash before it sends anything: such an id does not survive as
// a path segment, so the request would not name that client. The error matches
// no sentinel.
package hydra
