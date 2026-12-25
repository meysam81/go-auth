// Package httpmw reads and writes credentials around the application's handlers.
//
// It writes and reads one hardened cookie, refuses cross-origin state changes,
// resolves the client address under a stated proxy policy, and authenticates a
// request from a session token or a JWT access token. It serves no route, never
// creates a session, never writes a cookie on a request it authenticates, and
// decides no authorization.
//
// Every constructor refuses a missing or nil dependency. What a request sends is
// refused before anything is allocated in proportion to it, and each value has
// one spelling: a cookie or a token that is quoted, percent-encoded or padded
// with blanks inside is another value, and unusable.
//
// # The cookie
//
// The "__Host-" prefix makes the browser require Secure, Path=/ and no Domain,
// so neither a sibling subdomain nor a plain-HTTP response can plant or
// overwrite the cookie (measured in Chrome 158.0.8127.88). SameSite is the
// application's choice: Strict withholds the cookie on a navigation from another
// site, Lax sends it there. There is no None, which would send it on every
// cross-site request.
//
// The value is 1 to 3072 characters of A-Z, a-z, 0-9, '-', '_' and '.', which
// covers opaque tokens and compact JWS. A request with two cookies of the name
// carries an unusable one: which is genuine cannot be known. So does one with a
// value in quotes, which net/http strips: one value has one spelling. A cookie
// net/http itself drops, for a control or non-ASCII byte, a backslash or a stray
// quote, reads as absent. The length of the name is not limited here; a browser
// may refuse a cookie whose name and value together exceed 4096 bytes, as Chrome
// 158.0.8127.88 does.
//
// The package scans the Cookie header itself, so that nothing is copied for a
// cookie it refuses, and finds the cookies of the name that net/http finds, up
// to one limit. In a request with more than 3000 cookie pairs every cookie reads
// as absent, and no pair is looked at. The pairs are counted as net/http counts
// them, over all Cookie lines and the empty ones too, and 3000 is its default in
// Go 1.26.12 (GODEBUG httpcookiemaxnum). The number is fixed: a deployment that
// raises the limit of net/http is still bound by 3000 here.
//
// [NewLoopbackCookie] is for development over plain HTTP on this machine. Behind
// a reverse proxy on the same machine the Host can be a loopback one for every
// visitor, so it must never serve production traffic.
//
// # The origin guards
//
// Both guards check every method but GET, HEAD and OPTIONS. So no state change
// may sit on a safe method, and a WebSocket upgrade, which is a GET, checks its
// own Origin. A guard stands in front of every unsafe route a browser can reach
// with a cookie, sign-in and sign-out included: without it a cross-site form
// signs a visitor into the attacker's account.
//
// A trusted origin is written as a browser writes one: https://host[:port], or
// http:// with the host localhost, 127.0.0.1 or [::1]; lower case; no path, no
// user information, no default port. A deployment that serves real users lists
// no localhost origin.
//
// [NewOriginGuard] is the lenient one, and lets a client through that is no
// browser. A browser that sends no Sec-Fetch-Site passes from a plain-HTTP page
// of the application's own host: send HSTS, or use [NewStrictOriginGuard], which
// is for endpoints only the application's own pages call.
//
// The lenient guard decides by its own rules and does not call
// net/http.CrossOriginProtection. It passes nothing that one refuses, and
// refuses five kinds of request that it passes (Go 1.26.12 and 1.27.5):
//
//   - a request without a Host whose Origin has none either, such as null;
//   - an Origin that names the request's host and is not exactly http:// or
//     https:// and that host: another scheme, a path, user information;
//   - an Origin or a Sec-Fetch-Site that is present and empty;
//   - a second header of either name;
//   - an Origin that repeats a Host which is none, such as "a:0" or "a!b".
//
// Refuse gets the reason of the refusal. A second header of either name is the
// reason of that header. Otherwise the lenient guard answers fetch_site when
// Sec-Fetch-Site was present and origin when it was not; the strict guard
// answers origin for an Origin that is not trusted and fetch_site for the rest.
//
// A refusal stands when its event cannot be recorded, and Refuse gets the
// logging error. A Refuse that writes nothing leaves an empty 200; the handler
// is still not called.
//
// # The client address
//
// [Direct] believes the peer. [TrustedProxies] believes a header, read from the
// right, when the peer is in a trusted network: the first address outside those
// networks is the client, and what lies left of it is the client's own claim and
// never read.
//
// The header must be one the trusted proxies set or append to. One that a proxy
// passes through from anyone hands the client its address. A request from a
// trusted network without the header is an error, and so is a peer without an IP
// address, such as one on a Unix socket, or without a port: net/http writes the
// address and the port of a TCP peer, so a bare address comes from code that
// replaced RemoteAddr, often with a header the client sent. A network list that
// is too narrow makes every client the proxy, so one client can spend everyone's
// budget; one that is too wide lets a client inside it choose its address. An
// element longer than 128 bytes is an error.
//
// A budget is keyed on the networks that Network of package attempt returns for
// the address. An IPv6 subscriber picks any address in its /64 and may hold a
// /48, so both are counted, each with its own limit, and a /48 that many
// subscribers share needs a higher one. Clients behind one carrier-grade NAT
// share one IPv4 bucket. [CleanPath] is the path to key a budget on.
//
// # Authentication
//
// Extractors are asked in order, and the first that reports a credential
// decides. A broken bearer header beside a valid cookie is refused, not ignored:
// otherwise a request could look like a bearer request to one layer and
// authenticate by cookie at another.
//
// Blanks before the Bearer scheme are no part of the header's value. The HTTP/2
// server of net/http hands them on as sent, and what is a bearer header to one
// layer must be one here, so such a header decides as any other.
//
// [NewSessionMiddleware] verifies an opaque session token.
// [NewAccessMiddleware] verifies a JWT access token and reads its session on
// every request. [NewStatelessAccessMiddleware] reads no store, so the tokens of
// a session that ended work until they expire, plus the leeway of the verifier.
//
// Every failure to authenticate is answered by the one Unauthorized handler. An
// infrastructure failure is answered by Unavailable: never as "not signed in",
// which would sign users out during an outage, and never as authenticated.
//
// A Now that answers the zero time is a programming error, and no request is
// authenticated under it: where the token is judged, the session and the access
// middleware answer Unavailable, and the stateless one, whose configuration has
// no such answer, Unauthorized.
//
// # What the application keeps to
//
//  1. Guards wrap authentication, which wraps the handler.
//  2. No state change on a safe method.
//  3. The middleware never mints, refreshes or clears. A sign-in mints a new
//     session, so a value planted before it is never promoted; a request whose
//     token was just rotated elsewhere must not clear its successor's cookie.
//  4. Where bearer credentials are accepted, the Unauthorized handler sends
//     WWW-Authenticate: Bearer (RFC 6750, section 3), the same for every cause.
//  5. A response that sets a credential is marked Cache-Control: no-store.
//
// # What is not here
//
// There is no CSRF token scheme, CORS or Content-Type rule: SameSite and the
// origin guard answer CSRF, and CORS belongs to the application. The Forwarded
// header (RFC 7239) and a hop count are not read; a hop count believes whoever
// connects. No token is bound to its sender: whoever holds a cookie or a bearer
// token is its subject until it ends. An access token issued before a
// re-authentication stays valid until it expires or its session ends.
package httpmw
