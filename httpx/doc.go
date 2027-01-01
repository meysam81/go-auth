// Package httpx builds the outbound clients used for requests to named servers.
//
// A client from [New] connects only to public addresses, decided at connect
// time. A client from [NewPinned] connects only to the one host and port the
// deployment configures. Neither follows a redirect, uses a proxy or offers a
// way to skip TLS verification.
//
// # Rules of both clients
//
//   - The transport is built from an empty http.Transport, not cloned from
//     http.DefaultTransport, so a program that changed the default changes
//     nothing here.
//   - HTTP_PROXY and its relatives are ignored. Through a proxy the address
//     check would vet the proxy, which then reaches the target on the client's
//     behalf.
//   - A redirect is the response. Following it would send a token or a client
//     secret to a host nobody configured. The client from HTTP returns an error
//     instead when the Location does not parse: net/http parses it before it
//     asks the redirect rule (measured with Go 1.26.12 and 1.27.5). On a 307 or
//     308 it also calls the GetBody of the request before that rule: an error of
//     GetBody comes in place of the response.
//   - TLS 1.2 or later, verified against RootCAs or the system roots.
//   - Timeout covers the whole exchange, the body included. A context deadline
//     applies as well. For a client from HTTP it is the Timeout of that client,
//     which its Transport does not carry.
//   - An Accept-Encoding header of the caller is removed from the copy that is
//     sent. The transport asks for gzip and decompresses itself, so the cap on the
//     body counts decompressed bytes. The exception is a request with a Range
//     header: the transport does not ask for gzip then, the body arrives as the
//     server sent it, and the cap counts those bytes.
//   - An error of the request body, and the cause that ended the context, come from
//     the caller. One that carries an error this module answers with is kept as text
//     only, so it does not read as an answer about the exchange. The one
//     exception is the GetBody error above: HTTP keeps what it carries.
//
// The rules live in one http.RoundTripper that [Client.Do] and [Client.HTTP]
// share. It is not an *http.Transport, so no type assertion reaches the dialer,
// the proxy setting or the TLS configuration.
//
// # Bounds of a connection
//
// Timeout alone would let a server that stalls its handshake keep one socket
// per request for ever, because net/http dials on a context that does not end
// with the request. These bounds are fixed:
//
//	connect                         the smaller of Timeout and 10s
//	TLS handshake                   the smaller of Timeout and 10s
//	idle connection                 90s
//	idle connections                100, and 8 per host
//	response headers                64 KiB
//	wait for "100 Continue"         1s
//	silence before an HTTP/2 ping   15s
//	wait for the answer to it       10s
//
// A request that times out ends its HTTP/2 stream, not the connection (measured
// with Go 1.26.12 and 1.27.5). A connection that has been silent for 15 seconds is
// pinged; when no answer arrives within 10 seconds it is closed and not reused.
//
// The number of connections per host is not bounded, and neither is the number
// of requests at once: the caller limits how often a stranger can make it call.
//
// # The address rule
//
// [PublicAddr] is the rule of New: a deny-list for IPv4 and an allow-list for
// IPv6, from the IANA special-purpose address registries. It runs in the Control
// hook of the dialer, for each candidate address, after the name is resolved and
// before the connect. A check of the URL, or a lookup before the dial, loses to
// DNS rebinding: the name resolves to a public address for the check and to a
// private one for the connection. A pooled connection was checked when it was
// dialed and is reused only for the same host and port.
//
// An application that keeps its own transport uses [DialControl]. It holds only
// when it is the Control of the dialer that serves as DialContext, and
// ControlContext, Dial, DialTLS, DialTLSContext and Proxy are all nil.
//
// # What the application keeps
//
//  1. A URL whose host comes from a user, a tenant or a discovery document goes
//     through New. The one exception is a provider that the deployment itself
//     configures on a private network: it gets a NewPinned client of its own,
//     which dials only the configured address whatever its documents say. A
//     provider chosen by a request or a tenant is never served that way.
//  2. Address comes from the configuration of the deployment, never from a
//     request or a stored record. A pinned client trusts whatever that name
//     resolves to.
//  3. [ParseHTTPSURL] is not an address check. It refuses a URL that must not be
//     stored or handed to a browser; the dial decides where a request goes. It
//     refuses a host that is neither an IP literal nor made only of ASCII
//     letters, digits, hyphens and dots, so pass an internationalized name in its
//     ASCII form. It refuses an IPv6 zone with any character but those and the
//     underscore.
//
// # Limits
//
// A network that translates an IPv6 prefix of its own to IPv4 cannot be
// recognized from the address. The application's own public addresses are
// reachable from it, as they are from anyone. Errors of a client from HTTP are
// those of net/http and hold the full URL, so a caller that sends secrets in a
// URL redacts before it logs.
//
// The package has no retries, rate limits, metrics or logging; wrap the
// Transport of the client from HTTP. It keeps no state, and it imports only the
// standard library and, from this module, the list of the errors a caller acts on.
package httpx
