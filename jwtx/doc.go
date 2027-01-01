// Package jwtx mints and verifies JSON Web Tokens, with one typed issuer and
// verifier per token family.
//
// The algorithm is bound to the key, the claims iss, aud, sub, jti, iat, exp and
// gav are required (sid, nbf, auth_time and amr are optional) and every token has
// a maximum lifetime (RFC 8725). The package never reads a token it has not
// verified, never fetches a key, never encrypts and never decides whether a
// session is still live. It reads no clock and stores nothing.
//
// # Construction
//
// One [Config] serves an [Issuer] and its verifiers. A family is one kind of
// token: it names the header typ, so an access token is refused where a download
// link is expected, also when both share a key set. A missing field and one out
// of its bounds are constructor errors, and a nil or zero Issuer or [Verifier]
// refuses everything.
//
// Keys come from one of two places. [RingKeys] signs HS256 under a subkey of a
// keyring, one per family, for an issuer and verifiers that share a secret.
// [NewKeySet] holds asymmetric keys, for verifiers that must not be able to sign.
// Its signing key is a crypto.Signer, so it may live in a key management service.
// An Ed25519 key of small order is an error, because anyone can sign under it:
// zeroed bytes are one (RFC 8725 section 3.4). So are an RSA key that crypto/rsa
// verifies nothing under and an ECDSA key that is not a point on P-256. That an
// Ed25519 key is a point of its curve is not checked: one that is not is
// accepted, and no signature verifies under it.
// Do not print a [Key]: it shows whatever its Signer shows.
//
// The type parameter T is a struct of the family's own claims, flattened into the
// payload. No field may be named like a reserved claim in any letter case, and
// Issue checks the encoded T again. A T with an UnmarshalJSON method is given the
// whole payload. Issue also reads T back and refuses one that encoding/json
// writes and cannot read, such as an embedded pointer to an unexported struct.
//
// Every json tag in T, also in the types its fields hold, has a plain name (ASCII
// letters, digits, '_', '-' and '.', or none) and only the options omitempty,
// omitzero and string. Any other is refused, because versions of Go read it
// differently: with "embed", Go 1.27 writes the members of a field into the
// payload, and earlier versions write the field under its own name. Embed the
// struct in Go instead, which every version writes alike. A type that writes and
// reads its own JSON may have any tag, since nothing reads it.
//
// # Format
//
// A token is a JWS in compact serialization (RFC 7515) of at most 8192 bytes. The
// header holds exactly alg, kid and typ, which is "<family>+jwt". The payload
// holds the reserved claims and then the fields of T:
//
//	iss, aud, sub, jti   strings, always there
//	iat, exp             whole seconds, always there
//	gav                  1, the version of this format, always there
//	sid, amr             the session family and the methods, when set
//	nbf, auth_time       whole seconds, when set
//
// An ES256 signature is the 64 bytes R || S of RFC 7518 section 3.4. HS256 is
// HMAC-SHA-256 over the signing input under the ring's subkey "jwtx.<family>".
//
// The bytes of a token are not an identifier: an ES256 signature (r, s) also
// verifies as (r, n-s). An application that must recognize one token uses its jti,
// [Claims.ID].
//
// # Verification
//
// Verify checks in this order, and each step refuses with [ErrInvalidToken]:
//
//  1. The form: the size, three parts that are not empty, only base64url, no
//     padding, no spare bits. One byte string has one spelling.
//  2. The header: one JSON object of exactly alg, kid and typ, all strings. Any
//     other member refuses, crit and an embedded key included.
//  3. The key: kid names one of the set, alg is that key's algorithm and typ is
//     the family's. No key is ever chosen by alg.
//  4. The signature.
//  5. The claims, by exact name: iss and aud equal the configured ones, and aud is
//     one string; sub and jti are not empty; gav is 1; exp is after iat by at most
//     the lifetime; now is not before iat, not before nbf and before exp, each
//     within the leeway.
//  6. The fields of T, by the rules of encoding/json, which ignores letter case.
//     Only the issuer of the family signs them.
//
// Header and payload are UTF-8, and no header parameter name and no claim name
// appears twice. What is inside a claim's value, a name twice in an object
// included, belongs to the application's type. A claim has its one type: a time is
// an integer, and null is never an absent claim. The text of the error names the
// check that refused. It is for logs, never for a client.
//
// Issue refuses what no verifier of its family accepts, and text that is not valid
// UTF-8 in a reserved claim. The exception is a NotBefore: Issue does not compare
// it with the expiry, so one that is twice the leeway or more after it is signed
// and always refused. Issue checks the form of a signer's answer and does not verify it.
//
// Two edges stay with encoding/json: an invalid byte in a string field of T is
// written as U+FFFD, and an escaped lone surrogate is read as U+FFFD.
//
// # Leeway
//
// [Config.Leeway] covers the clock difference between an issuer and a verifier.
// Where they run on different hosts, set it at least as large as that difference,
// or a fresh token is refused. It extends the life of every token by the same
// amount.
//
// # Changing a key
//
//  1. Ship the new key as VerifyOnly to every instance, then make it Active and
//     the old one VerifyOnly.
//  2. Keep the retired key as VerifyOnly until the longest lifetime plus the
//     leeway has passed, then remove it. Its tokens are refused from then on.
//  3. Going back to a set without the new key refuses the tokens it signed.
//  4. Remove a compromised key at once. Every token under it dies with it.
//
// # Out of scope
//
// Whether a session is live: the claims of a token say what was true when it was
// issued. An application that reads a session token still asks its session store.
// Revoking one token is the session record's job too.
//
// Encryption (JWE), fetching or publishing key sets, and keys inside a token: an
// issuer and its verifiers share configuration. Other algorithms: one per type of
// key is enough. The tokens of another issuer.
package jwtx
