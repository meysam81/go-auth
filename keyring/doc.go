// Package keyring makes every keyed digest and sealed value, each use under its own subkey.
//
// It also holds [Secret], the type of a value that grants access. The package
// never reads a file or an environment variable, never stores anything, and
// never exports a subkey or a master secret.
//
// # Keys
//
// A [Ring] holds one to four keys, exactly one of them [Active]. The active key
// makes digests and sealed values; a [VerifyOnly] key only checks and opens what
// it made before. [New] refuses a ring that could not rotate or protect
// anything.
//
// A secret must be 32 bytes from a cryptographic random source. HKDF is not a
// password KDF: a typed phrase makes every digest and sealed value guessable
// from a leaked database. A caller that holds raw bytes passes
// NewSecret(string(b)).
//
// Everything unusable refuses. A nil or zero Ring and a purpose outside its
// grammar give an error from Digest, Candidates and Seal, false from Verify and
// VerifyTag, and [ErrOpen] from Open. Seal and Open refuse empty associated data
// in the same way, because a value sealed for no owner can be moved to any row.
//
// # Subkeys and purposes
//
// Each use derives a 32-byte key with HKDF-SHA-256, without a salt, from a key's
// secret. The info string is go-auth/keyring/v1/<kind>/<purpose>, where the kind
// is mac or seal. A digest for one purpose says nothing about another, and no
// MAC key is ever an encryption key.
//
// Library purposes begin with a package name. An application that uses the ring
// for its own values begins each purpose with "app.", so the two never meet.
//
//	Purpose                              Kind    Message or associated data
//	session.token                        digest  the token string's bytes, as presented
//	session.fingerprint                  digest  the subject's credential inputs, framed
//	session.successor                    seal    associated data framed by session
//	session.attrs                        seal    associated data framed by session
//	session.confirm                      seal    associated data framed by session
//	token.<name>                         digest  the token string's bytes, prefix included
//	attempt.limit.<name>                 digest  Frame(parts...); name of at most 48 characters
//	attempt.guard.<name>.pair            digest  Frame(parts...); name of at most 40 characters
//	attempt.guard.<name>.ident           digest  as .pair
//	attempt.guard.<name>.narrow          digest  as .pair
//	attempt.guard.<name>.wide            digest  as .pair
//	totp.secret                          seal    associated data framed by totp
//	recovery.code                        digest  Frame(subject, normalized code)
//	challenge.token                      digest  the hand-off token string's bytes
//	jwtx.<family>                        digest  the JWS signing input
//
// # Persisted formats
//
//	Digest   0x01 | n (1 byte) | key id (n bytes) | tag (32 bytes)
//	Sealed   0x01 | n (1 byte) | key id (n bytes) | nonce (24) | ciphertext | tag (16)
//
// A [Digest] is HMAC-SHA-256, not truncated, and at most 66 bytes long. A
// [Sealed] value is XChaCha20-Poly1305 under a random nonce, and is its
// plaintext plus 42 bytes plus the key id. Its authenticated data is
// Frame(purpose, key id, aad). The AEAD does not commit to its key. That opens
// nothing here, because the keys of a ring are independent random values and the
// key id is authenticated.
//
// Both name their version and key, so one column holds everything and a change
// of keys needs no second column. A digest column is binary and compares as
// bytes, never as text under a collation. KeyID reads the id without any key,
// which finds the rows still under an old one.
//
// # Rotation, rollback and loss
//
// A ring is immutable: a change of keys is a restart.
//
//  1. Rotate in two phases. Ship the new key as VerifyOnly to every instance,
//     then make it Active and the old one VerifyOnly. Promoting first lets an
//     instance on the old ring meet a value under a key it does not have. Such an
//     instance cannot judge the value. Where the value names its key, the packages of
//     this module answer an infrastructure failure, which refuses and ends nothing,
//     except package jwtx, which refuses a token under a kid it lacks as its
//     ErrInvalidToken; an application asks KeyID before it takes a false of Verify or
//     an [ErrOpen] for an answer about a person. A secret that somebody presents names
//     no key: in packages token, challenge and recovery, as in session, one made under
//     that key is refused there like an unknown one, and nothing is spent. A sign-out
//     ends nothing there: End of package session answers nil for a session that was
//     written under the key, which lives until another instance ends it or it expires.
//     So a key reaches every instance before any instance writes under it.
//  2. Rolling back from phase 2 to phase 1 is safe. Rolling back to a ring
//     without the new key is not: what was made under that key is refused, or
//     fails, until it returns. Import of package token does not see there that it moved a
//     secret before, and a second import lets a spent secret be used again: move secrets
//     in only while the ring holds every key in use.
//  3. Dropping an old key ends everything still made under it. A digest cannot
//     be made again without its message, so wait out the longest lifetime that
//     uses it: sessions, one-time tokens, budgets, recovery sheets. A sealed
//     value can: Open, Seal, then replace it by compare-and-swap on the old
//     bytes, for every row whose KeyID is not ActiveID. Recovery sheets have no
//     lifetime, so their owners generate new ones first. A refresh token is no
//     reason to go sooner: the session goes on under a token of the new key, but
//     the tokens it rotated under the old one are found by nobody then, so whoever
//     stole one and presents it is refused and the session does not end. Retiring a
//     key early ends the detection of reuse for every token rotated under it. Wait
//     for the longest lifetime of a session after the last instance made the new
//     key active.
//  4. Remove a compromised key at once, without a VerifyOnly phase. Whoever
//     holds it and can write the database can forge digests, so everything
//     under it must die. Treat the values it sealed as read.
//  5. Losing every key ends every session and voids tokens, budgets, recovery
//     sheets and sealed authenticator secrets. Passwords and passkeys do not
//     depend on it. Back the secret up with the database, and keep the two
//     apart.
//  6. Use one ring per deployment. Nothing in a subkey names the deployment, so
//     two environments that share a secret accept each other's digests.
//
// # Out of scope
//
// Loading, generating and storing keys: the application passes bytes. A KMS or
// hardware interface: the ring needs the master bytes to derive subkeys. Sealing
// rows again in bulk: the library does not know the application's rows, and
// rule 3 above is the whole procedure. Asymmetric keys. A deployment label
// in the info string: rule 6 covers it, and a label copied along with the secret
// protects nothing.
package keyring
