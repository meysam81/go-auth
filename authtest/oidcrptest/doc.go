// Package oidcrptest is a mock provider that forges the known attacks.
//
// It is a TLS server on loopback that speaks four profiles: generic OpenID
// Connect, Google, Microsoft and the OAuth 2.0 profile of GitHub. With [NoAttack]
// it is an honest provider, and a strict one: it refuses a request without PKCE,
// without a nonce (except for [GitHubProfile], which is OAuth 2.0), from another
// client or for another redirect URI, and a code that was used. An implementation that
// drops a defense fails against the honest mock too.
//
// The order of a test: [IdP.SignIn], [IdP.Arm] if wanted, then Begin of the
// oidcrp.Client, [IdP.Authorize] with the URL and the cookie it returned, then
// Complete with the request that came back. An armed attack lasts until the next
// Arm. An attack on discovery or keys is armed before a new Client first fetches
// them, and the test checks the fetch with [IdP.Requests]: a cached document hides
// the attack.
//
// Where it asks for less than a provider may, a test that passes here can fail there. It
// issues an ID token without the scope openid and a refresh token without
// offline_access, sends the name and the preferred user name without the scope profile,
// never lets a code expire, and does not judge the length or the characters of a
// code_verifier (RFC 7636 section 4.1).
//
// It is for tests only. It proves the checks against what it models, not against
// a live provider.
package oidcrptest
