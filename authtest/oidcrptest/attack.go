package oidcrptest

// Attack makes the mock misbehave in one named way; NoAttack is the honest provider.
type Attack uint8

// The attacks. Each names the check of a relying party that must refuse it.
const (
	NoAttack Attack = iota

	// On the signature of the ID token (RFC 8725 sections 3.1 and 3.2).

	AlgorithmNone       // alg none and no signature
	HMACWithPublicKey   // HS256 under the published public key
	UnknownKeyID        // a kid that is not published
	SwappedKeyID        // the kid of another published key
	MultipleSignatures  // the JSON serialization with two valid signatures
	ForeignKeyIssuer    // the published keys name the issuer of another tenant
	DisallowedAlgorithm // RS512, which no preset allows
	EncryptionKey       // signed with a published key whose use is enc
	// SharedKeyID publishes 128 keys with the kid of the token. The last signed it, and
	// the 127 before it are one other key. After [IdP.OmitKeyID] neither the keys nor the
	// token have a kid, and that other key signs, not the last.
	SharedKeyID

	// On the claims of the ID token (OpenID Connect Core section 3.1.3.7).

	ForeignTenant // iss and tid name different tenants
	ConsumerTenant
	WrongIssuer
	WrongAudience
	WrongAuthorizedParty
	MissingAuthorizedParty   // two audiences and no azp
	NullAuthorizedParty      // two audiences and a null azp
	NonStringAuthorizedParty // two audiences and an array for azp
	ExpiredIDToken
	MissingIssuedAt
	StaleIssuedAt
	FutureIssuedAt
	FutureNotBefore
	MissingNonce
	WrongNonce
	MissingSubject
	MissingIDToken

	// On the authorization response (RFC 6749 section 4.1.2, RFC 9207 section 2.4).

	ResponseIssuerMixUp // iss names another authorization server
	WrongResponseIssuer // iss is another spelling of the issuer
	MissingResponseIssuer
	DuplicatedParameter
	FormPostResponse
	CodeAndError
	ProviderDenied

	// On discovery, keys and transport.

	DiscoveryIssuerMismatch
	OversizeResponse    // 33 MiB, over every cap of httpx
	RedirectingResponse // a 302 whose body is the honest answer
	RotatedKeys         // Arm replaces the signing key, and publishes the new one
	WithdrawnKey        // the signing key is not published any more

	// On the token and user endpoints (RFC 6749 section 5.2).

	ErrorInOKBody     // the token endpoint answers 200 and bad_verification_code
	UserWithoutID     // the account has no id
	BadGrant          // invalid_grant
	UnavailableUser   // the user endpoint answers 503
	RateLimitedEmails // the emails endpoint answers a rate-limit 403
)

// Fetch names one outbound request of the library; the zero value fails the test.
type Fetch uint8

// The requests of the library.
const (
	FetchUnset Fetch = iota
	DiscoveryFetch
	KeysFetch
	TokenFetch
	UserFetch
	EmailsFetch
)

// Arm makes every answer of the mock misbehave in one way, until the next Arm. It
// ends what ArmAt set.
func (i *IdP) Arm(a Attack) {
	i.t.Helper()
	if a > RateLimitedEmails {
		i.t.Fatalf("oidcrptest: Arm(%d) names no attack", a)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.attack, i.armed = a, map[Fetch]Attack{}
	if a == RotatedKeys {
		i.signing = i.on.newKey()
	}
}

// ArmAt makes one fetch misbehave: OversizeResponse or RedirectingResponse.
func (i *IdP) ArmAt(f Fetch, a Attack) {
	i.t.Helper()
	if f == FetchUnset || f > EmailsFetch {
		i.t.Fatalf("oidcrptest: ArmAt: %d names no fetch", f)
	}
	if a != OversizeResponse && a != RedirectingResponse {
		i.t.Fatalf("oidcrptest: ArmAt: attack %d is not one on the transport", a)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.armed[f] = a
}

// under returns the attack in force at one fetch. The caller holds the lock.
func (i *IdP) under(f Fetch) Attack {
	if a, ok := i.armed[f]; ok {
		return a
	}
	return i.attack
}
