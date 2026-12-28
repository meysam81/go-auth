package oidcrp

// GenericOIDC is the preset for a provider that follows OpenID Connect and
// nothing more. The application adds ID, Source, ClientID, ClientSecret and
// RedirectURI, and may change any field.
func GenericOIDC(issuer string) Provider {
	return Provider{
		Protocol:       OIDC,
		Issuer:         issuer,
		IssuerRule:     ExactIssuer,
		ClientAuth:     ClientSecretBasic,
		Scopes:         []string{scopeOpenID, claimEmail, "profile"},
		Algorithms:     []string{"RS256", "PS256", "ES256"},
		EmailProof:     ClaimEmailVerified,
		Authority:      NoDomainAuthority,
		ResponseIssuer: ResponseIssuerIfAdvertised,
		Claims:         []string{"name"},
	}
}

// Google is the preset for Google accounts. The alias is the second form of its
// issuer. It speaks for the domain of an address that is hosted with it (hd) and
// for gmail.com.
func Google() Provider {
	return Provider{
		Protocol:        OIDC,
		Issuer:          "https://accounts.google.com",
		IssuerAliases:   []string{"accounts.google.com"},
		IssuerRule:      ExactIssuer,
		ClientAuth:      ClientSecretPost,
		Scopes:          []string{scopeOpenID, claimEmail, "profile"},
		Algorithms:      []string{"RS256"},
		EmailProof:      ClaimEmailVerified,
		Authority:       HostedDomainClaim,
		ProviderDomains: []string{"gmail.com"},
		ResponseIssuer:  ResponseIssuerRequired,
		Claims:          []string{"hd", "name", "given_name", "family_name", "picture"},
	}
}

// Microsoft is the preset for work and school accounts of any tenant; personal
// accounts are refused. The registration must add the optional ID token claims
// email, xms_edov and acct: without them no address is proven and no domain has
// authority. A single tenant is [GenericOIDC] with the issuer of the tenant and
// the EmailProof, Authority and ConsumerDomains of this preset.
//
// The list of consumer domains is not complete, and an application may extend it.
func Microsoft() Provider {
	return Provider{
		Protocol:       OIDC,
		Issuer:         "https://login.microsoftonline.com/{tenantid}/v2.0",
		IssuerRule:     TenantTemplate,
		DiscoveryURL:   "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration",
		ClientAuth:     ClientSecretPost,
		Scopes:         []string{scopeOpenID, "profile", claimEmail},
		Algorithms:     []string{"RS256"},
		EmailProof:     ClaimDomainOwnerVerified,
		Authority:      MemberOfIssuingTenant,
		ResponseIssuer: ResponseIssuerIfAdvertised,
		// Addresses for which xms_edov is true although no tenant owns the domain.
		ConsumerDomains: []string{"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com"},
		RefusedTenants:  []string{"9188040d-6c67-4c5b-b112-36a304b66dad"}, // personal accounts
		Claims:          []string{"oid", "name", claimPreferredUsername},
	}
}
