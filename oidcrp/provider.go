package oidcrp

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
)

// Protocol of a provider; the zero value is refused.
type Protocol uint8

// The protocols. [OAuth2] has no ID token and no nonce: binding, single-use
// state, PKCE and the redirect URI carry the whole burden.
const (
	ProtocolUnset Protocol = iota
	OIDC
	OAuth2
)

// ProviderSource says who chose the provider; the zero value is refused.
type ProviderSource uint8

// The sources of a provider.
const (
	SourceUnset   ProviderSource = iota
	Configured                   // fixed by the application
	RequestChosen                // picked by request input, such as a tenant's connection
)

// IssuerRule says how iss is compared; the zero value is refused.
type IssuerRule uint8

// The rules for iss.
const (
	IssuerUnset    IssuerRule = iota
	ExactIssuer               // byte equality with Issuer or an entry of IssuerAliases
	TenantTemplate            // Issuer contains {tenantid}, replaced by the token's tid before byte equality
)

// EmailProof says what proves an address; the zero value is refused.
type EmailProof uint8

// The proofs of an address.
const (
	EmailProofUnset EmailProof = iota
	NeverProven
	ClaimEmailVerified       // email_verified
	ClaimDomainOwnerVerified // xms_edov
	PrimaryVerifiedEmail     // the emails endpoint of the OAuth 2.0 profile
)

// ResponseIssuerRule says when the authorization response must carry iss (RFC
// 9207); the zero value is refused.
type ResponseIssuerRule uint8

// The rules for iss in the authorization response.
const (
	ResponseIssuerUnset        ResponseIssuerRule = iota
	ResponseIssuerRequired                        // always
	ResponseIssuerIfAdvertised                    // when discovery advertises it; compared whenever present
)

// DomainAuthority says when a provider speaks for an address's domain; the zero
// value is refused.
type DomainAuthority uint8

// The authorities over a domain.
const (
	AuthorityUnset DomainAuthority = iota
	NoDomainAuthority
	HostedDomainClaim     // hd, or an address on one of ProviderDomains
	MemberOfIssuingTenant // a proven address, a member of the issuing tenant, not a consumer domain
)

// ClientAuth says how the client secret reaches the token endpoint; the zero
// value is refused.
type ClientAuth uint8

// The ways a client authenticates.
const (
	ClientAuthUnset      ClientAuth = iota
	ClientSecretBasic               // the Authorization header
	ClientSecretPost                // the form body
	ClientAuthDiscovered            // OIDC only: basic unless discovery lists post and not basic
)

// Endpoints of the OAuth 2.0 profile.
type Endpoints struct {
	Authorization string
	Token         string
	User          string
	Emails        string // empty only with NeverProven
}

// Provider is data. A preset returns it partly filled.
type Provider struct {
	ID             string         // required; 1 to 64 of letters, digits, . _ -
	Source         ProviderSource // required
	Protocol       Protocol       // required
	Issuer         string         // required; the authorization server's issuer identifier, both protocols
	IssuerAliases  []string       // other iss values the ID token may carry: opaque strings, never fetched
	IssuerRule     IssuerRule     // required
	DiscoveryURL   string         // only with TenantTemplate, on the Issuer's origin; else derived from Issuer
	ClientID       string         // required
	ClientSecret   keyring.Secret // required
	ClientAuth     ClientAuth     // required
	RedirectURI    string         // required; absolute https, or http on a loopback host
	SharedRedirect bool           // several providers answer on this URI; RequestChosen only; the answer must carry iss
	// SharedRedirectWithoutIssuer accepts an answer without iss on a shared URI. It
	// opens the mix-up named first under the limits of the package for this
	// connection; see rule 3 of what the application keeps.
	SharedRedirectWithoutIssuer bool
	Scopes                      []string           // OIDC: must contain openid
	Algorithms                  []string           // OIDC: required ID token signature allow-list, asymmetric only
	Endpoints                   Endpoints          // OAuth2 only
	EmailProof                  EmailProof         // required
	Authority                   DomainAuthority    // required
	ProviderDomains             []string           // domains the provider itself runs, lowercase
	ResponseIssuer              ResponseIssuerRule // required
	ConsumerDomains             []string           // never carry authority; required with MemberOfIssuingTenant
	RefusedTenants              []string           // tid values refused
	GrantErrors                 []string           // token error codes, besides invalid_grant, that mean the code was bad
	ExternalEntry               bool               // a sign-in may start from a cross-site GET
	ReturnTokens                bool               // hand the provider's tokens to the application
	Claims                      []string           // members copied to Verified.Claims
}

const (
	maxProviderID = 64
	maxAlias      = 255
	placeholder   = "{tenantid}" // of a templated issuer
	algEdDSA      = "EdDSA"
	scopeOpenID   = "openid"
)

// signingAlgorithms are the ones a provider may allow: no none, no HMAC.
var signingAlgorithms = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", algEdDSA,
}

// Validate refuses a provider that lacks a required field or breaks a rule of
// its fields. [Static], Begin, Complete and LogoutURL call it; an application
// calls it when it saves a connection. The error names the field, never its
// value.
//
// It also refuses a list that does nothing, because whoever wrote it believes that
// it does something, and nothing else would say so. That is a list no rule of the
// same provider reads, and an entry that could match nothing; the error of the second
// names the place of the entry too, such as RefusedTenants[0].
//
//   - RefusedTenants, only with OIDC, under every IssuerRule: an entry is letters,
//     digits and hyphens, and any other entry is refused; letter case makes no
//     difference.
//   - IssuerAliases, only with OIDC and ExactIssuer: 1 to 255 bytes of UTF-8 without
//     a space or control character.
//   - Algorithms, only with OIDC: an asymmetric signature algorithm.
//   - ConsumerDomains, only with MemberOfIssuingTenant: an ASCII domain name; letter
//     case and one final dot make no difference.
//   - ProviderDomains, only with HostedDomainClaim: a lowercase ASCII domain name
//     without a final dot.
//   - GrantErrors: the characters RFC 6749 section 5.2 allows, with no space at
//     either end.
func (p Provider) Validate() error {
	for _, rule := range []func(Provider) string{
		badIdentity, badAddresses, badIssuerRule, badProtocol, badSharing, badAuthority, badUnread, badEntry,
	} {
		if broken := rule(p); broken != "" {
			return errors.New("oidcrp: invalid provider: " + broken)
		}
	}
	return nil
}

// badIdentity judges the id, the client and that every enum holds a named value.
func badIdentity(p Provider) string {
	switch {
	case !validProviderID(p.ID):
		return "ID is not 1 to 64 letters, digits, dots, underscores or hyphens"
	case p.Source != Configured && p.Source != RequestChosen:
		return "Source is not set"
	case p.Protocol != OIDC && p.Protocol != OAuth2:
		return "Protocol is not set"
	case p.IssuerRule != ExactIssuer && p.IssuerRule != TenantTemplate:
		return "IssuerRule is not set"
	case p.ClientAuth < ClientSecretBasic || p.ClientAuth > ClientAuthDiscovered:
		return "ClientAuth is not set"
	case p.EmailProof < NeverProven || p.EmailProof > PrimaryVerifiedEmail:
		return "EmailProof is not set"
	case p.Authority < NoDomainAuthority || p.Authority > MemberOfIssuingTenant:
		return "Authority is not set"
	case p.ResponseIssuer != ResponseIssuerRequired && p.ResponseIssuer != ResponseIssuerIfAdvertised:
		return "ResponseIssuer is not set"
	case p.ClientID == "":
		return "ClientID is empty"
	case p.ClientSecret.IsZero():
		return "ClientSecret is empty"
	}
	return ""
}

func badAddresses(p Provider) string {
	// A discovery path is appended to the issuer, so it has no query (OIDC
	// Discovery section 3, RFC 8414 section 2).
	if _, err := httpx.ParseHTTPSURL(p.Issuer); err != nil || strings.Contains(p.Issuer, "?") {
		return "Issuer is not an absolute https URL without user info, query and fragment"
	}
	if _, ok := returnAddress(p.RedirectURI); !ok {
		return "RedirectURI is neither an absolute https URL nor http on a loopback host"
	}
	return ""
}

func badIssuerRule(p Provider) string {
	if p.IssuerRule != TenantTemplate {
		if p.DiscoveryURL != "" {
			return "DiscoveryURL is only for TenantTemplate"
		}
		return ""
	}
	switch {
	case strings.Count(p.Issuer, placeholder) != 1:
		return "Issuer does not hold {tenantid} exactly once"
	case len(p.IssuerAliases) > 0:
		return "TenantTemplate takes no IssuerAliases"
	case p.Source == RequestChosen:
		return "TenantTemplate is not for a RequestChosen provider"
	// Discovery binds the keys to the issuer only while the document comes from
	// the issuer (OIDC Discovery section 4.3, RFC 8414 section 3.3).
	case !sameOrigin(p.DiscoveryURL, p.Issuer):
		return "DiscoveryURL is not an https URL on the origin of Issuer"
	}
	return ""
}

func badProtocol(p Provider) string {
	if p.Protocol == OAuth2 {
		return badOAuth2(p)
	}
	switch {
	case !slices.Contains(p.Scopes, scopeOpenID):
		return "Scopes lacks openid"
	case len(p.Algorithms) == 0:
		return "Algorithms is empty"
	case p.Endpoints != Endpoints{}:
		return "Endpoints is only for OAuth2"
	case p.EmailProof == PrimaryVerifiedEmail:
		return "PrimaryVerifiedEmail is only for OAuth2"
	}
	return ""
}

func badOAuth2(p Provider) string {
	switch {
	case p.IssuerRule == TenantTemplate:
		return "TenantTemplate is only for OIDC"
	case p.ClientAuth == ClientAuthDiscovered:
		return "ClientAuthDiscovered is only for OIDC"
	case p.EmailProof != NeverProven && p.EmailProof != PrimaryVerifiedEmail:
		return "EmailProof names a claim of an ID token"
	case p.Authority != NoDomainAuthority:
		return "OAuth2 has no Authority"
	case p.Endpoints.Emails == "" && p.EmailProof != NeverProven:
		return "Endpoints.Emails is empty"
	}
	// Nothing signed binds the issuer of this profile, so the endpoints must.
	if !sameOrigin(p.Endpoints.Authorization, p.Issuer) || !sameOrigin(p.Endpoints.Token, p.Issuer) {
		return "an authorization or token endpoint is not an https URL on the origin of Issuer"
	}
	facts := []string{p.Endpoints.User}
	if p.Endpoints.Emails != "" {
		facts = append(facts, p.Endpoints.Emails)
	}
	for _, endpoint := range facts {
		if _, err := httpx.ParseHTTPSURL(endpoint); err != nil {
			return "a user or emails endpoint is not an absolute https URL"
		}
		if p.Source == RequestChosen && !sameOrigin(endpoint, p.Issuer) {
			return "a user or emails endpoint of a RequestChosen provider is not on the origin of Issuer"
		}
	}
	return ""
}

func badSharing(p Provider) string {
	switch {
	case p.SharedRedirect && p.Source != RequestChosen:
		return "SharedRedirect is only for a RequestChosen provider"
	case p.ExternalEntry && p.Source == RequestChosen:
		return "ExternalEntry is not for a RequestChosen provider"
	case p.SharedRedirectWithoutIssuer && !p.SharedRedirect:
		return "SharedRedirectWithoutIssuer needs SharedRedirect"
	case p.SharedRedirectWithoutIssuer && p.ResponseIssuer == ResponseIssuerRequired:
		return "SharedRedirectWithoutIssuer contradicts ResponseIssuerRequired"
	}
	return ""
}

func badAuthority(p Provider) string {
	switch {
	// Whoever chose the connection controls its claims.
	case p.Source == RequestChosen && p.Authority != NoDomainAuthority:
		return "a RequestChosen provider has no Authority"
	case p.Authority == MemberOfIssuingTenant && len(p.ConsumerDomains) == 0:
		return "MemberOfIssuingTenant needs ConsumerDomains"
	}
	return ""
}

// badUnread finds a list that no rule of this provider reads. TenantTemplate, which
// reads no IssuerAliases either, is judged by badIssuerRule.
func badUnread(p Provider) string {
	switch {
	case len(p.RefusedTenants) > 0 && p.Protocol == OAuth2:
		return "RefusedTenants is only for OIDC: nothing else has a tid"
	case len(p.IssuerAliases) > 0 && p.Protocol == OAuth2:
		return "IssuerAliases is only for OIDC"
	case len(p.Algorithms) > 0 && p.Protocol == OAuth2:
		return "Algorithms is only for OIDC"
	case len(p.ConsumerDomains) > 0 && p.Authority != MemberOfIssuingTenant:
		return "ConsumerDomains is only for MemberOfIssuingTenant"
	case len(p.ProviderDomains) > 0 && p.Authority != HostedDomainClaim:
		return "ProviderDomains is only for HostedDomainClaim"
	}
	return ""
}

// badEntry finds the first list entry that no value could match.
func badEntry(p Provider) string {
	for _, list := range []struct {
		field   string
		entries []string
		fits    func(string) bool
		want    string
	}{
		{"RefusedTenants", p.RefusedTenants, isTenant, "a tenant of letters, digits and hyphens"},
		{"ConsumerDomains", p.ConsumerDomains, func(s string) bool { return listedDomain(s) != "" }, "an ASCII domain name"},
		{"ProviderDomains", p.ProviderDomains, func(s string) bool { return s != "" && asciiDomain(s) == s }, "a lowercase ASCII domain name"},
		{"IssuerAliases", p.IssuerAliases, validAlias, "1 to 255 bytes of UTF-8 without a space or control character"},
		{"GrantErrors", p.GrantErrors, validGrantError, "an error code of RFC 6749"},
		{"Algorithms", p.Algorithms, func(s string) bool { return slices.Contains(signingAlgorithms, s) }, "an asymmetric signature algorithm"},
	} {
		for i, entry := range list.entries {
			if !list.fits(entry) {
				return list.field + "[" + strconv.Itoa(i) + "] is not " + list.want
			}
		}
	}
	return ""
}

func validAlias(s string) bool {
	return s != "" && len(s) <= maxAlias && utf8.ValidString(s) && !strings.ContainsFunc(s, spaceOrControl)
}

// validGrantError has the characters of RFC 6749 section 5.2. A space at an end
// is a mistake of whoever wrote the list.
func validGrantError(s string) bool {
	return s != "" && strings.Trim(s, " ") == s && !strings.ContainsFunc(s, func(r rune) bool {
		return r < ' ' || r > '~' || r == '"' || r == '\\'
	})
}

func validProviderID(id string) bool {
	return id != "" && len(id) <= maxProviderID && !strings.ContainsFunc(id, func(r rune) bool {
		return !alphanumeric(r) && r != '.' && r != '_' && r != '-'
	})
}

func alphanumeric(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
}

func spaceOrControl(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }

// sameOrigin reports whether both are absolute https URLs of one origin: the
// host without letter case and the port, 443 when none is named.
func sameOrigin(a, b string) bool {
	x, errX := httpx.ParseHTTPSURL(a)
	y, errY := httpx.ParseHTTPSURL(b)
	return errX == nil && errY == nil && authority(x) == authority(y)
}

// authority is the lowercased host with the port written out.
func authority(u *url.URL) string {
	port := u.Port()
	switch {
	case port != "":
	case u.Scheme == "http":
		port = "80"
	default:
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// returnAddress reads a URL a browser is sent back to: absolute https, or http
// on a loopback host, with no user info and no fragment.
func returnAddress(raw string) (*url.URL, bool) {
	const plain = "http://"
	if len(raw) < len(plain) || !strings.EqualFold(raw[:len(plain)], plain) {
		u, err := httpx.ParseHTTPSURL(raw)
		return u, err == nil
	}
	u, err := httpx.ParseHTTPSURL("https://" + raw[len(plain):])
	if err != nil || !loopback(u.Hostname()) {
		return nil, false
	}
	u.Scheme = "http"
	return u, true
}

// loopback reports whether host, without a port, names this machine.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
