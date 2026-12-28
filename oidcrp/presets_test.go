package oidcrp_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

func TestPresets_FilledInValidate(t *testing.T) {
	t.Parallel()
	single := oidcrp.GenericOIDC("https://login.microsoftonline.com/" + tenant + "/v2.0")
	many := oidcrp.Microsoft()
	single.EmailProof, single.Authority, single.ConsumerDomains = many.EmailProof, many.Authority, many.ConsumerDomains
	for name, preset := range map[string]oidcrp.Provider{
		"generic": oidcrp.GenericOIDC(issuer), "google": oidcrp.Google(), "microsoft": many, "one tenant": single,
	} {
		if err := preset.Validate(); err == nil {
			t.Errorf("%s: accepted without id, source, client and redirect URI", name)
		}
		if err := filled(t, preset).Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !slices.Contains(oidcrp.Google().IssuerAliases, "accounts.google.com") {
		t.Error("the Google preset lacks the second form of its issuer")
	}
}

func TestPresets_Values(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		got  func() oidcrp.Provider
		want oidcrp.Provider
	}{
		"GenericOIDC": {func() oidcrp.Provider { return oidcrp.GenericOIDC(issuer) }, oidcrp.Provider{
			Protocol: oidcrp.OIDC, Issuer: issuer, IssuerRule: oidcrp.ExactIssuer, ClientAuth: oidcrp.ClientSecretBasic,
			Scopes: []string{"openid", "email", "profile"}, Algorithms: []string{"RS256", "PS256", "ES256"},
			EmailProof: oidcrp.ClaimEmailVerified, Authority: oidcrp.NoDomainAuthority,
			ResponseIssuer: oidcrp.ResponseIssuerIfAdvertised, Claims: []string{"name"},
		}},
		"Google": {oidcrp.Google, oidcrp.Provider{
			Protocol: oidcrp.OIDC, Issuer: "https://accounts.google.com", IssuerAliases: []string{"accounts.google.com"},
			IssuerRule: oidcrp.ExactIssuer, ClientAuth: oidcrp.ClientSecretPost,
			Scopes: []string{"openid", "email", "profile"}, Algorithms: []string{"RS256"},
			EmailProof: oidcrp.ClaimEmailVerified, Authority: oidcrp.HostedDomainClaim, ProviderDomains: []string{"gmail.com"},
			ResponseIssuer: oidcrp.ResponseIssuerRequired, Claims: []string{"hd", "name", "given_name", "family_name", "picture"},
		}},
		"Microsoft": {oidcrp.Microsoft, oidcrp.Provider{
			Protocol: oidcrp.OIDC, Issuer: "https://login.microsoftonline.com/{tenantid}/v2.0", IssuerRule: oidcrp.TenantTemplate,
			DiscoveryURL: "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration",
			ClientAuth:   oidcrp.ClientSecretPost, Scopes: []string{"openid", "profile", "email"}, Algorithms: []string{"RS256"},
			EmailProof: oidcrp.ClaimDomainOwnerVerified, Authority: oidcrp.MemberOfIssuingTenant,
			ResponseIssuer:  oidcrp.ResponseIssuerIfAdvertised,
			ConsumerDomains: []string{"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com"},
			RefusedTenants:  []string{"9188040d-6c67-4c5b-b112-36a304b66dad"},
			Claims:          []string{"oid", "name", "preferred_username"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, again := tc.got(), tc.got()
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
			if got.ExternalEntry || got.ReturnTokens {
				t.Error("ExternalEntry or ReturnTokens is on")
			}
			for _, list := range [][]string{got.IssuerAliases, got.Scopes, got.Algorithms, got.ProviderDomains, got.ConsumerDomains, got.RefusedTenants, got.Claims} {
				for i := range list {
					list[i] = "edited"
				}
			}
			if !reflect.DeepEqual(again, tc.want) {
				t.Error("two calls share a slice")
			}
		})
	}
}
