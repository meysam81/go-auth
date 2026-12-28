package oidcrp_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

const issuer = "https://login.example.test"

// filled adds what every preset leaves to the application.
func filled(t *testing.T, p oidcrp.Provider) oidcrp.Provider {
	t.Helper()
	p.ID, p.Source, p.RedirectURI = providerID, oidcrp.Configured, callbackURI
	p.ClientID = "client"
	p.ClientSecret = keyring.NewSecret(random(t))
	return p
}

func generic(t *testing.T) oidcrp.Provider { t.Helper(); return filled(t, oidcrp.GenericOIDC(issuer)) }

func templated(t *testing.T) oidcrp.Provider {
	t.Helper()
	p := generic(t)
	p.Issuer, p.IssuerRule = issuer+"/{tenantid}/v2.0", oidcrp.TenantTemplate
	p.DiscoveryURL = issuer + "/common/.well-known/openid-configuration"
	return p
}

func plain(t *testing.T) oidcrp.Provider {
	t.Helper()
	return filled(t, oidcrp.Provider{
		Protocol: oidcrp.OAuth2, Issuer: issuer, IssuerRule: oidcrp.ExactIssuer, ClientAuth: oidcrp.ClientSecretPost,
		Endpoints: oidcrp.Endpoints{
			Authorization: issuer + "/authorize", Token: issuer + "/token",
			User: "https://api.example.test/user", Emails: "https://api.example.test/emails",
		},
		EmailProof: oidcrp.PrimaryVerifiedEmail, Authority: oidcrp.NoDomainAuthority, ResponseIssuer: oidcrp.ResponseIssuerRequired,
	})
}

// chosen is a connection a tenant added.
func chosen(p *oidcrp.Provider) { p.Source = oidcrp.RequestChosen }

// exchangeAt moves the endpoint the code and the proof of the client go to.
func exchangeAt(uri string) func(*oidcrp.Provider) {
	return func(p *oidcrp.Provider) {
		p.Endpoints = oidcrp.Endpoints{Authorization: p.Endpoints.Authorization, Token: uri, User: p.Endpoints.User, Emails: p.Endpoints.Emails}
	}
}

func TestValidate_Refusals(t *testing.T) {
	t.Parallel()
	type edit = func(*oidcrp.Provider)
	var none keyring.Secret
	badURLs := map[string]string{
		"empty": "", "http": "http://login.example.test", "relative": "/path", "no scheme": "login.example.test",
		"no host": "https:///path", "user info": "https://user@login.example.test", "fragment": issuer + "/#f",
		"empty fragment": issuer + "/#", "javascript": "javascript:alert(1)",
	}
	table := map[string]struct {
		from func(*testing.T) oidcrp.Provider
		edit edit
	}{
		"protocol unset":             {generic, func(p *oidcrp.Provider) { p.Protocol = oidcrp.ProtocolUnset }},
		"protocol past the last":     {generic, func(p *oidcrp.Provider) { p.Protocol = oidcrp.OAuth2 + 1 }},
		"source unset":               {generic, func(p *oidcrp.Provider) { p.Source = oidcrp.SourceUnset }},
		"source past the last":       {generic, func(p *oidcrp.Provider) { p.Source = oidcrp.RequestChosen + 1 }},
		"issuer rule unset":          {generic, func(p *oidcrp.Provider) { p.IssuerRule = oidcrp.IssuerUnset }},
		"issuer rule past the last":  {generic, func(p *oidcrp.Provider) { p.IssuerRule = oidcrp.TenantTemplate + 1 }},
		"email proof unset":          {generic, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.EmailProofUnset }},
		"email proof past the last":  {generic, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.PrimaryVerifiedEmail + 1 }},
		"response issuer unset":      {generic, func(p *oidcrp.Provider) { p.ResponseIssuer = oidcrp.ResponseIssuerUnset }},
		"response issuer past":       {generic, func(p *oidcrp.Provider) { p.ResponseIssuer = oidcrp.ResponseIssuerIfAdvertised + 1 }},
		"authority unset":            {generic, func(p *oidcrp.Provider) { p.Authority = oidcrp.AuthorityUnset }},
		"authority past the last":    {generic, func(p *oidcrp.Provider) { p.Authority = oidcrp.MemberOfIssuingTenant + 1 }},
		"client auth unset":          {generic, func(p *oidcrp.Provider) { p.ClientAuth = oidcrp.ClientAuthUnset }},
		"client auth past the last":  {generic, func(p *oidcrp.Provider) { p.ClientAuth = oidcrp.ClientAuthDiscovered + 1 }},
		"no id":                      {generic, func(p *oidcrp.Provider) { p.ID = "" }},
		"id of 65":                   {generic, func(p *oidcrp.Provider) { p.ID = strings.Repeat("a", 65) }},
		"id with a space":            {generic, func(p *oidcrp.Provider) { p.ID = "a b" }},
		"id with a slash":            {generic, func(p *oidcrp.Provider) { p.ID = "a/b" }},
		"id with a letter not ASCII": {generic, func(p *oidcrp.Provider) { p.ID = "idé" }},
		"no client id":               {generic, func(p *oidcrp.Provider) { p.ClientID = "" }},
		"no proof of the client":     {generic, func(p *oidcrp.Provider) { p.ClientSecret = none }},
		"issuer with a query":        {generic, func(p *oidcrp.Provider) { p.Issuer += "?a=b" }},
		"issuer with an empty query": {generic, func(p *oidcrp.Provider) { p.Issuer += "/?" }},
		"alias empty":                {generic, func(p *oidcrp.Provider) { p.IssuerAliases = []string{""} }},
		"alias of 256":               {generic, func(p *oidcrp.Provider) { p.IssuerAliases = []string{strings.Repeat("a", 256)} }},
		"alias with a space":         {generic, func(p *oidcrp.Provider) { p.IssuerAliases = []string{"ok", "a b"} }},
		"alias with a control":       {generic, func(p *oidcrp.Provider) { p.IssuerAliases = []string{"a\x00b"} }},
		"discovery without template": {generic, func(p *oidcrp.Provider) { p.DiscoveryURL = issuer + "/d" }},
		"no openid":                  {generic, func(p *oidcrp.Provider) { p.Scopes = []string{"email"} }},
		"endpoints for OIDC":         {generic, func(p *oidcrp.Provider) { p.Endpoints.User = issuer + "/user" }},
		"primary address for OIDC":   {generic, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.PrimaryVerifiedEmail }},
		"no algorithm":               {generic, func(p *oidcrp.Provider) { p.Algorithms = nil }},
		"no consumer domains":        {generic, func(p *oidcrp.Provider) { p.Authority = oidcrp.MemberOfIssuingTenant }},
		"chosen, hosted domain":      {generic, func(p *oidcrp.Provider) { chosen(p); p.Authority = oidcrp.HostedDomainClaim }},
		"chosen, issuing tenant": {generic, func(p *oidcrp.Provider) {
			chosen(p)
			p.Authority = oidcrp.MemberOfIssuingTenant
			p.ConsumerDomains = []string{"a.test"}
		}},
		"shared but configured":      {generic, func(p *oidcrp.Provider) { p.SharedRedirect = true }},
		"external entry but chosen":  {generic, func(p *oidcrp.Provider) { chosen(p); p.ExternalEntry = true }},
		"without issuer, not shared": {generic, func(p *oidcrp.Provider) { chosen(p); p.SharedRedirectWithoutIssuer = true }},
		"without issuer but required": {generic, func(p *oidcrp.Provider) {
			chosen(p)
			p.SharedRedirect, p.SharedRedirectWithoutIssuer = true, true
			p.ResponseIssuer = oidcrp.ResponseIssuerRequired
		}},

		"template without placeholder": {templated, func(p *oidcrp.Provider) { p.Issuer = issuer }},
		"template with two":            {templated, func(p *oidcrp.Provider) { p.Issuer += "/{tenantid}" }},
		"template in the host":         {templated, func(p *oidcrp.Provider) { p.Issuer = "https://{tenantid}.example.test/"; p.DiscoveryURL = p.Issuer }},
		"template without discovery":   {templated, func(p *oidcrp.Provider) { p.DiscoveryURL = "" }},
		"template with an alias":       {templated, func(p *oidcrp.Provider) { p.IssuerAliases = []string{"a"} }},
		"template but chosen":          {templated, chosen},
		"discovery on another host":    {templated, func(p *oidcrp.Provider) { p.DiscoveryURL = "https://evil.example.test/d" }},
		"discovery on another port":    {templated, func(p *oidcrp.Provider) { p.DiscoveryURL = issuer + ":8443/d" }},
		"discovery on another scheme":  {templated, func(p *oidcrp.Provider) { p.DiscoveryURL = "http://login.example.test/d" }},
		"OAuth2 with a template": {plain, func(p *oidcrp.Provider) {
			p.IssuerRule = oidcrp.TenantTemplate
			p.Issuer += "/{tenantid}"
			p.DiscoveryURL = issuer
		}},
		"OAuth2, discovered client": {plain, func(p *oidcrp.Provider) { p.ClientAuth = oidcrp.ClientAuthDiscovered }},
		"OAuth2, email_verified":    {plain, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.ClaimEmailVerified }},
		"OAuth2, xms_edov":          {plain, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.ClaimDomainOwnerVerified }},
		"OAuth2, hosted domain":     {plain, func(p *oidcrp.Provider) { p.Authority = oidcrp.HostedDomainClaim }},
		"OAuth2, issuing tenant": {plain, func(p *oidcrp.Provider) {
			p.Authority = oidcrp.MemberOfIssuingTenant
			p.ConsumerDomains = []string{"a.test"}
		}},
		"OAuth2, no authorization":  {plain, func(p *oidcrp.Provider) { p.Endpoints.Authorization = "" }},
		"OAuth2, no token endpoint": {plain, exchangeAt("")},
		"OAuth2, no user endpoint":  {plain, func(p *oidcrp.Provider) { p.Endpoints.User = "" }},
		"OAuth2, no user, no emails": {plain, func(p *oidcrp.Provider) {
			p.Endpoints.User, p.Endpoints.Emails = "", ""
			p.EmailProof = oidcrp.NeverProven
		}},
		"OAuth2, no emails endpoint":    {plain, func(p *oidcrp.Provider) { p.Endpoints.Emails = "" }},
		"OAuth2, authorization abroad":  {plain, func(p *oidcrp.Provider) { p.Endpoints.Authorization = "https://evil.example.test/authorize" }},
		"OAuth2, token endpoint abroad": {plain, exchangeAt("https://evil.example.test/token")},
		"OAuth2, chosen, user abroad":   {plain, func(p *oidcrp.Provider) { chosen(p); p.Endpoints.Emails = issuer + "/emails" }},
		"OAuth2, chosen, emails abroad": {plain, func(p *oidcrp.Provider) { chosen(p); p.Endpoints.User = issuer + "/user" }},
	}
	for _, alg := range []string{"none", "None", "HS256", "HS384", "HS512", "ES256K", "rs256", ""} {
		table["algorithm "+alg] = struct {
			from func(*testing.T) oidcrp.Provider
			edit edit
		}{generic, func(p *oidcrp.Provider) { p.Algorithms = append(p.Algorithms, alg) }}
	}
	// No address has such a domain, so the entry would drop the rule in silence.
	for _, entry := range []string{"", ".", " a.test", "a.test ", "@a.test", "*.a.test", ".a.test", "a.test..", "a..test", "é.test", "https://a.test", "192.0.2.1"} {
		table["consumer domain "+strconv.Quote(entry)] = struct {
			from func(*testing.T) oidcrp.Provider
			edit edit
		}{generic, func(p *oidcrp.Provider) {
			p.Authority, p.ConsumerDomains = oidcrp.MemberOfIssuingTenant, []string{"b.test", entry}
		}}
	}
	for name, bad := range badURLs {
		for field, target := range map[string]struct {
			from func(*testing.T) oidcrp.Provider
			set  func(*oidcrp.Provider) *string
		}{
			"issuer":        {generic, func(p *oidcrp.Provider) *string { return &p.Issuer }},
			"redirect":      {generic, func(p *oidcrp.Provider) *string { return &p.RedirectURI }},
			"discovery":     {templated, func(p *oidcrp.Provider) *string { return &p.DiscoveryURL }},
			"authorization": {plain, func(p *oidcrp.Provider) *string { return &p.Endpoints.Authorization }},
			"token":         {plain, func(p *oidcrp.Provider) *string { return &p.Endpoints.Token }},
			"user":          {plain, func(p *oidcrp.Provider) *string { return &p.Endpoints.User }},
			"emails":        {plain, func(p *oidcrp.Provider) *string { return &p.Endpoints.Emails }},
		} {
			table[field+", "+name] = struct {
				from func(*testing.T) oidcrp.Provider
				edit edit
			}{target.from, func(p *oidcrp.Provider) { *target.set(p) = bad }}
		}
	}
	for _, uri := range []string{
		"http://example.test/cb", "http://localhost.example.test/cb", "http://127.0.0.1.example.test/cb",
		"http://user@localhost/cb", "http://localhost/cb#f", "http:///cb", "http://10.0.0.1/cb", "ftp://localhost/cb",
	} {
		table["redirect "+uri] = struct {
			from func(*testing.T) oidcrp.Provider
			edit edit
		}{generic, func(p *oidcrp.Provider) { p.RedirectURI = uri }}
	}
	for name, tc := range table {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := tc.from(t)
			if err := p.Validate(); err != nil {
				t.Fatalf("the provider the row starts from is refused: %v", err)
			}
			tc.edit(&p)
			if err := p.Validate(); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestValidate_Accepts(t *testing.T) {
	t.Parallel()
	table := map[string]func(*oidcrp.Provider){
		"id of 1":      func(p *oidcrp.Provider) { p.ID = "-" },
		"id of 64":     func(p *oidcrp.Provider) { p.ID = strings.Repeat("azAZ09._-", 8)[:64] },
		"alias of 255": func(p *oidcrp.Provider) { p.IssuerAliases = []string{strings.Repeat("a", 255)} },
		"other case":   func(p *oidcrp.Provider) { *p = templated(t); p.DiscoveryURL = "https://LOGIN.example.test/d" },
		"port 443":     func(p *oidcrp.Provider) { *p = templated(t); p.DiscoveryURL = issuer + ":443/d" },
		"never proven": func(p *oidcrp.Provider) { *p = plain(t); p.Endpoints.Emails = ""; p.EmailProof = oidcrp.NeverProven },
		"chosen OAuth2": func(p *oidcrp.Provider) {
			*p = plain(t)
			chosen(p)
			p.Endpoints.User, p.Endpoints.Emails = issuer+"/u", issuer+"/e"
		},
		"shared": func(p *oidcrp.Provider) { chosen(p); p.SharedRedirect, p.SharedRedirectWithoutIssuer = true, true },
		"issuing tenant": func(p *oidcrp.Provider) {
			p.Authority, p.ConsumerDomains = oidcrp.MemberOfIssuingTenant, []string{"a.test", "A.Test", "a.test.", "xn--9ca.test"}
		},
	}
	for _, host := range []string{"localhost", "LOCALHOST:8080", "127.0.0.1", "127.8.8.8", "[::1]:3000"} {
		table["http on "+host] = func(p *oidcrp.Provider) { p.RedirectURI = "http://" + host + "/cb" }
	}
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"} {
		table[alg] = func(p *oidcrp.Provider) { p.Algorithms = []string{alg} }
	}
	for name, edit := range table {
		p := generic(t)
		edit(&p)
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// CWE-532: an application logs this error.
func TestValidate_ErrorHoldsNoSecret(t *testing.T) {
	t.Parallel()
	canary := random(t)
	for name, edit := range map[string]func(*oidcrp.Provider){
		"proof of the client": func(p *oidcrp.Provider) { p.ClientSecret = keyring.NewSecret(canary); p.Scopes = nil },
		"issuer":              func(p *oidcrp.Provider) { p.Issuer = "https://user:" + canary + "@login.example.test" },
		"redirect":            func(p *oidcrp.Provider) { p.RedirectURI = "https://user:" + canary + "@app.example.test" },
		"id":                  func(p *oidcrp.Provider) { p.ID = canary + canary },
		"algorithm":           func(p *oidcrp.Provider) { p.Algorithms = []string{canary} },
		"alias":               func(p *oidcrp.Provider) { p.IssuerAliases = []string{canary + " "} },
		"refused tenant":      func(p *oidcrp.Provider) { p.RefusedTenants = []string{canary + "."} },
		"grant error":         func(p *oidcrp.Provider) { p.GrantErrors = []string{canary + " "} },
		"consumer domain": func(p *oidcrp.Provider) {
			p.Authority, p.ConsumerDomains = oidcrp.MemberOfIssuingTenant, []string{canary + " "}
		},
		"provider domain": func(p *oidcrp.Provider) {
			p.Authority, p.ProviderDomains = oidcrp.HostedDomainClaim, []string{canary + " "}
		},
	} {
		p := generic(t)
		edit(&p)
		if err := p.Validate(); err == nil || strings.Contains(err.Error(), canary) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}
