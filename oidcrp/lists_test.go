package oidcrp_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// notTenants are entries no tid under a template can equal, most of them
// a tenant id as somebody might paste it.
var notTenants = []string{
	"", " ", " aa-1", "aa-1 ", "aa-1\n", "\taa-1", "aa-1\x00", "{aa-1}", `"aa-1"`, "aa-1.", "urn:uuid:aa-1",
	"aa-1,bb-2", "aa_1", "tenant.example", "é", "aa\u2011one", "\xff", "{tenantid}", "*",
}

// CWE-184: a refused tenant that is written wrongly refuses nobody, and the
// tenant signs in. Validate refuses the entry instead, under every rule for the
// issuer, wherever it stands in the list.
func TestValidate_DenyListThatDeniesNothing(t *testing.T) {
	t.Parallel()
	for name, from := range map[string]func(*testing.T) oidcrp.Provider{"exact": generic, "template": templated} {
		for _, entry := range notTenants {
			for at, list := range [][]string{{entry, "bb-2"}, {"bb-2", entry}} {
				p := from(t)
				p.RefusedTenants = list
				refusedEntry(t, name, p, "RefusedTenants", at, entry)
			}
		}
		p := from(t)
		p.RefusedTenants = []string{"9188040d-6c67-4c5b-b112-36a304b66dad", "9188040D-6C67-4C5B-B112-36A304B66DAD", "aa-1", "a", "0"}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: tenants are refused: %v", name, err)
		}
	}
}

// CWE-184, through the handshake: a connection whose list was saved with a
// malformed entry starts nothing, and one edited in flight completes nothing.
func TestComplete_DenyListThatDeniesNothing(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{"generic": oidcrptest.GenericOIDC, "microsoft": oidcrptest.MicrosoftProfile}, func(t *testing.T, p oidcrptest.Profile) {
		malformed := func(p *oidcrp.Provider) { p.RefusedTenants = append(slices.Clone(p.RefusedTenants), " aa-1") }
		r := newRig(t, p)
		request := r.visit(r.begin())
		r.catalog.edit(providerID, malformed)
		r.log.take()
		res, err := r.finish(request)
		r.invalid(t, res, err, audit.ReasonProvider)

		if _, err = r.tryBegin(); !errors.Is(err, oidcrp.ErrRefused) {
			t.Errorf("a sign-in began with a list that refuses nobody: %v", err)
		}
	})
}

// Every entry Validate accepts does refuse its tenant.
func TestRefusedTenants_EveryAcceptedEntryRefuses(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	for _, entry := range append([]string{"aa-1", "AA-1", "9188040D-6C67-4C5B-B112-36A304B66DAD", "-", "0"}, notTenants...) {
		p := generic(t)
		p.RefusedTenants = []string{entry}
		if p.Validate() != nil {
			continue
		}
		w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.RefusedTenants = []string{"other", entry} })
		for _, tid := range []string{entry, strings.ToLower(entry), strings.ToUpper(entry)} {
			w.log.take()
			res, err := w.signIn(map[string]string{"tid": strconv.Quote(tid)})
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
}

// CWE-183: an entry that can match nothing is a rule that is off without a sign.
// Every list a rule compares with says so.
func TestValidate_ListEntryThatMatchesNothing(t *testing.T) {
	t.Parallel()
	domains := []string{"", ".", " a.test", "a.test ", "@a.test", "*.a.test", ".a.test", "a.test..", "a..test", "é.test", "https://a.test", "192.0.2.1"}
	for field, list := range map[string]struct {
		set       func(*oidcrp.Provider, []string)
		good      []string
		malformed []string
	}{
		"ConsumerDomains": {func(p *oidcrp.Provider, l []string) {
			p.Authority, p.ConsumerDomains = oidcrp.MemberOfIssuingTenant, l
		}, []string{"b.test", "B.Test", "b.test."}, domains},
		// The contract of this one asks for lower case, and it grants.
		"ProviderDomains": {func(p *oidcrp.Provider, l []string) {
			p.Authority, p.ProviderDomains = oidcrp.HostedDomainClaim, l
		}, []string{"b.test", "xn--9ca.test"}, append([]string{"A.test", "a.test."}, domains...)},
		"GrantErrors": {func(p *oidcrp.Provider, l []string) { p.GrantErrors = l },
			[]string{"bad_verification_code", "a b", "!", "~"},
			[]string{"", " ", " bad", "bad ", "bad\n", "ba\x00d", "b\"d", `b\d`, "b\x7fd", "bäd", "\xff"}},
		"IssuerAliases": {func(p *oidcrp.Provider, l []string) { p.IssuerAliases = l },
			[]string{"accounts.example", "é"}, []string{"", " a", "a\t", "a\x00b", strings.Repeat("a", 256), "\xff"}},
		"Algorithms": {func(p *oidcrp.Provider, l []string) { p.Algorithms = l },
			[]string{"ES256", "RS256"}, []string{"", "none", "HS256", "rs256", " RS256"}},
	} {
		for _, entry := range list.malformed {
			for at, entries := range [][]string{{entry, list.good[0]}, {list.good[0], entry}} {
				p := generic(t)
				list.set(&p, entries)
				refusedEntry(t, field, p, field, at, entry)
			}
		}
		p := generic(t)
		list.set(&p, list.good)
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %q refused: %v", field, list.good, err)
		}
	}
}

// CWE-184, CWE-1188: a list that no rule of the same provider reads does nothing, and
// whoever wrote it believes that it does. A deny list then denies nobody. Validate says
// so for the list itself, whatever is in it, and says nothing about an empty one.
func TestValidate_ListNoRuleReads(t *testing.T) {
	t.Parallel()
	type list struct {
		field string
		set   func(*oidcrp.Provider, []string)
		good  string
	}
	refused := list{"RefusedTenants", func(p *oidcrp.Provider, l []string) { p.RefusedTenants = l }, "aa-1"}
	consumers := list{"ConsumerDomains", func(p *oidcrp.Provider, l []string) { p.ConsumerDomains = l }, "a.test"}
	own := list{"ProviderDomains", func(p *oidcrp.Provider, l []string) { p.ProviderDomains = l }, "a.test"}
	aliases := list{"IssuerAliases", func(p *oidcrp.Provider, l []string) { p.IssuerAliases = l }, "login.example.test"}
	algorithms := list{"Algorithms", func(p *oidcrp.Provider, l []string) { p.Algorithms = l }, "RS256"}
	under := func(from func(*testing.T) oidcrp.Provider, a oidcrp.DomainAuthority) func(*testing.T) oidcrp.Provider {
		return func(t *testing.T) oidcrp.Provider {
			t.Helper()
			p := from(t)
			p.Authority = a
			if a == oidcrp.MemberOfIssuingTenant {
				p.ConsumerDomains = []string{"b.test"}
			}
			return p
		}
	}
	for name, tc := range map[string]struct {
		from func(*testing.T) oidcrp.Provider
		list
	}{
		// Nothing of the OAuth 2.0 profile has a tid, an iss or a signature.
		"OAuth2, refused tenants":                  {plain, refused},
		"OAuth2, aliases":                          {plain, aliases},
		"OAuth2, algorithms":                       {plain, algorithms},
		"OAuth2, consumer domains":                 {plain, consumers},
		"OAuth2, provider domains":                 {plain, own},
		"no authority, consumer domains":           {generic, consumers},
		"no authority, provider domains":           {generic, own},
		"template, no authority, consumer domains": {templated, consumers},
		"hosted domain, consumer domains":          {under(generic, oidcrp.HostedDomainClaim), consumers},
		"issuing tenant, provider domains":         {under(generic, oidcrp.MemberOfIssuingTenant), own},
	} {
		for form, entries := range map[string][]string{"one": {tc.good}, "two": {tc.good, tc.good}, "malformed": {" "}} {
			p := tc.from(t)
			if err := p.Validate(); err != nil {
				t.Fatalf("%s: the provider the row starts from is refused: %v", name, err)
			}
			tc.set(&p, entries)
			if err := p.Validate(); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Errorf("%s, %s: error %v, want one that names %s", name, form, err, tc.field)
			}
		}
		p := tc.from(t)
		tc.set(&p, []string{})
		if err := p.Validate(); err != nil {
			t.Errorf("%s: an empty list is refused: %v", name, err)
		}
	}
	// Where a rule reads it, the same list is accepted.
	for name, tc := range map[string]struct {
		from func(*testing.T) oidcrp.Provider
		list
	}{
		"exact, refused tenants": {generic, refused}, "template, refused tenants": {templated, refused},
		"aliases": {generic, aliases}, "algorithms": {generic, algorithms},
		"provider domains": {under(generic, oidcrp.HostedDomainClaim), own}, "consumer domains": {under(templated, oidcrp.MemberOfIssuingTenant), consumers},
	} {
		p := tc.from(t)
		tc.set(&p, []string{tc.good})
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// refusedEntry wants a refusal that names the list and the place of the entry.
func refusedEntry(t *testing.T, name string, p oidcrp.Provider, field string, at int, entry string) {
	t.Helper()
	err := p.Validate()
	if err == nil {
		t.Errorf("%s: %s with %q at %d is accepted", name, field, entry, at)
		return
	}
	if !strings.Contains(err.Error(), field+"["+strconv.Itoa(at)+"]") {
		t.Errorf("%s: %q at %d: the error does not name the entry: %v", name, entry, at, err)
	}
}
