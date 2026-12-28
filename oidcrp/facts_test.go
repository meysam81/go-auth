package oidcrp_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// says runs one flow with these claims and returns what was verified.
func (w *wire) says(change map[string]string) oidcrp.Verified {
	w.t.Helper()
	res, err := w.signIn(change)
	if err != nil {
		w.t.Fatalf("claims %v: %v", change, err)
	}
	w.log.take()
	return res.Verified
}

// F-01, the class of CVE-2023-28131: an address is a fact only when the provider
// says it is verified.
func TestVerified_EmailProof(t *testing.T) {
	t.Parallel()
	type want struct{ proven, denied bool }
	for claim, rule := range map[string]oidcrp.EmailProof{"email_verified": oidcrp.ClaimEmailVerified, "xms_edov": oidcrp.ClaimDomainOwnerVerified} {
		w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.EmailProof = rule })
		other := map[string]string{"email_verified": "xms_edov", "xms_edov": "email_verified"}[claim]
		for given, tc := range map[string]want{
			"true": {proven: true}, `"true"`: {proven: true}, `"1"`: {proven: claim == "xms_edov"},
			"false": {denied: true}, `"false"`: {denied: true},
			"": {}, "null": {}, "1": {}, `"TRUE"`: {}, `"yes"`: {}, "[true]": {}, `"true "`: {}, "0": {}, `"0"`: {},
		} {
			v := w.says(map[string]string{"email": `"a@b.test"`, claim: given, other: "true"})
			got := want{proven: v.Email == "a@b.test", denied: v.EmailDenied}
			if got != tc || (v.UnprovenEmail == "a@b.test") == got.proven || (v.UnprovenEmailSource == "email") == got.proven {
				t.Errorf("%s = %s: %+v", claim, given, v)
			}
		}
	}
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.NeverProven })
	if v := w.says(map[string]string{"email": `"a@b.test"`, "email_verified": "true", "xms_edov": "true"}); v.Email != "" || v.UnprovenEmail != "a@b.test" {
		t.Errorf("never proven: %+v", v)
	}

	r := newRig(t, oidcrptest.GenericOIDC)
	for given, tc := range map[oidcrptest.Claim]want{
		oidcrptest.Absent: {}, oidcrptest.True: {proven: true}, oidcrptest.False: {denied: true},
		oidcrptest.StringTrue: {proven: true}, oidcrptest.StringFalse: {denied: true},
	} {
		who := account(oidcrptest.GenericOIDC)
		who.EmailVerified = given
		r.idp.SignIn(who)
		res, err := r.complete()
		if err != nil || (res.Verified.Email != "") != tc.proven || res.Verified.EmailDenied != tc.denied {
			t.Errorf("claim %d: %+v, %v", given, res.Verified, err)
		}
	}
}

func TestVerified_UnprovenSources(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	for name, tc := range map[string]struct {
		claims         map[string]string
		source, unread string
	}{
		"email first":              {map[string]string{"email": `"a@b.test"`, "preferred_username": `"c@d.test"`}, "email", "a@b.test"},
		"a name that is one":       {map[string]string{"preferred_username": `"c@d.test"`, "email_verified": "true"}, "preferred_username", "c@d.test"},
		"a denied word for a name": {map[string]string{"preferred_username": `"c@d.test"`, "email_verified": "false"}, "preferred_username", "c@d.test"},
		"a name that is none":      {map[string]string{"preferred_username": `"ada"`}, "", ""},
		"an email that is none":    {map[string]string{"email": `"ada"`, "email_verified": "true", "preferred_username": `"c@d.test"`}, "", ""},
		"a null email":             {map[string]string{"email": "null", "preferred_username": `"c@d.test"`}, "", ""},
		"nothing":                  {nil, "", ""},
	} {
		v := w.says(tc.claims)
		if v.Email != "" || v.UnprovenEmail != tc.unread || v.UnprovenEmailSource != tc.source || v.EmailDenied || v.AuthorityDomain != "" {
			t.Errorf("%s: %+v", name, v)
		}
	}
	r := newRig(t, oidcrptest.GenericOIDC, func(p *oidcrp.Provider) { p.Scopes = []string{"openid"} })
	res, err := r.complete()
	if err != nil || res.Verified.Email != "" || res.Verified.UnprovenEmail != "" {
		t.Errorf("no address scope: %+v, %v", res.Verified, err)
	}
}

// Whoever chose the connection signs its claims.
func TestAuthority_TenantProvider(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC, chosen)
	v := w.says(map[string]string{
		"email": `"ceo@victim.example"`, "email_verified": "true", "hd": `"victim.example"`, "xms_edov": "true", "acct": "0", "tid": `"t"`,
	})
	if v.AuthorityDomain != "" || v.Email != "ceo@victim.example" {
		t.Errorf("a hostile connection: %+v", v)
	}
}

func TestAuthority_IssuingTenantConditions(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.MicrosoftProfile)
	for name, tc := range map[string]struct {
		edit func(*oidcrptest.Identity)
		want string
	}{
		"a member":           {func(*oidcrptest.Identity) {}, "workplace.example"},
		"a guest":            {func(id *oidcrptest.Identity) { id.Membership = oidcrptest.Guest }, ""},
		"no acct":            {func(id *oidcrptest.Identity) { id.Membership = oidcrptest.MembershipAbsent }, ""},
		"another provider":   {func(id *oidcrptest.Identity) { id.IdentityProvider = "live.com" }, ""},
		"a consumer address": {func(id *oidcrptest.Identity) { id.Email = "someone@Outlook.com" }, ""},
		"an unproven one":    {func(id *oidcrptest.Identity) { id.DomainOwnerVerified = oidcrptest.False }, ""},
	} {
		who := account(oidcrptest.MicrosoftProfile)
		tc.edit(&who)
		r.idp.SignIn(who)
		res, err := r.complete()
		if err != nil || res.Verified.AuthorityDomain != tc.want {
			t.Errorf("%s: authority %q, want %q (%v)", name, res.Verified.AuthorityDomain, tc.want, err)
		}
	}
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) {
		p.Authority, p.ConsumerDomains = oidcrp.MemberOfIssuingTenant, []string{"gmail.com"}
	})
	own := strconv.Quote(w.server.URL)
	for _, tc := range []struct{ acct, idp, want string }{
		{"0", "", "b.test"}, {"0", own, "b.test"}, {`"0"`, "", ""}, {"1", "", ""}, {"0.0", "", ""}, {"-0", "", ""}, {"false", "", ""},
		{"null", "", ""}, {"0", "null", ""}, {"0", "1", ""}, {"0", `""`, ""}, {"0", `"https://b.test"`, ""},
	} {
		v := w.says(map[string]string{"email": `"a@B.test"`, "email_verified": "true", "acct": tc.acct, "idp": tc.idp})
		if v.AuthorityDomain != tc.want {
			t.Errorf("acct %s, idp %s: authority %q, want %q", tc.acct, tc.idp, v.AuthorityDomain, tc.want)
		}
	}
}

// Consumer domains never carry authority. An application extends the list, and a
// capital letter or a final dot in an entry must not switch the rule off.
func TestAuthority_ConsumerDomainInAnyCase(t *testing.T) {
	t.Parallel()
	for _, entry := range []string{"mail.example", "Mail.Example", "mail.example.", "MAIL.EXAMPLE."} {
		r := newRig(t, oidcrptest.MicrosoftProfile, func(p *oidcrp.Provider) {
			p.ConsumerDomains = append(slices.Clone(p.ConsumerDomains), entry)
		})
		who := account(oidcrptest.MicrosoftProfile)
		who.Email = "person@mail.example"
		r.idp.SignIn(who)
		res, err := r.complete()
		r.accepted(t, res, err)
		if res.Verified.Email != who.Email || res.Verified.AuthorityDomain != "" {
			t.Errorf("entry %s: address %q, authority over %q", entry, res.Verified.Email, res.Verified.AuthorityDomain)
		}
	}
}

func hosted(p *oidcrp.Provider) {
	p.Authority, p.ProviderDomains = oidcrp.HostedDomainClaim, []string{"gmail.com"}
}

func TestAuthority_HostedDomain(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC, hosted)
	for _, tc := range []struct{ email, hd, verified, want string }{
		{"a@b.test", `"b.test"`, "true", "b.test"}, {"a@B.Test", `"b.test"`, "true", "b.test"}, {"a@b.test", "", "true", ""},
		{"a@b.test", `""`, "true", ""}, {"a@b.test", "null", "true", ""}, {"a@b.test", "true", "true", ""},
		{"a@gmail.com", "", "true", "gmail.com"}, {"a@GMAIL.com", "", "true", "gmail.com"}, {"a@gmail.com", "", "false", ""},
		{"a@b.test", `"b.test"`, "false", ""}, {"a@notgmail.com", "", "true", ""},
	} {
		v := w.says(map[string]string{"email": strconv.Quote(tc.email), "email_verified": tc.verified, "hd": tc.hd})
		if v.AuthorityDomain != tc.want {
			t.Errorf("%s with hd %s, verified %s: authority %q, want %q", tc.email, tc.hd, tc.verified, v.AuthorityDomain, tc.want)
		}
	}
	r := newRig(t, oidcrptest.GoogleProfile)
	who := account(oidcrptest.GoogleProfile)
	who.HostedDomain = ""
	r.idp.SignIn(who)
	res, err := r.complete()
	if err != nil || res.Verified.AuthorityDomain != "" || res.Verified.Email != person {
		t.Errorf("a hosted address without hd: %+v, %v", res.Verified, err)
	}
}

// CWE-178: a lookalike that folds to a listed domain is not that domain.
func TestAuthority_DomainIsASCII(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC, hosted)
	for _, domain := range []string{
		"\u212aelvin.test", "gmail.com.", ".gmail.com", "a..b", "[127.0.0.1]", "127.0.0.1", "a_b.test", "b\u00fccher.test", "gma\u0131l.com",
	} {
		v := w.says(map[string]string{"email": strconv.Quote("a@" + domain), "email_verified": "true", "hd": `"b.test"`})
		if v.AuthorityDomain != "" || v.Email == "" {
			t.Errorf("%q: authority %q for the address %q", domain, v.AuthorityDomain, v.Email)
		}
	}
	for _, domain := range []string{"a-b.test", "0.example", "localhost", "xn--bcher-kva.test"} {
		if v := w.says(map[string]string{"email": strconv.Quote("a@" + domain), "email_verified": "true", "hd": `"b.test"`}); v.AuthorityDomain != domain {
			t.Errorf("%q: authority %q", domain, v.AuthorityDomain)
		}
	}
}

func TestVerified_NamesUpstreamAndClaims(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GoogleProfile)
	who := account(oidcrptest.GoogleProfile)
	who.AMR, who.ACR, who.AuthTime = []string{"pwd", "mfa"}, "urn:x", start.Add(-time.Hour)
	who.GivenName, who.FamilyName = "Ada", "Person"
	r.idp.SignIn(who)
	res, err := r.complete()
	v := res.Verified
	if err != nil || !slices.Equal(v.Upstream.AMR, who.AMR) || v.Upstream.ACR != "urn:x" || !v.AuthTime.Equal(who.AuthTime) {
		t.Errorf("upstream %+v at %v, %v", v.Upstream, v.AuthTime, err)
	}
	if want := `{"hd":"workplace.example","name":"Ada Person","given_name":"Ada","family_name":"Person"}`; string(v.Claims) != want {
		t.Errorf("claims %s, want %s", v.Claims, want)
	}

	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.Claims = []string{"n", "a<b", "n", "missing"} })
	v = w.says(map[string]string{
		"amr": `["pwd",1]`, "acr": "1", "auth_time": `"1"`, "n": `{"x":1.0,  "y":"<>"}`, "a<b": "null", "unasked": `"unlisted"`,
	})
	if v.Upstream.AMR != nil || v.Upstream.ACR != "" || !v.AuthTime.IsZero() {
		t.Errorf("of the wrong type: %+v at %v", v.Upstream, v.AuthTime)
	}
	if want := `{"n":{"x":1.0,  "y":"<>"},"a\u003cb":null}`; string(v.Claims) != want {
		t.Errorf("claims %s, want %s", v.Claims, want)
	}
	if v = w.says(nil); string(v.Claims) != "{}" {
		t.Errorf("no listed claim: %s", v.Claims)
	}
}

func TestTokens_ReturnedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		access, refresh := random(t), random(t)
		for _, asked4 := range []bool{false, true} {
			w := newWire(t, protocol, func(p *oidcrp.Provider) { p.ReturnTokens = asked4 })
			w.reply("/user", http.StatusOK, `{"id":1}`)
			w.reply("/emails", http.StatusOK, `[]`)
			for given, life := range map[string]time.Duration{
				"3600": time.Hour, "1": time.Second, "": 0, "0": 0, "-1": 0, "1.5": 0, `"3600"`: 0, "null": 0, "1e3": 0,
				"9223372036": 9223372036 * time.Second, "9223372037": 0, "99999999999999999999": 0,
			} {
				b := w.begin()
				raw := signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil))
				w.reply("/token", http.StatusOK, object(map[string]string{
					"access_token": strconv.Quote(access), "refresh_token": strconv.Quote(refresh), "token_type": `"Bearer"`,
					"id_token": strconv.Quote(raw), "expires_in": given, "refresh_token_expires_in": given,
				}, nil))
				res, err := w.finish(w.back(b))
				w.accepted(t, res, err)
				if !asked4 {
					if res.Tokens != nil {
						t.Error("tokens nobody asked for")
					}
					continue
				}
				var want time.Time
				if life != 0 {
					want = start.Add(life)
				}
				got := res.Tokens
				if got == nil || got.Access.Reveal() != access || got.Refresh.Reveal() != refresh || got.IDToken.Reveal() != raw {
					t.Fatal("the tokens are not those of the answer")
				}
				if !got.AccessExpiresAt.Equal(want) || !got.RefreshExpiresAt.Equal(want) {
					t.Errorf("expires_in %s: %v and %v, want %v", given, got.AccessExpiresAt, got.RefreshExpiresAt, want)
				}
				encoded, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}
				for _, printed := range []string{fmt.Sprintf("%v %+v %#v", res, res, *res.Tokens), string(encoded)} {
					for _, canary := range []string{access, refresh, raw} {
						if strings.Contains(printed, canary) {
							t.Error("a printed Result holds a token")
						}
					}
				}
			}
		}
	})
}
