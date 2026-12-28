package oidcrp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/meysam81/go-auth/v2/keyring"
)

// Upstream is the provider's own account of the sign-in. It is information,
// never a session method.
type Upstream struct {
	AMR []string
	ACR string
}

// Verified is what the provider proved.
type Verified struct {
	ProviderID          string
	Issuer              string    // concrete, never a template; the Provider's Issuer for an alias or the OAuth 2.0 profile
	Subject             string    // never empty
	Tenant              string    // the tid claim, or ""
	Email               string    // set only when the provider proves the address
	UnprovenEmail       string    // never a key for linking or provisioning
	UnprovenEmailSource string    // "email", "preferred_username" or "emails_endpoint"
	EmailDenied         bool      // the provider said in so many words that the address is not verified
	AuthorityDomain     string    // the domain the provider speaks for, or ""
	AuthTime            time.Time // auth_time, or zero
	Upstream            Upstream
	Claims              json.RawMessage // an object with the allow-listed members only
}

// Tokens of the provider, only with Provider.ReturnTokens.
type Tokens struct {
	Access           keyring.Secret
	Refresh          keyring.Secret
	IDToken          keyring.Secret
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

// Result of a verified callback.
type Result struct {
	Verified Verified
	Purpose  Purpose
	Subject  string // Link only
	Session  string // Link only
	ReturnTo string
	AppData  []byte
	Tokens   *Tokens
	Clear    *http.Cookie // expires the binding cookie; send it when no Handoff follows

	state string // of the flow; empty in a Result that Complete did not return
}

// facts are the statements of an accepted ID token.
func facts(p Provider, id identity) Verified {
	m := id.claims
	v := Verified{
		ProviderID: p.ID, Issuer: id.issuer, Subject: id.subject, Tenant: id.tenant, Claims: listed(m, p.Claims),
	}
	v.AuthTime, _ = numericDate(m["auth_time"])
	v.Upstream.AMR, _ = texts(m["amr"])
	v.Upstream.ACR, _ = text(m["acr"])

	raw, source := m[claimEmail], claimEmail
	if raw == nil {
		raw, source = m[claimPreferredUsername], claimPreferredUsername
	}
	given, ok := text(raw)
	if !ok || !address(given) {
		return v
	}
	proven, denied := proof(p.EmailProof, m)
	switch {
	case source == claimEmail && proven:
		v.Email = given
		v.AuthorityDomain = authorityDomain(p, id, given)
	default:
		v.UnprovenEmail, v.UnprovenEmailSource = given, source
		v.EmailDenied = source == claimEmail && denied
	}
	return v
}

// proof reads the one claim that proves an address for this provider.
func proof(rule EmailProof, m map[string]json.RawMessage) (proven, denied bool) {
	switch rule {
	case ClaimEmailVerified:
		said := string(m["email_verified"])
		return said == "true" || said == `"true"`, said == "false" || said == `"false"`
	case ClaimDomainOwnerVerified:
		said := string(m["xms_edov"])
		return said == "true" || said == `"true"` || said == `"1"`, said == "false" || said == `"false"`
	default:
		return false, false
	}
}

// authorityDomain is the domain of a proven address if the provider speaks for
// it.
func authorityDomain(p Provider, id identity, email string) string {
	domain := asciiDomain(email[strings.IndexByte(email, '@')+1:])
	if domain == "" {
		return ""
	}
	speaks := false
	switch p.Authority {
	case HostedDomainClaim:
		hd, _ := text(id.claims["hd"])
		speaks = hd != "" || slices.Contains(p.ProviderDomains, domain)
	case MemberOfIssuingTenant:
		// A guest, a token without acct and an account another identity provider
		// authenticated have none: xms_edov is true for some of them.
		idp, _ := text(id.claims["idp"])
		speaks = string(id.claims["acct"]) == "0" && (id.claims["idp"] == nil || idp == id.issuer) &&
			!slices.ContainsFunc(p.ConsumerDomains, func(entry string) bool { return listedDomain(entry) == domain })
	default:
	}
	if !speaks {
		return ""
	}
	return domain
}

// listedDomain reads an entry of ConsumerDomains, which an application may have
// written with a capital letter or a final dot. It returns "" for an entry that
// no address could match.
func listedDomain(entry string) string { return asciiDomain(strings.TrimSuffix(entry, ".")) }

// asciiDomain lowercases a domain name, or returns "" for anything else: a
// lookalike that folds to a listed domain, a final dot that hides one, an
// address literal.
func asciiDomain(s string) string {
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || strings.ContainsFunc(label, func(r rune) bool { return !alphanumeric(r) && r != '-' }) {
			return ""
		}
	}
	return strings.ToLower(s)
}

// listed builds an object of the named members, each as the provider wrote it.
func listed(m map[string]json.RawMessage, names []string) json.RawMessage {
	var out bytes.Buffer
	done := map[string]bool{}
	for _, name := range names {
		raw, present := m[name]
		if !present || done[name] {
			continue
		}
		done[name] = true
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		key, err := json.Marshal(name)
		if err != nil {
			continue
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(raw)
	}
	return json.RawMessage("{" + out.String() + "}")
}
