package oidcrp_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// attacked runs one flow of r while the mock forges a.
func (r *rig) attacked(a oidcrptest.Attack) (oidcrp.Result, error) {
	r.t.Helper()
	r.idp.Arm(a)
	request := r.visit(r.begin())
	r.log.take()
	return r.finish(request)
}

var signedProfiles = map[string]oidcrptest.Profile{
	"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile, "microsoft": oidcrptest.MicrosoftProfile,
}

// RFC 8725 sections 3.1 and 3.2; the class of CVE-2015-9235.
func TestIDToken_Signature(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for name, a := range map[string]oidcrptest.Attack{
			"none": oidcrptest.AlgorithmNone, "HMAC under the public key": oidcrptest.HMACWithPublicKey,
			"RS512": oidcrptest.DisallowedAlgorithm, "a key for encryption": oidcrptest.EncryptionKey,
			"an unknown kid": oidcrptest.UnknownKeyID, "the kid of another key": oidcrptest.SwappedKeyID,
			"two signatures": oidcrptest.MultipleSignatures,
		} {
			t.Log(name)
			res, err := r.attacked(a)
			r.invalid(t, res, err, audit.ReasonSignature)
		}
		if exchanges(r.idp) != 7 {
			t.Errorf("%d tokens were judged, want 7", exchanges(r.idp))
		}
		res, err := r.attacked(oidcrptest.NoAttack)
		r.accepted(t, res, err)
	})
}

// A key set of all tenants: the key of one tenant signs for no other.
func TestIDToken_ForeignKeyIssuer(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.MicrosoftProfile)
	res, err := r.attacked(oidcrptest.ForeignKeyIssuer)
	r.invalid(t, res, err, audit.ReasonSignature)
	if received(r.idp, "/keys") == 0 {
		t.Error("the forged key set was not read")
	}

	w := newTemplated(t)
	for key, ok := range map[string]bool{
		`"issuer":` + strconv.Quote(w.server.URL+"/{tenantid}/v2.0"):  true,
		`"issuer":` + strconv.Quote(w.server.URL+"/"+tenant+"/v2.0"):  true,
		`"issuer":` + strconv.Quote(w.server.URL+"/another-one/v2.0"): false,
		`"use":"sig"`: false, `"issuer":""`: false, `"issuer":null`: false,
	} {
		w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1",`+key)))
		w.clock.move(2 * time.Hour)
		res, err := w.signIn(w.of(tenant))
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, audit.ReasonSignature)
		}
	}
}

// newTemplated is a wire whose issuer holds {tenantid}.
func newTemplated(t *testing.T) *wire {
	t.Helper()
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) {
		p.IssuerRule, p.DiscoveryURL, p.Issuer = oidcrp.TenantTemplate, p.Issuer+wellKnown, p.Issuer+"/{tenantid}/v2.0"
		p.RefusedTenants = []string{"9188040d-6c67-4c5b-b112-36a304b66dad"}
	})
	template := strconv.Quote(w.server.URL + "/{tenantid}/v2.0")
	w.reply(wellKnown, http.StatusOK, w.discovery(map[string]string{"issuer": template}))
	w.reply("/keys", http.StatusOK, keySet(publicKey(w.key, `"kid":"k1","issuer":`+template)))
	return w
}

// of are the claims of a tenant.
func (w *wire) of(tid string) map[string]string {
	return map[string]string{"tid": strconv.Quote(tid), "iss": strconv.Quote(w.server.URL + "/" + tid + "/v2.0")}
}

func TestIDToken_Tenant(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{"microsoft": oidcrptest.MicrosoftProfile}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for _, a := range []oidcrptest.Attack{oidcrptest.ForeignTenant, oidcrptest.ConsumerTenant} {
			res, err := r.attacked(a)
			r.invalid(t, res, err, audit.ReasonClaims)
		}
	})
	w := newTemplated(t)
	res, err := w.signIn(w.of(tenant))
	if err != nil || res.Verified.Tenant != tenant || res.Verified.Issuer != w.server.URL+"/"+tenant+"/v2.0" {
		t.Errorf("an honest tenant: %+v, %v", res.Verified, err)
	}
	const consumers = "9188040D-6C67-4C5B-B112-36A304B66DAD"
	for name, claims := range map[string]map[string]string{
		"the refused tenant in capitals": w.of(consumers),
		"no tid":                         {"iss": w.of(tenant)["iss"]},
		"an empty tid":                   {"iss": w.of(tenant)["iss"], "tid": `""`},
		"a null tid":                     {"iss": w.of(tenant)["iss"], "tid": "null"},
		"a numeric tid":                  {"iss": strconv.Quote(w.server.URL + "/1/v2.0"), "tid": "1"},
		"the placeholder itself":         {"iss": strconv.Quote(w.server.URL + "/{tenantid}/v2.0"), "tid": `"{tenantid}"`},
	} {
		w.log.take()
		res, err = w.signIn(claims)
		if err == nil || !zero(res) {
			t.Errorf("%s: accepted", name)
		}
		if name == "the refused tenant in capitals" {
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}

	// Outside a template tid is information, but a refused one still refuses.
	w = newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.RefusedTenants = []string{"aa-1"} })
	for given, ok := range map[string]bool{"": true, `"bb"`: true, `"aa-1"`: false, `"AA-1"`: false, "1": false, "null": false} {
		res, err = w.signIn(map[string]string{"tid": given})
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
	w.catalog.edit(providerID, func(p *oidcrp.Provider) { p.RefusedTenants = nil })
	if res, err = w.signIn(map[string]string{"tid": "1"}); err != nil || res.Verified.Tenant != "" {
		t.Errorf("a tid that is no text, with nothing to compare it with: %+v, %v", res.Verified, err)
	}
}

// OIDC Core section 3.1.3.7, step 2.
func TestIDToken_Issuer(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.attacked(oidcrptest.WrongIssuer)
		reason := audit.ReasonClaims
		if p == oidcrptest.MicrosoftProfile {
			reason = audit.ReasonSignature // no key of the set is for that issuer
		}
		r.invalid(t, res, err, reason)
	})
	w := newWire(t, oidcrp.OIDC, func(p *oidcrp.Provider) { p.IssuerAliases = []string{"first", "Second.example.test"} })
	for iss, ok := range map[string]bool{
		"first": true, "Second.example.test": true, "second.example.test": false, "First": false, "": false,
		w.server.URL + "/": false, "third": false,
	} {
		res, err := w.signIn(map[string]string{"iss": strconv.Quote(iss)})
		if !ok {
			w.invalid(t, res, err, audit.ReasonClaims)
			continue
		}
		w.accepted(t, res, err)
		if res.Verified.Issuer != w.server.URL {
			t.Errorf("alias %q is reported as %q", iss, res.Verified.Issuer)
		}
	}
	for _, raw := range []string{"", "null", "1", `["` + w.server.URL + `"]`} {
		res, err := w.signIn(map[string]string{"iss": raw})
		w.invalid(t, res, err, audit.ReasonClaims)
	}

	// Under a template the response and the token can name two tenants.
	w = newTemplated(t)
	for named, ok := range map[string]bool{tenant: true, "another-tenant": false} {
		b := w.begin()
		w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), w.of(tenant))))
		request := w.back(b)
		q := request.URL.Query()
		q.Set("iss", w.server.URL+"/"+named+"/v2.0")
		w.log.take()
		res, err := w.finish(back(t, q.Encode(), b.Binding))
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
}

// RFC 7519 section 4.1.1, OIDC Core section 3.1.3.7: the spelling without a
// scheme is another issuer unless the provider's data names it.
func TestIDToken_SchemelessIssuerNeedsAlias(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile}, func(t *testing.T, p oidcrptest.Profile) {
		for _, named := range []bool{false, true} {
			r := newRig(t, p)
			own := r.catalog.held[providerID].Issuer
			bare := strings.TrimPrefix(own, "https://")
			r.catalog.edit(providerID, func(p *oidcrp.Provider) {
				p.IssuerAliases = nil
				if named {
					p.IssuerAliases = []string{bare}
				}
			})
			who := account(p)
			who.Extra = []byte(`{"iss":` + strconv.Quote(bare) + `}`)
			r.idp.SignIn(who)
			res, err := r.attacked(oidcrptest.NoAttack)
			if !named {
				r.invalid(t, res, err, audit.ReasonClaims)
				continue
			}
			r.accepted(t, res, err)
			if res.Verified.Issuer != own {
				t.Errorf("reported as %q, want %q", res.Verified.Issuer, own)
			}
		}
	})
}

// skewed is a wire with this ClockSkew.
func skewed(t *testing.T, skew time.Duration) *wire {
	t.Helper()
	return newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.ClockSkew = skew }, boundsOf(0, 0))
}

func (w *wire) after(d time.Duration) string { return seconds(w.clock.read().Add(d)) }

// RFC 7519 section 4.1.5: the five minutes of the library are not ours.
func TestIDToken_NotBeforeInsideLibraryLeeway(t *testing.T) {
	t.Parallel()
	w := skewed(t, time.Minute)
	for _, ahead := range []time.Duration{time.Minute + time.Second, 2 * time.Minute, 5*time.Minute - time.Second} {
		res, err := w.signIn(map[string]string{"nbf": w.after(ahead)})
		w.invalid(t, res, err, audit.ReasonClaims)
	}
	res, err := w.signIn(map[string]string{"nbf": w.after(time.Minute)})
	w.accepted(t, res, err)
}

func TestIDToken_SkewIsNotAddedToLibraryLeeway(t *testing.T) {
	t.Parallel()
	w := skewed(t, 5*time.Minute)
	res, err := w.signIn(map[string]string{"nbf": w.after(5 * time.Minute)})
	w.accepted(t, res, err)
	for _, ahead := range []time.Duration{5*time.Minute + time.Second, 9 * time.Minute, 10 * time.Minute} {
		res, err := w.signIn(map[string]string{"nbf": w.after(ahead)})
		w.invalid(t, res, err, audit.ReasonClaims)
	}
}

// RFC 7519 section 4.1.4: the library has no tolerance on exp; ours is
// ClockSkew.
func TestIDToken_ExpiryUsesOurSkew(t *testing.T) {
	t.Parallel()
	w := skewed(t, time.Minute)
	res, err := w.signIn(map[string]string{"exp": w.after(-59 * time.Second)})
	w.accepted(t, res, err)
	for _, past := range []time.Duration{-60 * time.Second, -61 * time.Second} {
		res, err := w.signIn(map[string]string{"exp": w.after(past)})
		w.invalid(t, res, err, audit.ReasonClaims)
	}
}

// OIDC Core section 3.1.3.7, steps 3 to 5.
func TestIDToken_Audience(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for _, a := range []oidcrptest.Attack{
			oidcrptest.WrongAudience, oidcrptest.WrongAuthorizedParty, oidcrptest.MissingAuthorizedParty,
			oidcrptest.NullAuthorizedParty, oidcrptest.NonStringAuthorizedParty,
		} {
			res, err := r.attacked(a)
			r.invalid(t, res, err, audit.ReasonClaims)
		}
	})
	const one, two = `"client"`, `["client","another"]`
	w := newWire(t, oidcrp.OIDC)
	type row struct{ aud, azp string }
	rows := map[row]bool{
		{one, ""}: true, {`["client"]`, ""}: true, {one, one}: true, {two, one}: true, {`["another","client"]`, one}: true,
		{two, ""}: false, {one, `"another"`}: false, {two, `"another"`}: false, {`["client","client"]`, ""}: false,
		{"", ""}: false, {"null", ""}: false, {"[]", ""}: false, {"[null]", ""}: false, {"1", ""}: false, {"{}", ""}: false,
		{`["client",null]`, one}: false, {`["client",1]`, one}: false, {`["another"]`, one}: false, {`"Client"`, ""}: false,
		{`"client "`, ""}: false, {one, `" "`}: false, {two, `" "`}: false,
	}
	for _, missing := range []string{"null", "1", `["client"]`, `""`, `{"a":"client"}`} {
		rows[row{one, missing}], rows[row{two, missing}] = true, false
	}
	for given, ok := range rows {
		t.Logf("aud %s, azp %s", given.aud, given.azp)
		res, err := w.signIn(map[string]string{"aud": given.aud, "azp": given.azp})
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
}

// OIDC Core section 3.1.3.7, steps 9 and 10.
func TestIDToken_Times(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for _, a := range []oidcrptest.Attack{
			oidcrptest.ExpiredIDToken, oidcrptest.MissingIssuedAt, oidcrptest.StaleIssuedAt, oidcrptest.FutureIssuedAt, oidcrptest.FutureNotBefore,
		} {
			res, err := r.attacked(a)
			r.invalid(t, res, err, audit.ReasonClaims)
		}
	})
	w := newWire(t, oidcrp.OIDC)
	for _, name := range []string{"exp", "iat", "nbf"} {
		for _, bad := range []string{"", "null", `"` + w.after(0) + `"`, "0", "-1", "1e400", "[]", "253402300800"} {
			if name == "nbf" && bad == "" {
				continue // the one that may be absent
			}
			res, err := w.signIn(map[string]string{name: bad})
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
}

func TestVerify_ClockSkewBoundaries(t *testing.T) {
	t.Parallel()
	for _, skew := range []time.Duration{time.Second, time.Minute, 5 * time.Minute} {
		w := skewed(t, skew)
		for name, tc := range map[string]struct {
			claim string
			edge  time.Duration
			// what is accepted: below, at and above the edge
			below, at, above bool
		}{
			"exp":           {"exp", -skew, false, false, true},
			"iat, too late": {"iat", skew, true, true, false},
			"iat, too soon": {"iat", -skew, false, true, true},
			"nbf":           {"nbf", skew, true, true, false},
		} {
			for off, ok := range map[time.Duration]bool{
				-time.Second: tc.below, -time.Second / 2: tc.below, 0: tc.at, time.Second / 2: tc.above, time.Second: tc.above,
			} {
				t.Logf("skew %v, %s, %v off the edge", skew, name, off)
				res, err := w.signIn(map[string]string{tc.claim: w.after(tc.edge + off)})
				if ok {
					w.accepted(t, res, err)
				} else {
					w.invalid(t, res, err, audit.ReasonClaims)
				}
			}
		}
	}
}

// OIDC Core section 3.1.3.7, step 11.
func TestIDToken_Nonce(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		for _, a := range []oidcrptest.Attack{oidcrptest.MissingNonce, oidcrptest.WrongNonce} {
			res, err := r.attacked(a)
			r.invalid(t, res, err, audit.ReasonClaims)
		}
	})
	w := newWire(t, oidcrp.OIDC)
	for _, bad := range []string{"null", "1", `""`, "[]"} {
		res, err := w.signIn(map[string]string{"nonce": bad})
		w.invalid(t, res, err, audit.ReasonClaims)
	}
}

// OIDC Core section 15.5.2: a genuine ID token of an earlier flow of the same
// browser.
func TestIDToken_NonceReplay(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	var earlier string
	res, err := w.present(func(nonce string) string {
		earlier = signES256(t, w.key, headerES256, w.claims(nonce, nil))
		return earlier
	})
	w.accepted(t, res, err)
	res, err = w.present(func(string) string { return earlier })
	w.invalid(t, res, err, audit.ReasonClaims)
}

// OIDC Core section 2.
func TestIDToken_Subject(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.attacked(oidcrptest.MissingSubject)
		r.invalid(t, res, err, audit.ReasonClaims)
		for _, subject := range []string{"   ", "a\x07b", strings.Repeat("a", 256)} {
			who := account(p)
			who.Subject = subject
			r.idp.SignIn(who)
			res, err := r.attacked(oidcrptest.NoAttack)
			r.invalid(t, res, err, audit.ReasonClaims)
		}
	})
	w := newWire(t, oidcrp.OIDC)
	for given, ok := range map[string]bool{
		strconv.Quote(strings.Repeat("a", 255)): true, `"a b"`: true, `"é|1"`: true,
		strconv.Quote(strings.Repeat("a", 256)): false, `"` + strings.Repeat("é", 128) + `"`: false, `""`: false, `" "`: false,
		`"a\n"`: false, `"\u0000"`: false, `"a\u202eb"`: false, `"\u00a0"`: false, `"\ud800"`: false, `"a\ufffd"`: false,
		"1": false, "null": false, `["a"]`: false,
	} {
		t.Logf("sub %.40s", given)
		res, err := w.signIn(map[string]string{"sub": given})
		if ok {
			w.accepted(t, res, err)
		} else {
			w.invalid(t, res, err, audit.ReasonClaims)
		}
	}
}

// OIDC Core section 3.1.3.3.
func TestIDToken_Missing(t *testing.T) {
	t.Parallel()
	each(t, signedProfiles, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		res, err := r.attacked(oidcrptest.MissingIDToken)
		r.invalid(t, res, err, audit.ReasonClaims)
	})
	w := newWire(t, oidcrp.OIDC)
	for _, bad := range []string{"null", "1", `""`, "{}"} {
		b := w.begin()
		w.reply("/token", http.StatusOK, `{"access_token":`+strconv.Quote(random(t))+`,"token_type":"Bearer","id_token":`+bad+`}`)
		w.log.take()
		res, err := w.finish(w.back(b))
		w.invalid(t, res, err, audit.ReasonClaims)
	}
}

// RFC 7519 section 4, RFC 8725 section 3.11: encoding/json ignores case and keeps
// the last of two names.
func TestIDToken_NamesAreExact(t *testing.T) {
	t.Parallel()
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(map[string]string{
		"SUB": `"admin"`, "Sub": `"admin"`, "NONCE": `"x"`, "email": `"a@b.test"`, "email_verified": "false", "Email_Verified": "true",
	})
	if err != nil || res.Verified.Subject != "subject-1" || res.Verified.Email != "" {
		t.Errorf("names in another case: %+v, %v", res.Verified, err)
	}
	for _, change := range []map[string]string{
		{"sub": "", "SUB": `"admin"`}, {"nonce": "", "Nonce": `"x"`}, {"aud": "", "AUD": `"client"`}, {"exp": "", "EXP": w.after(time.Minute)},
	} {
		w.log.take()
		res, err := w.signIn(change)
		w.invalid(t, res, err, audit.ReasonClaims)
	}
	for name, edit := range map[string]func(string) string{
		"sub twice":    func(s string) string { return strings.TrimSuffix(s, "}") + `,"sub":"admin"}` },
		"\\u0073ub":    func(s string) string { return strings.TrimSuffix(s, "}") + `,"\u0073ub":"admin"}` },
		"null":         func(string) string { return "null" },
		"an array":     func(s string) string { return "[" + s + "]" },
		"text after":   func(s string) string { return s + "{}" },
		"not UTF-8":    func(s string) string { return strings.Replace(s, "subject-1", "subject\xff", 1) },
		"a text":       func(string) string { return `"a"` },
		"nothing read": func(string) string { return " " },
	} {
		w.log.take()
		res, err := w.present(func(nonce string) string {
			return signES256(t, w.key, headerES256, edit(w.claims(nonce, nil)))
		})
		t.Log(name)
		w.invalid(t, res, err, audit.ReasonClaims)
	}
}

// The attack of the mock is an attack on every profile with an ID token, also on the
// ones whose issuer has no template.
func TestIdP_ForeignTenantOnEveryOIDCProfile(t *testing.T) {
	t.Parallel()
	each(t, map[string]oidcrptest.Profile{
		"generic": oidcrptest.GenericOIDC, "google": oidcrptest.GoogleProfile, "microsoft": oidcrptest.MicrosoftProfile,
	}, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.Arm(oidcrptest.ForeignTenant)
		request := r.visit(r.begin())
		r.log.take()
		res, err := r.finish(request)
		r.invalid(t, res, err, audit.ReasonClaims)
	})
}
