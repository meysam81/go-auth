package oidcrp_test

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// RFC 9207 section 2.4, for each condition that demands iss.
func TestResponseIssuer_EachCondition(t *testing.T) {
	t.Parallel()
	type condition struct {
		rule       oidcrp.ResponseIssuerRule
		advertised bool
		shared     bool
		mark       bool
		ok         bool
	}
	conditions := map[string]condition{
		"required":              {rule: oidcrp.ResponseIssuerRequired},
		"advertised":            {rule: oidcrp.ResponseIssuerIfAdvertised, advertised: true},
		"shared":                {rule: oidcrp.ResponseIssuerIfAdvertised, shared: true},
		"shared and marked":     {rule: oidcrp.ResponseIssuerIfAdvertised, shared: true, mark: true, ok: true},
		"marked but advertised": {rule: oidcrp.ResponseIssuerIfAdvertised, shared: true, mark: true, advertised: true},
		"not advertised":        {rule: oidcrp.ResponseIssuerIfAdvertised, ok: true},
	}
	wires(t, func(t *testing.T, protocol oidcrp.Protocol) {
		for name, c := range conditions {
			if c.advertised && protocol == oidcrp.OAuth2 {
				continue // this profile has no document to advertise it in
			}
			w := newWire(t, protocol, func(p *oidcrp.Provider) {
				p.ResponseIssuer, p.SharedRedirect, p.SharedRedirectWithoutIssuer = c.rule, c.shared, c.mark
				if c.shared {
					chosen(p)
				}
			})
			w.reply("/.well-known/openid-configuration", http.StatusOK, w.discovery(map[string]string{
				"authorization_response_iss_parameter_supported": strconv.FormatBool(c.advertised),
			}))
			w.reply("/user", http.StatusOK, `{"id":1}`)
			w.reply("/emails", http.StatusOK, `[]`)
			for _, with := range []string{"", w.server.URL} {
				b := w.begin()
				q := url.Values{"state": {asked(t, b).Get("state")}, "code": {"c"}}
				if with != "" {
					q.Set("iss", with)
				}
				w.answerWith(signES256(t, w.key, headerES256, w.claims(asked(t, b).Get("nonce"), nil)))
				before := w.seen("/token")
				w.log.take()
				res, err := w.finish(back(t, q.Encode(), b.Binding))
				if c.ok || with != "" {
					w.accepted(t, res, err)
					continue
				}
				w.invalid(t, res, err, audit.ReasonProvider)
				if w.seen("/token") != before {
					t.Errorf("%s: the code was exchanged", name)
				}
			}
		}
	})
}

func TestResponseIssuer_Refusals(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p, func(p *oidcrp.Provider) {
			if p.Protocol == oidcrp.OIDC {
				p.IssuerAliases = []string{"alias.example.test"}
			}
		})
		for _, attack := range []oidcrptest.Attack{oidcrptest.ResponseIssuerMixUp, oidcrptest.WrongResponseIssuer, oidcrptest.MissingResponseIssuer} {
			r.idp.Arm(attack)
			request := r.visit(r.begin())
			r.log.take()
			res, err := r.finish(request)
			r.invalid(t, res, err, audit.ReasonProvider)
		}
		r.idp.Arm(oidcrptest.NoAttack)
		own := r.catalog.held[providerID].Issuer
		for _, iss := range []string{
			"alias.example.test", own + "/", strings.ToUpper(own), strings.Replace(own, "https", "HTTPS", 1), "", " " + own,
			strings.TrimPrefix(own, "https://"), own + "?", own + "\x00",
		} {
			b := r.begin()
			q := r.visit(b).URL.Query()
			q.Set("iss", iss)
			r.log.take()
			res, err := r.finish(back(t, q.Encode(), b.Binding))
			r.invalid(t, res, err, audit.ReasonProvider)
		}
		if exchanges(r.idp) != 0 {
			t.Error("a code was exchanged")
		}
	})

	r := newRig(t, oidcrptest.MicrosoftProfile)
	template := r.catalog.held[providerID].Issuer
	for given, ok := range map[string]bool{
		tenant: true, "": false, "a/b": false, "a.b": false, "a%2fb": false, "{tenantid}": false, "a b": false, "é": false,
	} {
		b := r.begin()
		q := r.visit(b).URL.Query()
		q.Set("iss", strings.ReplaceAll(template, "{tenantid}", given))
		before := exchanges(r.idp)
		r.log.take()
		res, err := r.finish(back(t, q.Encode(), b.Binding))
		if ok {
			r.accepted(t, res, err)
			continue
		}
		r.invalid(t, res, err, audit.ReasonProvider)
		if exchanges(r.idp) != before {
			t.Errorf("tenant %q: the code was exchanged", given)
		}
	}
}

// RFC 9207 section 2: iss is on an error too, and is judged before the error is
// believed.
func TestProviderDenied_ResponseIssuer(t *testing.T) {
	t.Parallel()
	each(t, protocols, func(t *testing.T, p oidcrptest.Profile) {
		r := newRig(t, p)
		r.idp.Arm(oidcrptest.ProviderDenied)
		for iss, believed := range map[string]bool{r.catalog.held[providerID].Issuer: true, "https://evil.example.test": false, "": false} {
			b := r.begin()
			q := r.visit(b).URL.Query()
			q.Set("iss", iss)
			if iss == "" {
				q.Del("iss")
			}
			r.log.take()
			res, err := r.finish(back(t, q.Encode(), b.Binding))
			r.invalid(t, res, err, audit.ReasonProvider)
			var pe *oidcrp.ProviderError
			if errors.As(err, &pe) != believed {
				t.Errorf("iss %q: a *ProviderError %v, want %v", iss, !believed, believed)
			}
		}
	})
}

// RFC 9207 section 2.4: under a template the iss of the response holds the whole
// template around the tenant. The end of it alone is not the issuer.
func TestResponseIssuer_TemplateNeedsItsStart(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]string{"with a code": "", "with an error": "access_denied"} {
		r := newRig(t, oidcrptest.MicrosoftProfile)
		request := r.visit(r.begin())
		query := request.URL.Query()
		query.Set("iss", tenant+"/v2.0")
		if extra != "" {
			query.Del("code")
			query.Set("error", extra)
		}
		request.URL.RawQuery = query.Encode()
		r.log.take()
		res, err := r.finish(request)
		r.invalid(t, res, err, audit.ReasonProvider)
		if n := exchanges(r.idp); n != 0 || strings.Contains(err.Error(), "access_denied") {
			t.Errorf("%s: %d exchanges, %v", name, n, err)
		}
	}
}
