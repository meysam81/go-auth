package oidcrp_test

import (
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// A connection publishes a discovery document too heavy to be kept, so each of its sign-ins
// reads it again and finds another URL for the keys. Its sign-ins are refused while it may
// ask for its keys again, and after that they are an outage that records no refusal. A
// provider that rotates its key in the same minute is not held back (CWE-770).
func TestKeys_AMovingKeySetURLHoldsBackItsOwnProviderAlone_CWE770(t *testing.T) {
	t.Parallel()
	const moving = "moving"
	w := newWire(t, oidcrp.OIDC)
	res, err := w.signIn(nil)
	w.accepted(t, res, err)

	var named atomic.Int64
	issuer := w.server.URL + "/t"
	pad := `["` + strings.Repeat("a", oidcrp.MaxShare) + `"]`
	w.serve("/t/.well-known/openid-configuration", func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte(w.discovery(map[string]string{ //nolint:errcheck // a client that is gone fails the test
			"issuer":                                strconv.Quote(issuer),
			"jwks_uri":                              strconv.Quote(w.server.URL + "/t/keys?n=" + strconv.FormatInt(named.Add(1), 10)),
			"token_endpoint":                        strconv.Quote(w.server.URL + "/t/token"),
			"token_endpoint_auth_methods_supported": pad,
		})))
	})
	w.reply("/t/keys", http.StatusOK, keySet())
	w.reply("/t/token", http.StatusOK, object(map[string]string{
		"access_token": strconv.Quote(random(t)), "token_type": `"Bearer"`,
		"id_token": strconv.Quote(signES256(t, newKey(t), `{"alg":"ES256","kid":"x"}`, `{"iss":`+strconv.Quote(issuer)+`}`)),
	}, nil))
	w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) {
		p.ID, p.Source, p.Issuer, p.RedirectURI = moving, oidcrp.RequestChosen, issuer, callbackURI+"/"+moving
	}))
	for i := range oidcrp.MaxOwnFloors + 2 {
		b := w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = moving })
		w.log.take()
		res, err = w.finish(w.back(b), route(moving))
		if i < oidcrp.MaxOwnFloors {
			w.invalid(t, res, err, audit.ReasonSignature)
		} else {
			w.broken(t, res, err)
		}
	}

	next := newKey(t)
	w.reply("/keys", http.StatusOK, keySet(publicKey(next, `"kid":"k2"`)))
	res, err = w.signedBy(next, `{"alg":"ES256","kid":"k2"}`)
	w.accepted(t, res, err)
}
