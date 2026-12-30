package oidcrp_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

// One provider that names a new key URL once the age of its discovery document has passed
// leaves no earlier key set behind, and keeps at most its share: what a key set holds
// beside the keys, such as an id of any length, is the provider's to choose.
func TestCache_WhatOneProviderCanHold_CWE770(t *testing.T) {
	t.Parallel()
	const rounds, padding = 5, 1 << 20
	for name, id := range map[string]string{"an id over the share": strings.Repeat("a", padding), "an ordinary id": "k2"} {
		w := newWireWith(t, oidcrp.OIDC, func(c *oidcrp.Config) { c.MetadataTTL = time.Minute }, boundsOf(0, 8<<20))
		set := keySet(publicKey(w.key, `"kid":"k1"`), publicKey(newKey(t), `"kid":"`+id+`"`))
		for i := range rounds {
			path := "/keys/" + strconv.Itoa(i)
			w.reply(path, http.StatusOK, set)
			w.reply("/.well-known/openid-configuration", http.StatusOK,
				w.discovery(map[string]string{"jwks_uri": strconv.Quote(w.server.URL + path)}))
			w.clock.move(2 * time.Minute)
			res, err := w.signIn(nil)
			w.accepted(t, res, err)
			if count, weight := w.client.Held(); count > 2 || weight > oidcrp.MaxShare {
				t.Fatalf("%s: %d documents of %d bytes after sign-in %d", name, count, weight, i+1)
			}
		}
	}
}

// A Begin is enough to have a discovery document kept, with its list of methods, whatever
// length the names in it have.
func TestCache_WhatBeginsCanHold_CWE770(t *testing.T) {
	t.Parallel()
	const connections, padding = 4, 1 << 20
	w := newWireWith(t, oidcrp.OIDC, nil, boundsOf(0, 8<<20))
	methods := `["client_secret_basic","` + strings.Repeat("a", padding) + `"]`
	for i := range connections {
		id := "tenant-" + strconv.Itoa(i)
		issuer := w.server.URL + "/" + id
		w.reply("/"+id+wellKnown, http.StatusOK, w.discovery(map[string]string{
			"issuer": strconv.Quote(issuer), "token_endpoint_auth_methods_supported": methods,
		}))
		w.add(w.provider(oidcrp.OIDC, func(p *oidcrp.Provider) {
			p.ID, p.Issuer, p.Source, p.RedirectURI = id, issuer, oidcrp.RequestChosen, callbackURI+"/"+id
		}))
		w.begin(func(r *oidcrp.BeginRequest) { r.ProviderID = id })
	}
	if count, weight := w.client.Held(); count != 0 {
		t.Errorf("%d documents of %d bytes are kept", count, weight)
	}
}
