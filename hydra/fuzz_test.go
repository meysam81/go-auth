package hydra_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/meysam81/go-auth/v2/hydra"
)

// Whoever registers a client chooses its metadata. No client Hydra can return
// panics, a decoded one survives being stored and read again, and a registered
// key set is never lost: an application refuses clients by JWKS != nil.
func FuzzOAuthClient_JSON(f *testing.F) {
	const key = `{"kty":"RSA","kid":"k1","n":"x","e":"AQAB"}`
	for _, jwks := range []string{`{"keys":[` + key + `]}`, `{"keys":[]}`, `{"keys":null}`, `{"x":1}`, `{ }`, `{}`, ` null `, `"x"`, `[]`, `0`, `false`, `{"":0}`} {
		f.Add([]byte(`{"client_id":"c1","jwks":`+jwks+`}`), []byte(jwks))
	}
	for _, client := range []string{
		client1JSON, client1JSON[:len(client1JSON)-1], client1JSON[:40], `{}`, `null`, ``, `[]`, `{"client_id":1}`,
		`{"client_id":"c1","request_object_signing_alg":"RS256","jwks_uri":"https://rp.example.test/jwks","request_uris":["https://rp.example.test/req"]}`,
		`{"client_id":"c1","request_object_signing_alg":null,"jwks":null,"jwks_uri":null,"request_uris":null}`,
		`{"client_id":"c1","request_object_signing_alg":"","jwks":{},"jwks_uri":"","request_uris":[]}`,
		`{"client_id":"c1","jwks":{"keys":[]},"JWKS":{}}`,
	} {
		f.Add([]byte(client), []byte(`{"keys":[`))
	}
	f.Fuzz(func(t *testing.T, client, jwks []byte) {
		list := func(body []byte) (hydra.ClientPage, error) {
			page, err := answering(t, http.StatusOK, string(body)).ListClients(t.Context(), "")
			if err != nil && !reflect.ValueOf(page).IsZero() {
				t.Fatalf("%s: %+v beside the error %v", body, page, err)
			}
			return page, err
		}
		if page, err := list([]byte("[" + string(client) + "]")); err == nil {
			once, err := json.Marshal(page.Clients)
			if err != nil {
				t.Fatalf("encode %+v: %v", page.Clients, err)
			}
			again, err := list(once)
			if err != nil {
				t.Fatalf("decode %s: %v", once, err)
			}
			if twice, err := json.Marshal(again.Clients); err != nil || !bytes.Equal(once, twice) {
				t.Fatalf("%s became %s (%v)", once, twice, err)
			}
		}

		var want bytes.Buffer
		if len(jwks) > 8000 || json.Compact(&want, jwks) != nil { // encoding/json stops at a depth of 10,000
			return
		}
		page, err := list([]byte(`[{"client_id":"c1","jwks":` + string(jwks) + `}]`))
		if err != nil || len(page.Clients) != 1 {
			t.Fatalf("jwks %s: %+v, %v", jwks, page, err)
		}
		if want.String() == "null" || want.String() == "{}" {
			want.Reset()
		}
		var got bytes.Buffer
		if raw := page.Clients[0].JWKS; raw != nil {
			if err := json.Compact(&got, raw); err != nil {
				t.Fatalf("jwks %s became %s: %v", jwks, raw, err)
			}
		}
		if got.String() != want.String() {
			t.Fatalf("jwks %s became %q", jwks, got.String())
		}
	})
}

// RFC 8288: whatever the Link header says, a list never panics, never names
// the page it was asked for as the next one, and never passes a next link it
// cannot follow off as the last page.
func FuzzNextLink(f *testing.F) {
	const path = "/admin/clients"
	for _, link := range []string{
		``, nextLink("t2"),
		`<` + path + `?page_size=250&page_token=t0>; rel="first",<` + path + `?page_size=250&page_token=t2>; rel="next"`,
		`<` + path + `?page_token=t2>; rel=next`, `<` + path + `?page_token=t2>; rel="next last"`,
		`<` + path + `?page_token=t2>; title="x"; REL="prev next"`, `<` + path + `?page_token=t0>; rel="first prev"`,
		`<` + path + `?page_size=250>; rel="next"`, `<%zz>; rel="next"`,
		`<` + path + `?a=1,2;3&page_token=t2>; rel="next"`, `<` + path + `?page_token=t2; rel="next"`, `<`, `,;,;=`,
	} {
		f.Add(link, "t2")
	}
	for _, token := range []string{"", "a b", "a,b;c>d", "%zz", "é", "\x00\xff", `"`} {
		f.Add(nextLink("t2"), token)
	}
	f.Fuzz(func(t *testing.T, link, token string) {
		list := func(link, asked string) (hydra.ClientPage, error) {
			return over(t, func(r *http.Request) (*http.Response, error) {
				return reply(r, http.StatusOK, http.Header{"Link": {link}}, `[{}]`), nil
			}).ListClients(t.Context(), asked)
		}
		page, err := list(link, token)
		if err != nil && !reflect.ValueOf(page).IsZero() {
			t.Fatalf("Link %q: %+v beside the error %v", link, page, err)
		}
		if err == nil && token != "" && page.NextPageToken == token {
			t.Fatalf("Link %q: asked for %q and told to ask for it again", link, token)
		}

		built := `<` + path + `?page_token=first>; rel="first",<` + path + `?page_size=250&page_token=` + url.QueryEscape(token) + `>; rel="next"`
		page, err = list(built, token+"-before") // never the token the link carries
		if token == "" {
			if err == nil {
				t.Fatalf("Link %q: a next link without a token was read as the last page", built)
			}
			return
		}
		if err != nil || page.NextPageToken != token {
			t.Fatalf("Link %q: token %q, %v; want %q", built, page.NextPageToken, err, token)
		}
	})
}
