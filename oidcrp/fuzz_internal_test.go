package oidcrp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/httpx"
	"github.com/meysam81/go-auth/v2/keyring"
	"github.com/meysam81/go-auth/v2/store"
)

// counting is a flow store that holds nothing and counts.
type counting struct{ takes []string }

func (*counting) Put(context.Context, string, store.Flow, time.Time) error { return nil }

func (c *counting) Take(_ context.Context, id, _ string, _ time.Time) (store.Flow, error) {
	c.takes = append(c.takes, id)
	return store.Flow{}, store.ErrNotFound
}

func fuzzClient(tb testing.TB) *Client {
	tb.Helper()
	c, err := New(Config{
		HTTP: &httpx.Client{}, Audit: audit.Discard(), Cookie: HostCookie(),
		FlowTTL: time.Minute, HandoffTTL: time.Minute, MetadataTTL: time.Minute, ClockSkew: time.Minute,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// No query reaches the store unless it holds one state, and the cookie of the
// request hashes to it.
func FuzzCallbackQuery(f *testing.F) {
	c := fuzzClient(f)
	cookie := repeated("c")
	state := stateOf(cookie)
	for _, seed := range []string{
		"state=" + state + "&code=x", "code=x", "state=" + state + "&state=" + state, "state=app.x&code=x", "state=" + state + "&iss=%zz",
		"state=" + state + ";iss=x", "%73tate=" + state, "state=" + state + "&error=a", "state=" + state + "%00", "&&=&", "STATE=" + state,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query string) {
		r := &http.Request{Method: http.MethodGet, URL: &url.URL{RawQuery: query}, Header: http.Header{}}
		r.AddCookie(c.binding(cookie, state, "p", false))
		flows := &counting{}
		res, err := c.Complete(t.Context(), flows, static{}, Callback{Request: r}, instant)
		if err == nil || res.Verified.Subject != "" {
			t.Fatalf("query %q was accepted", query)
		}
		parsed, bad := url.ParseQuery(query)
		reaches := bad == nil && slices.Equal(parsed["state"], []string{state}) &&
			len(parsed["code"]) < 2 && len(parsed["error"]) < 2 && len(parsed["iss"]) < 2
		if reaches != (len(flows.takes) == 1) || (reaches && flows.takes[0] != state) {
			t.Errorf("query %q: the store was asked for %q", query, flows.takes)
		}
	})
}

// rewritten is s as code writes it that parsed it first, to add a parameter.
func rewritten(t *testing.T, s string) string {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

// An accepted path stays on the origin after everything a browser does to it.
func FuzzSafeReturnPath(f *testing.F) {
	for _, seed := range []string{"/", "/a?b#c", "//h", `/\h`, "/\t/h", "/.//h", "/%2e//h", "/a/..//h", "/a/%2E%2e/", "/a?//h", "/a#//h", "/:@", "/é", "/%2f/h", `/%2fh/"`} {
		f.Add(seed)
	}
	base := &url.URL{Scheme: "https", Host: "app.test", Path: "/x/y"}
	drop := strings.NewReplacer("\\", "/", "\t", "", "\n", "", "\r", "")
	f.Fuzz(func(t *testing.T, given string) {
		if !SafeReturnPath(given) {
			return
		}
		for _, seen := range []string{given, drop.Replace(given), strings.TrimSpace(given), rewritten(t, given)} {
			u, err := base.Parse(seen)
			if err != nil || u.Scheme != "https" || u.Host != "app.test" || u.User != nil {
				t.Fatalf("%q leads to %v (%v)", given, u, err)
			}
			path := strings.ReplaceAll(strings.ReplaceAll(u.EscapedPath(), "%2e", "."), "%2E", ".")
			again, err := base.Parse(path)
			if err != nil || again.Host != "app.test" || strings.HasPrefix(again.EscapedPath(), "//") {
				t.Fatalf("%q, its path used again, leads to %v (%v)", given, again, err)
			}
		}
	})
}

func FuzzMetadata(f *testing.F) {
	const whole = `{"issuer":"https://a.test","authorization_endpoint":"https://a.test/a","token_endpoint":"https://a.test/t","jwks_uri":"https://a.test/k"`
	for _, seed := range []string{
		whole + "}", whole + `,"end_session_endpoint":"https://a.test/e"}`, whole + `,"end_session_endpoint":"javascript:x"}`,
		whole + `,"jwks_uri":"http://a.test"}`, whole + `,"token_endpoint_auth_methods_supported":["a"]}`,
		whole + `,"authorization_response_iss_parameter_supported":true}`, "{}", "null", "[]",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		m, err := parseMetadata(given)
		if err != nil {
			if !reflect.DeepEqual(m, metadata{}) {
				t.Errorf("a refused document returned %+v", m)
			}
			return
		}
		for _, endpoint := range []string{m.authorization, m.token, m.jwks, m.endSession} {
			if endpoint == "" && m.endSession == "" {
				continue
			}
			u, err := url.Parse(endpoint)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") || len(endpoint) > maxEndpoint {
				t.Errorf("endpoint %q", endpoint)
			}
		}
	})
}

// No key set, however it is written, yields a key that is private, symmetric or
// short.
func FuzzKeySet(f *testing.F) {
	k, err := ecdsa.GenerateKey(curveP256, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	public, err := (&jose.JSONWebKey{Key: k.Public(), KeyID: "a", Use: "sig"}).MarshalJSON()
	if err != nil {
		f.Fatal(err)
	}
	private, err := (&jose.JSONWebKey{Key: k, KeyID: "a"}).MarshalJSON()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		string(public), string(private), string(public) + "," + string(private), `{"kty":"oct","k":"AAAA"}`,
		`{"kty":"RSA","n":"AQAB","e":"AQAB"}`, `{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`, "null", "1", "",
	} {
		f.Add([]byte(`{"keys":[` + seed + `]}`))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		keys, err := parseKeys(given)
		if err != nil && keys != nil || len(keys) > maxKeys {
			t.Fatalf("%d keys, %v", len(keys), err)
		}
		for _, k := range keys {
			switch public := k.public.(type) {
			case *rsa.PublicKey:
				if public.N.BitLen() < minRSA || public.N.Cmp(big.NewInt(0)) <= 0 {
					t.Errorf("RSA of %d bits", public.N.BitLen())
				}
			case *ecdsa.PublicKey, ed25519.PublicKey:
			default:
				t.Errorf("a key of type %T", public)
			}
			for _, alg := range []string{"none", "HS256", ""} {
				if k.fits(alg) {
					t.Errorf("a key fits %q", alg)
				}
			}
		}
	})
}

// overBound walks valid JSON token by token and reports whether an object or an array has
// more than most entries. It shares no code with bounded. A number stays text, because
// one that no float64 holds is valid JSON and would end the walk.
func overBound(given []byte, most int) bool {
	d := json.NewDecoder(bytes.NewReader(given))
	d.UseNumber()
	type level struct {
		object bool
		tokens int
	}
	open := []level{{}}
	for {
		token, err := d.Token()
		if err != nil {
			return false
		}
		if token == json.Delim(']') || token == json.Delim('}') {
			open = open[:len(open)-1]
			continue
		}
		here := &open[len(open)-1]
		here.tokens++
		if (here.object && here.tokens > 2*most) || (!here.object && here.tokens > most) {
			return true
		}
		if token == json.Delim('[') || token == json.Delim('{') {
			open = append(open, level{object: token == json.Delim('{')})
		}
	}
}

// The count agrees with a second reading of every JSON text, whatever stands inside and
// around a list whose length is on either side of the bound.
func FuzzBounded(f *testing.F) {
	for _, seed := range []string{`0`, `",\"\\"`, `[1,"]",{"a":","}]`, `{"a":[],"b":{}}`, `"\u005c"`, `[`, `"`, `]`, `,`, "\xff", ` [ 1 , 2 ] `} {
		for _, copies := range []uint16{0, 1, 1024, 1025} {
			f.Add([]byte(seed), copies)
		}
	}
	f.Fuzz(func(t *testing.T, given []byte, copies uint16) {
		if len(given) > 1<<10 {
			return
		}
		list := bytes.Repeat(append(slices.Clone(given), ','), int(copies)%1100)
		for _, text := range [][]byte{given, slices.Concat([]byte("["), bytes.TrimSuffix(list, []byte(",")), []byte("]"))} {
			for _, text := range [][]byte{text, slices.Concat([]byte(`{"a":[`), text, []byte(`,0],"b":0}`))} {
				got := bounded(text)
				if json.Valid(text) && got == overBound(text, maxMembers) {
					t.Errorf("bounded(%.60q of %d bytes, %d copies) = %v", given, len(given), copies, got)
				}
			}
		}
	})
}

// allowed is a second reading of the claims, which shares no code with judge. It
// may accept more: a repeated name, for one.
func allowed(payload []byte, nonce string) bool {
	d := json.NewDecoder(strings.NewReader(string(payload)))
	d.UseNumber()
	var m map[string]any
	if d.Decode(&m) != nil {
		return false
	}
	at := func(name string) (float64, bool) {
		n, ok := m[name].(json.Number)
		if !ok {
			return 0, false
		}
		v, err := n.Float64()
		return v, err == nil
	}
	exp, hasExp := at("exp")
	iat, hasIat := at("iat")
	nbf, hasNbf := at("nbf")
	if _, present := m["nbf"]; present && !hasNbf {
		return false
	}
	now := float64(instant.Unix())
	azp, named := m["azp"].(string)
	aud := false
	switch v := m["aud"].(type) {
	case string:
		aud = v == "c" && (!named || azp == "" || azp == "c")
	case []any:
		aud = slices.Contains(v, any("c")) && (azp == "c" || (azp == "" && len(v) == 1))
	}
	sub, ok := m["sub"].(string)
	return hasExp && hasIat && ok && strings.TrimSpace(sub) != "" && len(sub) <= 255 && aud && m["iss"] == "https://a.test" &&
		m["nonce"] == nonce && now < exp+60 && iat <= now+60 && iat >= now-60 && (!hasNbf || nbf <= now+60)
}

func FuzzIDTokenClaims(f *testing.F) {
	c := fuzzClient(f)
	fl := flow{Nonce: repeated("n"), BegunAt: instant.UnixMicro()}
	at := strconv.FormatInt(instant.Unix(), 10)
	honest := `{"iss":"https://a.test","aud":"c","sub":"s","iat":` + at + `,"exp":` + at + `,"nonce":"` + fl.Nonce + `"`
	for _, more := range []string{
		"}", `,"nbf":` + at + `}`, `,"azp":"c"}`, `,"azp":"d"}`, `,"SUB":"x"}`, `,"sub":"x"}`, `,"tid":"t"}`, `,"nbf":1e99}`, `,"nbf":null}`, ``, `}{}`,
	} {
		f.Add([]byte(honest + more))
	}
	f.Add([]byte(strings.Replace(honest, `"c"`, `["c","d"]`, 1) + `,"azp":"c"}`))
	p := GenericOIDC("https://a.test")
	p.ClientID = "c"
	f.Fuzz(func(t *testing.T, payload []byte) {
		id, err := c.judge(p, fl, "", payload, instant)
		if err != nil {
			if id.subject != "" || id.claims != nil {
				t.Errorf("a refusal returned %+v", id)
			}
			return
		}
		if !allowed(payload, fl.Nonce) {
			t.Errorf("accepted %s", payload)
		}
		if v := facts(p, id); v.Subject == "" || v.Issuer != "https://a.test" || (v.Email != "" && v.UnprovenEmail != "") || !json.Valid(v.Claims) || v.AuthorityDomain != "" {
			t.Errorf("facts %+v of %s", v, payload)
		}
	})
}

// A token that verifies is one that was signed, byte for byte.
func FuzzIDTokenRaw(f *testing.F) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, nil)
	if err != nil {
		f.Fatal(err)
	}
	payloads := []string{`{"sub":"a"}`, `{"sub":"b","iss":"https://a.test"}`}
	signed := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		jws, err := signer.Sign([]byte(payload))
		if err != nil {
			f.Fatal(err)
		}
		raw, err := jws.CompactSerialize()
		if err != nil {
			f.Fatal(err)
		}
		signed = append(signed, raw)
	}
	fit := []signingKey{{public: k.Public()}}
	mixed := strings.Split(signed[0], ".")[0] + "." + strings.Split(signed[1], ".")[1] + "." + strings.Split(signed[0], ".")[2]
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	for _, seed := range []string{signed[0], signed[1], mixed, signed[0] + "\n", signed[0] + "=", none + "." + strings.Split(signed[0], ".")[1] + ".", "..", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		payload, err := verified(t.Context(), raw, fit, "RS256")
		if (payload != nil) != (err == nil) || (err == nil) != slices.Contains(signed, raw) {
			t.Errorf("%q: payload %s, %v", raw, payload, err)
		}
	})
}

func FuzzTokenResponse(f *testing.F) {
	const access, id = `"access_token":`, `"id_token":`
	for _, seed := range []string{
		`{` + access + `"a","token_type":"bearer","expires_in":1}`, `{` + id + `"a.b.c"}`, `{` + access + `"a","token_type":"mac"}`,
		`{` + access + `"a","token_type":"bearer","expires_in":9223372036854775807,"refresh_token_expires_in":-1}`, `{"expires_in":1e9}`, `null`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		m, err := members(given)
		if err != nil {
			return
		}
		for _, protocol := range []Protocol{OIDC, OAuth2} {
			got, err := readAnswer(Provider{Protocol: protocol}, m, instant)
			if protocol == OAuth2 && (err == nil) != (got.access != "") {
				t.Errorf("%s: access token present %v, %v", given, got.access != "", err)
			}
			for _, end := range []time.Time{got.accessExpiry, got.refreshExpiry} {
				if !end.IsZero() && !end.After(instant) {
					t.Errorf("%s: an expiry of %v", given, end)
				}
			}
		}
	})
}

// A numeric id is a run of digits of the body, never another number.
func FuzzUserBody(f *testing.F) {
	for _, seed := range []string{`{"id":9007199254740993}`, `{"id":1e3}`, `{"id":"a"}`, `{"id":0}`, `{"id":-1}`, `{"ID":1}`, `{"id":1,"id":2}`, `{"id":"\ud800"}`, `[]`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		m, err := members(given)
		if err != nil {
			return
		}
		id, ok := accountID(m["id"])
		if !ok {
			return
		}
		if id == "" || len(id) > 255 || strings.ContainsAny(id, "\x00\n\ufffd") {
			t.Errorf("%s: id %q", given, id)
		}
		if m["id"][0] != '"' && (string(m["id"]) != id || strings.Trim(id, "0123456789") != "" || id[0] == '0') {
			t.Errorf("%s: the number is read as %s", given, id)
		}
	})
}

func FuzzEmailsBody(f *testing.F) {
	const one = `{"email":"a@b.test","primary":true,"verified":true}`
	for _, seed := range []string{"[" + one + "]", "[" + one + "," + one + "]", "[]", "null", "[1]", one, " [" + one + "] ", `[{"primary":"true"}]`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		primary, err := primaryAddress(given)
		if err != nil && primary != nil {
			t.Errorf("%s: %v and %v", given, primary, err)
		}
		if len(primary) == 0 {
			return
		}
		var entries []map[string]any
		if json.Unmarshal(given, &entries) != nil {
			t.Fatalf("%s is read as a list", given)
		}
		n := 0
		for _, entry := range entries {
			if entry["primary"] == true {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d primary addresses", given, n)
		}
	})
}

// A code is two flow ids and a dot, so it names one record and has one spelling.
func FuzzHandoffCode(f *testing.F) {
	c := fuzzClient(f)
	cookie := repeated("c")
	state := stateOf(cookie)
	for _, seed := range []string{state + "." + repeated("r"), state + repeated("r"), state + "." + repeated("r") + ".", ".", "", "app.x." + repeated("r"), state + ".\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, code string) {
		r := &http.Request{Method: http.MethodPost, URL: &url.URL{}, Header: http.Header{}}
		r.AddCookie(c.binding(cookie, state, "p", false))
		flows := &counting{}
		if _, _, err := c.Redeem(t.Context(), flows, keyring.NewSecret(code), r, instant); err == nil {
			t.Fatalf("%q was redeemed", code)
		}
		rest, bound := strings.CutPrefix(code, state+".")
		if reaches := bound && store.ValidFlowID(rest); reaches != (len(flows.takes) == 1) {
			t.Errorf("%q: the store was asked for %q", code, flows.takes)
		}
	})
}

func FuzzFlowPayload(f *testing.F) {
	whole, err := json.Marshal(flow{Provider: "p", Purpose: purposeLink, Subject: "s", Session: "f", AppData: []byte{0, 0xff}, Verifier: repeated("v"), BegunAt: 1})
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{string(whole), string(whole[:len(whole)/2]), "{}", "null", strings.Replace(string(whole), "link", "x", 1), strings.Replace(string(whole), `"begun_at":1`, `"begun_at":-9223372036854775808`, 1)} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		first, err := decodeFlow(given)
		if err != nil {
			if !reflect.DeepEqual(first, flow{}) {
				t.Errorf("a refused record returned %+v", first)
			}
			return
		}
		b, err := json.Marshal(first)
		if err != nil {
			t.Fatal(err)
		}
		if second, err := decodeFlow(b); err != nil || !reflect.DeepEqual(first, second) {
			t.Errorf("%s decodes to %+v, then to %+v (%v)", given, first, second, err)
		}
	})
}

// Nothing opens but the record that was sealed.
func FuzzHandoffPayload(f *testing.F) {
	state, random := repeated("a"), repeated("b")
	id := handoffID(state, random)
	for _, seed := range [][]byte{knownSealed, knownSealed[:12], knownSealed[:11], nil, append(slices.Clone(knownSealed), 0)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, given []byte) {
		got, err := openHandoff(state, random, id, given)
		if (err == nil) != slices.Equal(given, knownSealed) {
			t.Errorf("%x opens to %q, %v", given, got, err)
		}
	})
}
