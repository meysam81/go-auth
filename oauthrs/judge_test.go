package oauthrs_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/meysam81/go-auth/v2/oauthrs"
)

const resource = "https://api.example.test/mcp"

// ok is an endpoint's 200 with body.
func ok(r *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// always is an in-process endpoint that gives every request the same answer.
func always(body string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return ok(r, body), nil
	})}
}

// judged verifies one token against the answer body.
func judged(t *testing.T, body string, edit func(*oauthrs.IntrospectorConfig)) (oauthrs.Token, error) {
	t.Helper()
	return introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
		c.HTTPClient = always(body)
		if edit != nil {
			edit(c)
		}
	}).Verify(t.Context(), "tok")
}

// wantRefused fails unless err is a refusal that comes with the zero Token.
func wantRefused(t *testing.T, name string, tok oauthrs.Token, err error) {
	t.Helper()
	if !errors.Is(err, oauthrs.ErrInvalidToken) || !reflect.DeepEqual(tok, oauthrs.Token{}) {
		t.Errorf("%s: Verify = %+v, %v; want ErrInvalidToken and the zero Token", name, tok, err)
	}
}

// member is the valid answer with one member replaced by raw; "" leaves it out.
func member(name, raw string) string {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(answer(nil)), &members); err != nil {
		panic(err)
	}
	delete(members, name)
	rest, err := json.Marshal(members)
	if err != nil {
		panic(err)
	}
	if raw == "" {
		return string(rest)
	}
	return with(string(rest), name, raw)
}

// with appends a member to a JSON object that has one, whatever it holds.
func with(body, name, raw string) string {
	return strings.TrimSuffix(body, "}") + `,"` + name + `":` + raw + "}"
}

// RFC 8707 and RFC 9068 section 4: a token granted for another resource must
// not be accepted here, or that resource can replay its callers' tokens.
func TestVerify_TokenForAnotherResource(t *testing.T) {
	t.Parallel()
	require := func(c *oauthrs.IntrospectorConfig) { c.Audience = oauthrs.RequireAudience(resource) }
	for _, aud := range []string{
		"", `null`, `[]`, `""`, `[""]`, `[null]`, `"https://other.example.test/mcp"`, `["https://other.example.test/mcp"]`,
		`"` + resource + `/"`, `"https://api.example.test"`, `"https://API.example.test/mcp"`,
		`"https://other.example.test/?r=` + resource + `"`, `"` + resource + ` https://other.example.test"`,
	} {
		tok, err := judged(t, member("aud", aud), require)
		wantRefused(t, "aud "+aud, tok, err)
	}
	for _, aud := range []string{`"` + resource + `"`, `["` + resource + `"]`, `["https://other.example.test/mcp","` + resource + `"]`} {
		if _, err := judged(t, member("aud", aud), require); err != nil {
			t.Errorf("aud %s: %v, want accepted", aud, err)
		}
	}
	tok, err := judged(t, member("aud", `"https://other.example.test/mcp"`), nil)
	if err != nil || !reflect.DeepEqual(tok.Audience, []string{"https://other.example.test/mcp"}) {
		t.Errorf("AudienceCheckedByCaller: Audience = %q, %v; want the caller to see the other resource", tok.Audience, err)
	}
}

// RFC 9068 section 5: a client's own token presented where a person's is
// expected. Ory Hydra answers client credentials with sub equal to client_id.
func TestVerify_ClientCredentialsAsUser(t *testing.T) {
	t.Parallel()
	body := answer(func(a *answerJSON) { a.Subject = a.ClientID })
	tok, err := judged(t, body, nil)
	wantRefused(t, "RefuseSubjectIsClientID", tok, err)
	tok, err = judged(t, body, func(c *oauthrs.IntrospectorConfig) { c.ClientTokens = oauthrs.AcceptSubjectIsClientID })
	if err != nil || tok.Subject != tok.ClientID {
		t.Errorf("AcceptSubjectIsClientID: Verify = %+v, %v", tok, err)
	}
}

// CWE-863: the client-token rule sees one thing. A server that names a machine client's
// subject another way passes under both values, as the documentation warns.
func TestVerify_MachineSubjectOfAnotherShapeAccepted(t *testing.T) {
	t.Parallel()
	body := answer(func(a *answerJSON) { a.Subject = "service:" + a.ClientID })
	for _, rule := range []oauthrs.ClientTokenRule{oauthrs.RefuseSubjectIsClientID, oauthrs.AcceptSubjectIsClientID} {
		if _, err := judged(t, body, func(c *oauthrs.IntrospectorConfig) { c.ClientTokens = rule }); err != nil {
			t.Errorf("rule %d: %v, want accepted", rule, err)
		}
	}
}

// RFC 7662 section 2.2: a refresh token is active too. Only a server that says
// it does not report the use of a token may leave it out.
func TestVerify_RefreshToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		use, want             string
		required, notReported bool // accepted under each rule
	}{
		{`"access_token"`, "access_token", true, true},
		{"", "", false, true},
		{`null`, "", false, true},
		{`""`, "", false, false},
		{`"refresh_token"`, "", false, false},
		{`"Access_Token"`, "", false, false},
		{`"access_token "`, "", false, false},
	}
	for _, tt := range tests {
		for rule, accepted := range map[oauthrs.TokenUseRule]bool{
			oauthrs.RequireAccessTokenUse: tt.required, oauthrs.TokenUseNotReported: tt.notReported,
		} {
			name := fmt.Sprintf("token_use %s under rule %d", tt.use, rule)
			tok, err := judged(t, member("token_use", tt.use), func(c *oauthrs.IntrospectorConfig) { c.TokenUse = rule })
			if !accepted {
				wantRefused(t, name, tok, err)
			} else if err != nil || tok.TokenUse != tt.want {
				t.Errorf("%s: TokenUse = %q, %v; want %q", name, tok.TokenUse, err, tt.want)
			}
		}
	}
}

// RFC 9449 and RFC 8705: accepting a token bound to a key as a plain bearer
// token throws the binding away, so whoever steals it can use it.
func TestVerify_SenderConstrainedAsBearer(t *testing.T) {
	t.Parallel()
	for _, cnf := range []string{`{"jkt":"abc"}`, `{"x5t#S256":"abc"}`, `{}`, `false`, `""`, `[]`, `0`} {
		tok, err := judged(t, member("cnf", cnf), nil)
		wantRefused(t, "cnf "+cnf, tok, err)
	}
	for _, typ := range []string{"DPoP", "dpop", "DPOP"} {
		tok, err := judged(t, member("token_type", `"`+typ+`"`), nil)
		wantRefused(t, "token_type "+typ, tok, err)
	}
	for name, body := range map[string]string{
		"neither": answer(nil), "null cnf": member("cnf", "null"), "null token_type": member("token_type", "null"),
		"Bearer": member("token_type", `"Bearer"`), "bearer": member("token_type", `"bearer"`),
	} {
		if _, err := judged(t, body, nil); err != nil {
			t.Errorf("%s: %v, want accepted", name, err)
		}
	}
}

// RFC 7519 section 4.1.5: a token is refused before its nbf. The leeway covers
// a clock that runs behind the server's, for nbf and never for exp.
func TestVerify_NotYetValid(t *testing.T) {
	t.Parallel()
	const leeway = 30 * time.Second
	tests := []struct {
		name   string
		now    time.Time
		leeway time.Duration
		nbf    int64 // seconds after t0
		ok     bool
	}{
		{"at the leeway", t0, leeway, 30, true},
		{"past the leeway", t0, leeway, 31, false},
		{"no leeway, now", t0, oauthrs.NoLeeway, 0, true},
		{"no leeway, a second ahead", t0, oauthrs.NoLeeway, 1, false},
		{"no leeway, half a second past, the current second", t0.Add(500 * time.Millisecond), oauthrs.NoLeeway, 0, true},
		{"no leeway, half a second past, the next second", t0.Add(500 * time.Millisecond), oauthrs.NoLeeway, 1, false},
	}
	for _, tt := range tests {
		nbf := t0.Unix() + tt.nbf
		tok, err := judged(t, answer(func(a *answerJSON) { a.Nbf = nbf }), func(c *oauthrs.IntrospectorConfig) {
			c.Leeway, c.Now = tt.leeway, func() time.Time { return tt.now }
		})
		if !tt.ok {
			wantRefused(t, tt.name, tok, err)
		} else if err != nil || !tok.NotBefore.Equal(time.Unix(nbf, 0)) {
			t.Errorf("%s: NotBefore = %v, %v; want %v", tt.name, tok.NotBefore, err, time.Unix(nbf, 0))
		}
	}
	for _, raw := range []string{"", "null"} {
		if tok, err := judged(t, member("nbf", raw), nil); err != nil || !tok.NotBefore.IsZero() {
			t.Errorf("nbf %q: NotBefore = %v, %v; want accepted with the zero time", raw, tok.NotBefore, err)
		}
	}
	tok, err := judged(t, answer(func(a *answerJSON) { a.Exp = t0.Unix() }), func(c *oauthrs.IntrospectorConfig) { c.Leeway = time.Minute })
	wantRefused(t, "the leeway never extends exp", tok, err)
}

// CWE-190: a number that overflows time.Time must not turn a far future into a
// past, or the reverse.
func TestVerify_NumericDateOverflow(t *testing.T) {
	t.Parallel()
	const unixToInternal = 62135596800 // seconds from year 1 to 1970, what time.Unix adds
	for _, leeway := range []time.Duration{oauthrs.NoLeeway, time.Minute} {
		edit := func(c *oauthrs.IntrospectorConfig) { c.Leeway = leeway }
		for _, nbf := range []int64{math.MaxInt64, math.MaxInt64 - unixToInternal, math.MaxInt64 - unixToInternal + 1} {
			tok, err := judged(t, answer(func(a *answerJSON) { a.Nbf = nbf }), edit)
			wantRefused(t, fmt.Sprintf("nbf %d", nbf), tok, err)
		}
		for _, exp := range []int64{math.MaxInt64, math.MaxInt64 - unixToInternal + 1, math.MinInt64, -1, 0} {
			tok, err := judged(t, answer(func(a *answerJSON) { a.Exp = exp }), edit)
			wantRefused(t, fmt.Sprintf("exp %d", exp), tok, err)
		}
		if _, err := judged(t, answer(func(a *answerJSON) { a.Nbf = math.MinInt64 }), edit); err != nil {
			t.Errorf("nbf %d: %v, want accepted", int64(math.MinInt64), err)
		}
	}
}

// An answer that breaks every rule, repaired one rule at a time: the reason is
// always the first rule still broken, so a log names the same cause each time.
func TestVerify_RefusalOrder(t *testing.T) {
	t.Parallel()
	a := answerJSON{
		Active: false, Cnf: json.RawMessage(`{"jkt":"x"}`), TokenType: "DPoP", TokenUse: "refresh_token",
		Issuer: "https://evil.example.test", Aud: json.RawMessage(`"https://other.example.test"`),
		Nbf: t0.Add(time.Hour).Unix(),
	}
	steps := []struct {
		reason string
		repair func()
	}{
		{"not active", func() { a.Active = true }},
		{"(cnf)", func() { a.Cnf = nil }},
		{"token_type is DPoP", func() { a.TokenType = "Bearer" }},
		{"token_use", func() { a.TokenUse = "access_token" }},
		{"issuer differs", func() { a.Issuer = issuer }},
		{"no subject", func() { a.Subject = "client-1" }},
		{"no client_id", func() { a.ClientID = "client-1" }},
		{"subject is the client", func() { a.Subject = "subject-1" }},
		{"audience", func() { a.Aud = json.RawMessage(`"` + resource + `"`) }},
		{"no exp", func() { a.Exp = t0.Add(time.Minute).Unix() }},
		{"not valid yet", func() { a.Nbf = t0.Unix() }},
	}
	verify := func() (oauthrs.Token, error) {
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		return judged(t, string(b), func(c *oauthrs.IntrospectorConfig) { c.Audience = oauthrs.RequireAudience(resource) })
	}
	for _, s := range steps {
		tok, err := verify()
		wantRefused(t, s.reason, tok, err)
		if err == nil || !strings.Contains(err.Error(), s.reason) {
			t.Fatalf("refused with %v, want the reason %q", err, s.reason)
		}
		s.repair()
	}
	if _, err := verify(); err != nil {
		t.Fatalf("with every rule met: %v", err)
	}
}

// A member of the wrong JSON type is an answer nobody can read: a server
// failure, never a refused token and never a pass.
func TestVerify_NonConformingAnswer(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"scope": `["read"]`, "exp": `1767323045.5`, "iat": `"1767323045"`, "nbf": `"1767323045"`, "active": `"true"`,
		"aud": `7`, "sub": `7`, "token_use": `true`, "token_type": `[]`, "client_id": `{}`, "iss": `1`,
	} {
		tok, err := judged(t, member(name, raw), nil)
		if err == nil || errors.Is(err, oauthrs.ErrInvalidToken) || !reflect.DeepEqual(tok, oauthrs.Token{}) {
			t.Errorf("%s %s: Verify = %+v, %v; want an infrastructure error", name, raw, tok, err)
		}
	}
	for _, body := range []string{member("exp", `"1767323045"`), member("aud", `["a",7]`), member("nbf", `1e400`), "", "null x", `[]`, `"active"`, answer(nil) + "{}"} {
		if _, err := judged(t, body, nil); err == nil || errors.Is(err, oauthrs.ErrInvalidToken) {
			t.Errorf("%.60s: err = %v; want an infrastructure error", body, err)
		}
	}
	for _, body := range []string{`{}`, `null`, `{"active":null}`} {
		tok, err := judged(t, body, nil)
		wantRefused(t, body, tok, err)
	}
}

// respelled is one member under its exact name (left out when exact is "") and
// then under another spelling that encoding/json takes for the same field.
type respelled struct{ name, exact, spelling, raw string }

func (r respelled) body() string { return with(member(r.name, r.exact), r.spelling, r.raw) }

var respellings = []respelled{
	{"active", `false`, "Active", `true`},
	{"active", ``, "ACTIVE", `true`},
	{"cnf", `{"jkt":"x"}`, "CNF", `null`},
	{"cnf", ``, "CNF", `null`},
	{"token_type", `"DPoP"`, "Token_Type", `"Bearer"`},
	{"token_use", `"refresh_token"`, "TOKEN_USE", `"access_token"`},
	{"token_use", `"refresh_token"`, "to\u212aen_use", `"access_token"`}, // the Kelvin sign folds to k
	{"iss", `"https://other.example.test"`, "ISS", `"` + issuer + `"`},
	{"sub", `"client-1"`, "Sub", `"person"`},
	{"sub", `"subject-1"`, "\u017fub", `"admin"`}, // the long s folds to s
	{"sub", `"subject-1"`, `\u017fub`, `"admin"`}, // the same, escaped in the JSON
	{"client_id", `"subject-1"`, "Client_ID", `"client-1"`},
	{"aud", `["other"]`, "AUD", `["` + resource + `"]`},
	{"exp", `1`, "EXP", `32503680000`},
	{"iat", `1`, "IAT", `2`},
	{"nbf", `32503680000`, "NBF", `1`},
	{"scope", `"read"`, "\u017fcope", `"read admin"`},
	{"ext", `{"grant":"g1"}`, "Ext", `{"grant":"g2"}`},
}

// CWE-178, RFC 7519 section 4: member names are case-sensitive. Another
// spelling of a member that is read, Unicode folding included, neither stands
// in for it nor replaces it: the answer is unreadable.
func TestVerify_MemberNamesAreExact(t *testing.T) {
	t.Parallel()
	required := func(c *oauthrs.IntrospectorConfig) { c.Audience = oauthrs.RequireAudience(resource) }
	open := func(c *oauthrs.IntrospectorConfig) {
		c.TokenUse, c.ClientTokens = oauthrs.TokenUseNotReported, oauthrs.AcceptSubjectIsClientID
	}
	for _, r := range respellings {
		edit := open
		if r.name == "aud" {
			edit = required
		}
		tok, err := judged(t, r.body(), edit)
		noSentinel(t, r.name+" beside "+r.spelling, tok, err)
		if err != nil && (!strings.Contains(err.Error(), "only in case") || strings.Contains(err.Error(), r.raw)) {
			t.Errorf("%s beside %s: err = %v; want one that names the cause and quotes no value", r.name, r.spelling, err)
		}
	}
}

// CWE-436, RFC 7519 section 4: of two members with one name another reader may
// take the other one, so an answer that repeats a member that is read is
// unreadable, even when both say the same.
func TestVerify_RepeatedMemberUnreadable(t *testing.T) {
	t.Parallel()
	for name, raws := range map[string][2]string{
		"active": {`false`, `true`}, "token_use": {`"refresh_token"`, `"access_token"`}, "token_type": {`"DPoP"`, `"Bearer"`},
		"client_id": {`"subject-1"`, `"client-1"`}, "sub": {`"client-1"`, `"subject-1"`}, "iss": {`"x"`, `"` + issuer + `"`},
		"scope": {`"read"`, `"admin"`}, "aud": {`[]`, `["a"]`}, "exp": {`1`, `32503680000`}, "iat": {`1`, `2`},
		"nbf": {`32503680000`, `1`}, "cnf": {`{"jkt":"x"}`, `null`}, "ext": {`null`, `{"grant":"g1"}`},
	} {
		for _, first := range raws {
			tok, err := judged(t, with(member(name, first), name, raws[1]), nil)
			noSentinel(t, name+" "+first+" then "+raws[1], tok, err)
			if err != nil && !strings.Contains(err.Error(), name+" appears twice") {
				t.Errorf("%s: err = %v; want the repeated member named", name, err)
			}
		}
	}
}

// RFC 7662 section 2.2 lets a server add members of its own: one that is not
// read changes nothing, whatever it holds and however often it appears.
func TestVerify_OtherMembersIgnored(t *testing.T) {
	t.Parallel()
	want, err := judged(t, answer(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"username", "subject", "sub ", "", "extra", "jti"} {
		body := with(with(answer(nil), name, `{"sub":"admin","Sub":1,"active":false}`), name, `[1e400]`)
		if got, err := judged(t, body, nil); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: Verify = %+v, %v; want %+v", name, got, err, want)
		}
	}
}

// RFC 6749 section 3.3, CWE-863: only a space separates scopes, so no other
// white space makes a second scope out of one.
func TestVerify_ScopeSplitsOnSpaceOnly(t *testing.T) {
	t.Parallel()
	for scope, want := range map[string][]string{
		"read admin": {"read", "admin"}, "  read   admin ": {"read", "admin"}, "": {}, " ": {},
		"read\tadmin": {"read\tadmin"}, "read\nadmin": {"read\nadmin"}, "read\radmin": {"read\radmin"}, "read\vadmin": {"read\vadmin"},
		"read\u0085admin": {"read\u0085admin"}, "read\u00a0admin": {"read\u00a0admin"}, "read\u2003admin": {"read\u2003admin"},
	} {
		tok, err := judged(t, answer(func(a *answerJSON) { a.Scope = scope }), nil)
		if err != nil || !slices.Equal(tok.Scopes, want) {
			t.Errorf("scope %q: Verify = %q, %v; want %q", scope, tok.Scopes, err, want)
		}
	}
}

// RFC 7662 section 2.2: only a 200 is an answer. Any other status is a server
// failure, whatever its body says.
func TestVerify_OnlyStatus200IsAnAnswer(t *testing.T) {
	t.Parallel()
	for _, status := range []int{199, 201, 202, 203, 204, 206, 226, 299, 300, 304, 400, 401, 403, 429, 500, 503} {
		in := introspector(t, plainEndpoint, func(c *oauthrs.IntrospectorConfig) {
			c.HTTPClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				resp := ok(r, answer(nil))
				resp.StatusCode = status
				return resp, nil
			})}
		})
		tok, err := in.Verify(t.Context(), "tok")
		noSentinel(t, strconv.Itoa(status), tok, err)
	}
}

// CWE-400 and CWE-130: an answer is read up to 64 KiB and no further, and one
// cut at any byte never verifies.
func TestVerify_AnswerOversizedOrTruncated(t *testing.T) {
	t.Parallel()
	body := answer(nil)
	pad := func(n int) string { return body + strings.Repeat(" ", n-len(body)) }
	if _, err := judged(t, pad(64<<10), nil); err != nil {
		t.Errorf("65,536 bytes: %v, want accepted", err)
	}
	if _, err := judged(t, pad(64<<10+1), nil); err == nil || errors.Is(err, oauthrs.ErrInvalidToken) {
		t.Errorf("65,537 bytes: err = %v, want an infrastructure error", err)
	}
	for i := range len(body) {
		if _, err := judged(t, body[:i], nil); err == nil || errors.Is(err, oauthrs.ErrInvalidToken) {
			t.Errorf("cut at %d: err = %v, want an infrastructure error", i, err)
		}
	}
}
