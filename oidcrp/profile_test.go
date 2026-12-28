package oidcrp_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/audit"
	"github.com/meysam81/go-auth/v2/authtest/oidcrptest"
	"github.com/meysam81/go-auth/v2/oidcrp"
)

// answers is a wire of the OAuth 2.0 profile whose token endpoint works.
func answers(t *testing.T, change ...func(*oidcrp.Provider)) *wire {
	t.Helper()
	w := newWire(t, oidcrp.OAuth2, change...)
	w.reply("/token", http.StatusOK, `{"access_token":`+strconv.Quote(random(t))+`,"token_type":"bearer"}`)
	w.reply("/user", http.StatusOK, `{"id":1}`)
	w.reply("/emails", http.StatusOK, `[]`)
	return w
}

func (w *wire) run() (oidcrp.Result, error) {
	w.t.Helper()
	request := w.back(w.begin())
	w.log.take()
	return w.finish(request)
}

// CWE-681: a floating-point value rewrites a large id, and with it the account.
func TestUser_NumericID(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GitHubProfile)
	for given, ok := range map[string]bool{
		"9007199254740993": true, "12345678901234567890": true, "1": true,
		"0": false, "01": true /* no number, so a text */, "-1": false, "1.0": false, "1.5": false, "1e3": false, "+1": true, /* a text */
	} {
		who := account(oidcrptest.GitHubProfile)
		who.Subject = given
		r.idp.SignIn(who)
		request := r.visit(r.begin())
		r.log.take()
		res, err := r.finish(request)
		if !ok {
			r.invalid(t, res, err, audit.ReasonClaims)
			continue
		}
		r.accepted(t, res, err)
		if res.Verified.Subject != given {
			t.Errorf("id %s is reported as %s", given, res.Verified.Subject)
		}
	}
	w := answers(t)
	for given, want := range map[string]string{
		"9007199254740993": "9007199254740993", strings.Repeat("9", 255): strings.Repeat("9", 255), `"abc"`: "abc", `"0"`: "0",
		"0": "", "-1": "", "1.0": "", "1e3": "", "1E3": "", "null": "", "true": "", `""`: "", `" "`: "", `"a\n"`: "", "[1]": "", "{}": "", "01": "", "+1": "",
		strings.Repeat("9", 256): "", strconv.Quote(strings.Repeat("a", 256)): "",
	} {
		w.reply("/user", http.StatusOK, `{"id":`+given+`}`)
		res, err := w.run()
		if want == "" {
			w.invalid(t, res, err, audit.ReasonClaims)
			continue
		}
		w.accepted(t, res, err)
		if res.Verified.Subject != want || res.Verified.Issuer != w.server.URL {
			t.Errorf("id %.40s: %+v", given, res.Verified)
		}
	}
}

func TestUser_Failures(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GitHubProfile)
	res, err := r.attacked(oidcrptest.UserWithoutID)
	r.invalid(t, res, err, audit.ReasonClaims)
	res, err = r.attacked(oidcrptest.UnavailableUser)
	r.broken(t, res, err)
	res, err = r.attacked(oidcrptest.ErrorInOKBody)
	r.invalid(t, res, err, audit.ReasonProvider)

	w := answers(t)
	for name, tc := range map[string]struct {
		status  int
		body    string
		header  []string
		refused bool
	}{
		"an error in a 200": {200, `{"message":"Bad credentials"}`, nil, true}, "404": {404, `{"id":1}`, nil, true},
		"401": {401, `{"id":1}`, nil, true}, "403": {403, `{"id":1}`, nil, true}, "302": {302, `{"id":1}`, nil, true}, "204": {204, ``, nil, true},
		"403, quota left": {403, `{"id":1}`, []string{"X-RateLimit-Remaining", "10"}, true},
		"not JSON":        {200, `<html>`, nil, true}, "a repeated id": {200, `{"id":1,"id":2}`, nil, true},
		"an id in another case": {200, `{"ID":1}`, nil, true}, "an array": {200, `[{"id":1}]`, nil, true},
		"500": {500, `{"id":1}`, nil, false}, "503": {503, `{}`, nil, false}, "429": {429, `{"id":1}`, nil, false},
		"403, retry later": {403, `{"id":1}`, []string{"Retry-After", "60"}, false},
		"403, no quota":    {403, `{"id":1}`, []string{"X-RateLimit-Remaining", "0"}, false},
	} {
		t.Log(name)
		w.reply("/user", tc.status, tc.body, tc.header...)
		before := w.seen("/emails")
		res, err := w.run()
		if tc.refused {
			w.invalid(t, res, err, audit.ReasonClaims)
		} else {
			w.broken(t, res, err)
		}
		if w.seen("/emails") != before {
			t.Error("the addresses were read")
		}
	}
}

func TestEmails_Table(t *testing.T) {
	t.Parallel()
	r := newRig(t, oidcrptest.GitHubProfile)
	res, err := r.attacked(oidcrptest.RateLimitedEmails)
	r.broken(t, res, err)
	who := account(oidcrptest.GitHubProfile)
	who.EmailVerified, who.SecondaryEmail = oidcrptest.False, "second@workplace.example"
	r.idp.SignIn(who)
	res, err = r.attacked(oidcrptest.NoAttack)
	if v := res.Verified; err != nil || v.Email != "" || v.UnprovenEmail != person || !v.EmailDenied || v.UnprovenEmailSource != "emails_endpoint" {
		t.Errorf("an unverified primary address beside a verified one: %+v, %v", v, err)
	}
	r.catalog.edit(providerID, func(p *oidcrp.Provider) { p.Scopes = []string{"read:user"} })
	res, err = r.attacked(oidcrptest.NoAttack)
	if v := res.Verified; err != nil || v.Email != "" || v.UnprovenEmail != "" {
		t.Errorf("without the scope: %+v, %v", v, err)
	}

	type want struct {
		email, unproven string
		denied, broken  bool
	}
	const first, second = `{"email":"a@b.test","primary":true,"verified":true}`, `{"email":"c@d.test","primary":false,"verified":true}`
	w := answers(t)
	for name, tc := range map[string]struct {
		status int
		body   string
		header []string
		want   want
	}{
		"verified":                 {200, `[` + second + `,` + first + `]`, nil, want{email: "a@b.test"}},
		"with blanks around":       {200, " \t\r\n[" + first + "]\n\r\t ", nil, want{email: "a@b.test"}},
		"a vertical tab before":    {200, "\v[" + first + "]", nil, want{broken: true}}, // white space of Unicode, not of JSON
		"a no-break space after":   {200, "[" + first + "]\u00a0", nil, want{broken: true}},
		"no primary":               {200, `[` + second + `]`, nil, want{}},
		"none":                     {200, `[]`, nil, want{}},
		"two primaries":            {200, `[` + first + `,` + second + `,` + first + `]`, nil, want{}},
		"verified as a text":       {200, `[{"email":"a@b.test","primary":true,"verified":"true"}]`, nil, want{unproven: "a@b.test"}},
		"no word on it":            {200, `[{"email":"a@b.test","primary":true}]`, nil, want{unproven: "a@b.test"}},
		"primary as a text":        {200, `[{"email":"a@b.test","primary":"true","verified":true}]`, nil, want{}},
		"no address":               {200, `[{"email":"ab.test","primary":true,"verified":true}]`, nil, want{}},
		"an address that is null":  {200, `[{"email":null,"primary":true,"verified":true}]`, nil, want{}},
		"404":                      {404, `[` + first + `]`, nil, want{}},
		"403":                      {403, `[` + first + `]`, nil, want{}},
		"403, no quota":            {403, `[]`, []string{"X-RateLimit-Remaining", "0"}, want{broken: true}},
		"403, retry later":         {403, `[]`, []string{"Retry-After", "1"}, want{broken: true}},
		"429":                      {429, `[]`, nil, want{broken: true}},
		"500":                      {500, `[` + first + `]`, nil, want{broken: true}},
		"401":                      {401, `[` + first + `]`, nil, want{broken: true}},
		"302":                      {302, `[` + first + `]`, nil, want{broken: true}},
		"an object":                {200, first, nil, want{broken: true}},
		"empty":                    {200, ``, nil, want{broken: true}},
		"an entry that is none":    {200, `[1]`, nil, want{broken: true}},
		"a repeated member":        {200, `[{"email":"a@b.test","email":"c@d.test","primary":true,"verified":true}]`, nil, want{broken: true}},
		"cut":                      {200, `[` + first, nil, want{broken: true}},
		"more text after the list": {200, `[` + first + `][]`, nil, want{broken: true}},
	} {
		w.reply("/emails", tc.status, tc.body, tc.header...)
		res, err = w.run()
		if tc.want.broken {
			t.Log(name)
			w.broken(t, res, err)
			continue
		}
		v := res.Verified
		if err != nil || v.Email != tc.want.email || v.UnprovenEmail != tc.want.unproven || v.EmailDenied != tc.want.denied || v.AuthorityDomain != "" {
			t.Errorf("%s: %+v, %v", name, v, err)
		}
	}

	w = answers(t, func(p *oidcrp.Provider) { p.EmailProof = oidcrp.NeverProven })
	res, err = w.run()
	w.accepted(t, res, err)
	if w.seen("/emails") != 0 {
		t.Error("the addresses were read for a provider that never proves one")
	}
}

// RFC 6749 section 7.1.
func TestUser_AccessTokenTypeRefused(t *testing.T) {
	t.Parallel()
	w := answers(t)
	honest := strconv.Quote(random(t))
	for _, tc := range []struct {
		access, kind string // as JSON; empty is no member
		ok           bool
	}{
		{honest, `"bearer"`, true}, {honest, `"BEARER"`, true},
		{honest, `"mac"`, false}, {honest, "", false}, {honest, "null", false},
		{"", `"bearer"`, false}, {`""`, `"bearer"`, false}, {"1", `"bearer"`, false},
	} {
		w.reply("/token", http.StatusOK, object(map[string]string{"access_token": tc.access, "token_type": tc.kind}, nil))
		before := w.seen("/user")
		res, err := w.run()
		if tc.ok {
			w.accepted(t, res, err)
			continue
		}
		w.broken(t, res, err)
		if w.seen("/user") != before {
			t.Errorf("%+v: the token was used", tc)
		}
	}
}

// CWE-113, CWE-532: an access token that is no header value makes no request, and
// no error repeats it.
func TestUser_AccessTokenThatIsNoHeader(t *testing.T) {
	t.Parallel()
	w := answers(t)
	canary := random(t)
	w.reply("/token", http.StatusOK, `{"access_token":"`+canary+`\r\nX-Evil: 1","token_type":"Bearer"}`)
	res, err := w.run()
	w.broken(t, res, err)
	if strings.Contains(err.Error(), canary) {
		t.Errorf("the token is in the error: %v", err)
	}
	if w.seen("/user") != 0 {
		t.Error("the request left with a header of the provider's making")
	}
}
