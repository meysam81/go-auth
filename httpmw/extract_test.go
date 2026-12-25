package httpmw_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/httpmw"
)

const bearerAlphabet = alphanumeric + "-._~+/"

// usableBearers are Authorization values and the token each carries.
func usableBearers(tb testing.TB) map[string]string {
	tb.Helper()
	v := secret(tb, 43)
	all := map[string]string{
		"Bearer " + v: v, "bearer " + v: v, "BEARER " + v: v, "bEaReR " + v: v,
		"Bearer    " + v: v, " Bearer " + v: v, "\tBearer " + v + " \t": v,
		"Bearer " + v + "=": v + "=", "Bearer " + v + "==": v + "==",
		"Bearer " + bearerAlphabet: bearerAlphabet,
	}
	for _, n := range []int{1, 2, 8191, 8192} {
		long := secret(tb, n)
		all["Bearer "+long] = long
	}
	padded := secret(tb, 8190) + "=="
	all["Bearer "+padded] = padded
	return all
}

// unusableBearers are Authorization values with the scheme and no token.
func unusableBearers(tb testing.TB) []string {
	tb.Helper()
	v := secret(tb, 43)
	all := []string{
		"Bearer", "bearer", " Bearer ", "Bearer ", "Bearer    ", "Bearer\t" + v, "Bearer \t" + v, "Bearer\t", "Bearer," + v, "Bearer=" + v, "Bearer:" + v, "Bearer/" + v, `Bearer"` + v + `"`,
		"Bearer " + v + " " + v, "Bearer " + v + "," + v, "Bearer " + v + ", Bearer " + v, "Bearer " + v + ", Basic x", `Bearer "` + v + `"`, "Bearer token=" + v, "Bearer Bearer " + v,
		"Bearer =", "Bearer ==", "Bearer =" + v, "Bearer " + v + "=" + v, "Bearer %61" + v, "Bearer " + v + "%3D",
		"Bearer " + secret(tb, 8193), "Bearer " + secret(tb, 8191) + "==", "Bearer " + secret(tb, 1<<20), "Bearer " + strings.Repeat("=", 1<<20),
	}
	for b := range 256 {
		if strings.IndexByte(bearerAlphabet+"=", byte(b)) < 0 {
			all = append(all, "Bearer aa"+string([]byte{byte(b)})+"zz")
		}
	}
	return all
}

// noBearers are Authorization values of another scheme, or of none.
func noBearers(tb testing.TB) []string {
	tb.Helper()
	v := secret(tb, 43)
	return []string{
		"", " ", "Basic " + v, "Bearerx " + v, "BearerToken " + v, "Bearer-x " + v, "Bearer1", "Beare", "Beare r", "xBearer " + v, "DPoP " + v, "Basic " + v + ", Bearer " + v,
		v, `"Bearer" ` + v, "B\u0435arer " + v, "\x00Bearer " + v, "=Bearer " + v,
	}
}

func authorized(values ...string) *http.Request {
	r := request(http.MethodGet, apiHost)
	r.Header["Authorization"] = values
	return r
}

func TestBearer_Table(t *testing.T) {
	t.Parallel()
	bearer := httpmw.Bearer()
	for line, want := range usableBearers(t) {
		if got, present := bearer(authorized(line)); !present || got.Reveal() != want {
			t.Errorf("%.40q: present %v, want its token", line, present)
		}
	}
	for _, line := range unusableBearers(t) {
		if got, present := bearer(authorized(line)); !present || !got.IsZero() {
			t.Errorf("%.40q: present %v, usable %v, want it present and unusable", line, present, !got.IsZero())
		}
	}
	for _, line := range noBearers(t) {
		if got, present := bearer(authorized(line)); present || !got.IsZero() {
			t.Errorf("%.40q: present %v, usable %v, want it not present", line, present, !got.IsZero())
		}
	}
	if got, present := bearer(authorized()); present || !got.IsZero() {
		t.Error("no header: present")
	}
}

// Two layers that read two headers in a different order would authenticate two
// subjects.
func TestBearer_TwoAuthorizationHeaders(t *testing.T) {
	t.Parallel()
	bearer := httpmw.Bearer()
	a, b, basic := "Bearer "+secret(t, 43), "Bearer "+secret(t, 43), "Basic "+secret(t, 8)
	for _, lines := range [][]string{{a, b}, {a, a}, {a, basic}, {basic, a}, {a, ""}, {"", a}, {basic, basic, a}, {"Bearer", a}} {
		if got, present := bearer(authorized(lines...)); !present || !got.IsZero() {
			t.Errorf("%d headers: present %v, usable %v, want it present and unusable", len(lines), present, !got.IsZero())
		}
	}
	if got, present := bearer(authorized(basic, basic)); present || !got.IsZero() {
		t.Error("Basic twice: present")
	}
}

// RFC 6750, sections 2.2 and 2.3, are not supported: a URL reaches logs and
// histories, and a body belongs to the handler.
func TestBearer_IgnoresQueryAndBody(t *testing.T) {
	t.Parallel()
	v := secret(t, 43)
	body := "access_token=" + v
	r := httptest.NewRequest(http.MethodPost, "/?access_token="+v, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Proxy-Authorization", "Bearer "+v)
	r.Header.Set("X-Authorization", "Bearer "+v)
	if got, present := httpmw.Bearer()(r); present || !got.IsZero() {
		t.Error("a token outside the Authorization header: present")
	}
	if left, err := io.ReadAll(r.Body); err != nil || string(left) != body || r.Form != nil {
		t.Errorf("%d bytes of the body are left, error %v, want all %d and no parsed form", len(left), err, len(body))
	}
}

func TestFromCookie_Presence(t *testing.T) {
	t.Parallel()
	host, loopback := newCookie(t, hostCookie), newLoopbackCookie(t, loopbackCookie)
	v := secret(t, 43)
	const (
		notThere = iota
		unusable
		usable
	)
	for _, tc := range []struct {
		why   string
		c     *httpmw.Cookie
		host  string
		lines []string
		want  int
	}{
		{"no header", host, appHost, nil, notThere},
		{"another cookie", host, appHost, []string{"a=" + v}, notThere},
		{"another letter case", host, appHost, []string{"__host-s=" + v}, notThere},
		{"good", host, appHost, []string{"__Host-s=" + v}, usable},
		{"empty", host, appHost, []string{"__Host-s="}, unusable},
		{"no equals sign", host, appHost, []string{"__Host-s"}, unusable},
		{"oversized", host, appHost, []string{"__Host-s=" + secret(t, 3073)}, unusable},
		{"outside the alphabet", host, appHost, []string{hostCookie + "=a,b"}, unusable},
		{"percent-encoded", host, appHost, []string{hostCookie + "=%61"}, unusable},
		{"quoted", host, appHost, []string{`__Host-s="` + v + `"`}, unusable},
		{"doubled", host, appHost, []string{"__Host-s=" + v + "; __Host-s=" + v}, unusable},
		{"doubled over lines", host, appHost, []string{"__Host-s=" + v, "__Host-s=" + v}, unusable},
		{"dropped by net/http", host, appHost, []string{hostCookie + `=a"b`}, notThere},
		{"loopback, good", loopback, "localhost:8080", []string{"dev-s=" + v}, usable},
		{"loopback, another host", loopback, appHost, []string{"dev-s=" + v}, unusable},
		{"loopback, another host, no cookie", loopback, appHost, []string{"a=" + v}, notThere},
	} {
		r := request(http.MethodGet, tc.host)
		r.Header["Cookie"] = tc.lines
		value, present := httpmw.FromCookie(tc.c)(r)
		if present != (tc.want != notThere) || value.IsZero() != (tc.want != usable) {
			t.Errorf("%s: present %v, usable %v, want state %d", tc.why, present, !value.IsZero(), tc.want)
		}
		if read, ok := revealed(t)(tc.c.Read(r)); ok != (tc.want == usable) || read != value.Reveal() {
			t.Errorf("%s: Read answers %v, want what the extractor says", tc.why, ok)
		}
	}
}

func TestFromCookie_NilAndZeroCookie(t *testing.T) {
	t.Parallel()
	for why, c := range map[string]*httpmw.Cookie{"nil": nil, "zero": new(httpmw.Cookie)} {
		if httpmw.FromCookie(c) != nil {
			t.Errorf("the Extractor of a %s Cookie is not nil", why)
		}
	}
}
