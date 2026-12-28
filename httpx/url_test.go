package httpx_test

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/httpx"
)

// refusedURLs is every form ParseHTTPSURL refuses; the fuzz target starts from
// them too.
func refusedURLs() []string {
	const user, word = "u", "p" // joined here, so that no literal holds a user and a password
	return []string{
		"",
		"/path",
		"//host/",
		"host",
		"http://h/",
		"ftp://h/",
		"javascript:alert(1)",
		"https:h",
		"https:/h",
		"https:///p",
		"https://",
		"https://:443/",
		"https://[]/",
		"https://[]:443/",
		"https://h:/",
		"https://h:",
		"https://[::1]:/",
		"https://h:0/",
		"https://h:65536/",
		"https://h:99999999999999999999/",
		"https://h:-1/",
		"https://h:+443/",
		"https://h:https/",
		"https://u@h/",
		"https://" + user + ":" + word + "@h/",
		"https://@h/",
		"https://:@h/",
		`https://good.test\@evil.test/`,
		"https://h/#f",
		"https://h/#",
		"https://h#",
		"https://h?x=1#",
		"https://h?",
		"https://h/?",
		"https://h/p?",
		"https://h:443/p?",
		"https://h%23/",
		"https://h/%zz",
		" https://h/",
		"https://h/\n",
		"https://h/\x00",
		"https://[::1/",
		"https://[fe80::1%25\xd0]/",
		"https://[fe80::1%25]/",
		"https://[fe80::1%25<b>]/",
		`https://[fe80::1%25"><svg>]/`,
		"https://[fe80::1%25$(id)]/",
		"https://[fe80::1%25a%20b]/",
		"https://[fe80::1%25a%25b]/",
		"https://[fe80::1%25a~b]/",
		"https://[h]/",
		"https://[<b>]/",
		"https://<b>/",
		`https://h"onload=x/`,
		"https://h'/",
		"https://h;x/",
		"https://h /",
		"https://a_b/",
		"https://bücher.example/",
		"https://b%C3%BCcher.example/",
		"https://h\u2044p/", // a slash that is not one
	}
}

func hostNameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '.'
}

// CWE-20: a host name is written into pages, headers, logs and commands, so no
// character that means something there passes, raw or percent-encoded, whatever
// its place in the name.
func TestParseHTTPSURL_RefusesInjectionThroughTheHost(t *testing.T) {
	t.Parallel()
	for i := range 256 {
		c := byte(i)
		for _, form := range []string{"%sb", "a%sb", "a%s", "a%sb:443"} {
			raw := "https://" + fmt.Sprintf(form, string([]byte{c})) + "/"
			u, err := httpx.ParseHTTPSURL(raw)
			switch {
			case hostNameByte(c):
				if err != nil || !strings.Contains(u.Hostname(), string([]byte{c})) {
					t.Errorf("ParseHTTPSURL(%q) = %v, %v; want it accepted", raw, u, err)
				}
			case c == '/' || c == '?': // the host ends before it
				if err == nil && u.Host != "a" {
					t.Errorf("ParseHTTPSURL(%q) has the host %q", raw, u.Host)
				}
			case err == nil:
				t.Errorf("ParseHTTPSURL(%q) is accepted with the host %q", raw, u.Host)
			}
			escaped := "https://" + fmt.Sprintf(form, fmt.Sprintf("%%%02X", c)) + "/"
			if u, err := httpx.ParseHTTPSURL(escaped); err == nil {
				t.Errorf("ParseHTTPSURL(%q) is accepted with the host %q", escaped, u.Host)
			}
		}
	}
}

func zoneByte(c byte) bool { return hostNameByte(c) || c == '_' }

// CWE-20: net/url takes nearly any text as the zone of an IPv6 address and
// decodes it into the host, so a zone could carry what a host name may not. No
// byte but an ASCII letter, a digit, a dot, an underscore and a hyphen passes, raw
// or percent-encoded, whatever its place in the zone.
func TestParseHTTPSURL_RefusesInjectionThroughTheZone(t *testing.T) {
	t.Parallel()
	for i := range 256 {
		c := byte(i)
		for _, form := range []string{"%sb", "a%sb", "a%s"} {
			zone := fmt.Sprintf(form, string([]byte{c}))
			for _, port := range []string{"", ":443"} {
				raw := "https://[fe80::1%25" + zone + "]" + port + "/"
				u, err := httpx.ParseHTTPSURL(raw)
				if !zoneByte(c) {
					if err == nil {
						t.Errorf("ParseHTTPSURL(%q) is accepted with the host %q", raw, u.Host)
					}
					continue
				}
				if err != nil || u.Hostname() != "fe80::1%"+zone {
					t.Errorf("ParseHTTPSURL(%q) = %v, %v; want it accepted", raw, u, err)
				}
			}
			escaped := "https://[fe80::1%25" + fmt.Sprintf(form, fmt.Sprintf("%%%02X", c)) + "]/"
			if u, err := httpx.ParseHTTPSURL(escaped); err == nil && !zoneByte(c) {
				t.Errorf("ParseHTTPSURL(%q) is accepted with the host %q", escaped, u.Host)
			}
		}
	}
}

func TestParseHTTPSURL_Refusals(t *testing.T) {
	t.Parallel()
	for _, raw := range refusedURLs() {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			u, err := httpx.ParseHTTPSURL(raw)
			if err == nil || u != nil {
				t.Fatalf("ParseHTTPSURL(%q) = %v, %v; want nil and an error", raw, u, err)
			}
		})
	}
}

// CWE-532: the parse error of net/url quotes its input, and a refused URL may
// hold a token.
func TestParseHTTPSURL_ErrorNeverQuotesTheURL(t *testing.T) {
	t.Parallel()
	_, first := httpx.ParseHTTPSURL("")
	if first == nil {
		t.Fatal("an empty URL is accepted")
	}
	const canary = "c4nary"
	rows := append(refusedURLs(),
		"http://h/"+canary,
		"https://h/"+canary+"%zz",
		"https://h/?t="+canary+"#",
		"https://h/#"+canary,
		"https://"+canary+"@h/",
		"https://u:"+canary+"@h/",
		"https://h:"+canary+"/",
		"https://"+canary+"%zz/",
		"https://h/\n"+canary,
	)
	for _, raw := range rows {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			_, err := httpx.ParseHTTPSURL(raw)
			if err == nil {
				t.Fatal("accepted")
			}
			if err.Error() != first.Error() {
				t.Errorf("error %q, want the one fixed text %q", err, first)
			}
			if errors.Unwrap(err) != nil {
				t.Errorf("the error wraps %v", errors.Unwrap(err))
			}
			var ue *url.Error
			if errors.As(err, &ue) {
				t.Error("the chain holds a *url.Error")
			}
			if strings.Contains(err.Error(), canary) {
				t.Errorf("the error quotes the URL: %q", err)
			}
		})
	}
}

func TestParseHTTPSURL_Accepts(t *testing.T) {
	t.Parallel()
	rows := []struct{ raw, host, name, port, path, query string }{
		{"https://h", "h", "h", "", "", ""},
		{"HTTPS://h/", "h", "h", "", "/", ""},
		{"https://h:1/", "h:1", "h", "1", "/", ""},
		{"https://h:443/", "h:443", "h", "443", "/", ""},
		{"https://h:65535/", "h:65535", "h", "65535", "/", ""},
		{"https://h/p?q=1&r=%23", "h", "h", "", "/p", "q=1&r=%23"},
		{"https://h/??", "h", "h", "", "/", "?"},
		{"https://h/%3F", "h", "h", "", "/?", ""},
		{"https://h/%23", "h", "h", "", "/#", ""},
		{"https://[2606:4700:4700::1111]:8443/", "[2606:4700:4700::1111]:8443", "2606:4700:4700::1111", "8443", "/", ""},
		{"https://[fe80::1%25eth0]/", "[fe80::1%eth0]", "fe80::1%eth0", "", "/", ""},
		{"https://[fe80::1%25br_l-0.100]:443/", "[fe80::1%br_l-0.100]:443", "fe80::1%br_l-0.100", "443", "/", ""},
		{"https://192.0.2.1/", "192.0.2.1", "192.0.2.1", "", "/", ""},
		{"https://xn--bcher-kva.example/", "xn--bcher-kva.example", "xn--bcher-kva.example", "", "/", ""},
	}
	for _, r := range rows {
		t.Run(r.raw, func(t *testing.T) {
			t.Parallel()
			u, err := httpx.ParseHTTPSURL(r.raw)
			if err != nil {
				t.Fatal(err)
			}
			if u.Scheme != "https" || u.Host != r.host || u.Hostname() != r.name || u.Port() != r.port ||
				u.Path != r.path || u.RawQuery != r.query {
				t.Errorf("got %#v", u)
			}
		})
	}
}

func TestParseHTTPSURL_IsNotAnAddressCheck(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"https://127.0.0.1/", "https://[::1]/", "https://localhost/"} {
		if _, err := httpx.ParseHTTPSURL(raw); err != nil {
			t.Errorf("ParseHTTPSURL(%q) = %v; the dial decides, not the parser", raw, err)
		}
	}
}
