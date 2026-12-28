package oidcrp_test

import (
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/oidcrp"
)

// CWE-601.
func TestSafeReturnPath_Attacks(t *testing.T) {
	t.Parallel()
	for _, given := range []string{
		"//host", `/\host`, "/\t/host", "/.//host", "/%2e//host", "/a/%2E%2E//host", "/a//b", "/..", "/../a", "/a/..", "/a/.", "/./a",
		"/%2e%2E/", "/.%2e/a", "/%2E./a", "/a\nb", "/\n/host", "/\r/host", "/a\x7f", "/a\x00", "/a\x1f", "/a\xff", `\\host`, `\/host`, "https:/x",
		"https://host", "javascript:alert(1)", "", "a", "?a", "#a", " /a", "/a?b=\\", "/a#\\", "/a?\t", "/%zz", `/%2fhost/"`, `/%2e%2e%2f/"`, `/a%2f/"`, "/" + strings.Repeat("a", 2048),
	} {
		if oidcrp.SafeReturnPath(given) {
			t.Errorf("%q is accepted", given)
		}
	}
}

func TestSafeReturnPath_Accepts(t *testing.T) {
	t.Parallel()
	for _, given := range []string{
		"/", "/a", "/a/", "/a b", "/a?next=//host", "/a#//b", "/a.b/..c", "/a?x=/../y", "/...", "/%2e%2e%2e", "/é", "/a:b", "/a@b",
		"/" + strings.Repeat("a", 2047), "/a?b#c?d", "/%2f%2fhost",
	} {
		if !oidcrp.SafeReturnPath(given) {
			t.Errorf("%q is refused", given)
		}
	}
}
