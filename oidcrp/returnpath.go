package oidcrp

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

const maxReturnPath = 2048

// SafeReturnPath accepts a same-origin absolute path and nothing a browser reads
// as another host.
//
// Browsers read \ as / and drop tabs and newlines, which is how /\host and
// /<tab>/host leave the origin, and they reduce /.//host to the path //host,
// which leaves it when code reuses the path. net/url does so too: it decodes
// /%2fhost/" and writes //host/%22 (measured with Go 1.26.12 and 1.27.5), so the
// path it would write is judged as well.
func SafeReturnPath(s string) bool {
	if s == "" || len(s) > maxReturnPath || s[0] != '/' || !utf8.ValidString(s) {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\' {
			return false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return false
	}
	path, _, _ := strings.Cut(s, "#")
	path, _, _ = strings.Cut(path, "?")
	return straight(path) && straight(u.EscapedPath())
}

// straight reports whether a path holds no empty segment and none that a browser
// resolves away, with a dot written as is or as %2e.
func straight(path string) bool {
	for segment := range strings.SplitSeq(path[1:], "/") {
		dots := strings.ReplaceAll(strings.ToLower(segment), "%2e", ".")
		if dots == "." || dots == ".." {
			return false
		}
	}
	return !strings.Contains(path, "//")
}
