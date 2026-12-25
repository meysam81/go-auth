package httpmw_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/meysam81/go-auth/v2/httpmw"
)

// key returns the budget path of a request line.
func key(tb testing.TB, target string) string {
	tb.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		tb.Fatal(err)
	}
	return httpmw.CleanPath(&http.Request{URL: u})
}

func TestCleanPath_SpellingsShareABucket(t *testing.T) {
	t.Parallel()
	for want, spellings := range map[string][]string{
		"/a/x": {"/a/x", "//a/x", "///a/x", "/a/./x", "/./a/x", "/a/x/", "/a/x//", "/a/x/.", "/A/X", "/A/x", "/a/b/../x", "/a//x", "/../a/x", "/a/../../a/x", "/%61/x", "/a%2Fx", "/a%2fx", "/%41/%58", "/a/%2e/x", "/a/b/%2E%2E/x", "/a/x?q=1"},
		"/":    {"/", "//", "/..", "/.", "/./", "/../..", "/a/.."},
	} {
		for _, s := range spellings {
			if got := key(t, s); got != want {
				t.Errorf("CleanPath of %q is %q, want %q", s, got, want)
			}
		}
	}
	for raw, want := range map[string]string{"a/x": "/a/x", "": "/", "*": "/*", ".": "/", "..": "/", "../a": "/a", "A/": "/a"} {
		if got := httpmw.CleanPath(&http.Request{URL: &url.URL{Path: raw}}); got != want {
			t.Errorf("CleanPath of the path %q is %q, want %q", raw, got, want)
		}
	}
	// What a server hands to different handlers stays apart. The escape is
	// decoded once, never twice.
	for _, s := range []string{"/a/y", "/a", "/a%252Fx", "/a/x;v=1", "/a/x/y", "/ax", "/a/x%00"} {
		if got := key(t, s); got == "/a/x" {
			t.Errorf("CleanPath of %q is %q, the key of another path", s, got)
		}
	}
	if got := key(t, "/a%252Fx"); got != "/a%2fx" {
		t.Errorf("CleanPath of a path encoded twice is %q, want it decoded once", got)
	}
}
