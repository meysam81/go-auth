package httpmw

import (
	"net/http"
	"path"
	"strings"
)

// CleanPath is the path a budget key is built from: cleaned, without a trailing
// slash, lower case.
//
// It takes the path as net/http decoded it, once. Spellings that share a key
// share a budget: too many of them is harmless, a spelling with a budget of its
// own is a bypass. An application that mounts one route under two prefixes folds
// them after CleanPath; one whose router reports the matched pattern keys on
// that instead, so varying a path parameter does not mint budgets.
func CleanPath(r *http.Request) string {
	return strings.ToLower(path.Clean("/" + r.URL.Path))
}
