package store_test

import (
	"regexp"
	"testing"

	"github.com/meysam81/go-auth/v2/store"
)

var flowIDGrammar = regexp.MustCompile(`\A[A-Za-z0-9_-]{43}\z`)

// ValidFlowID reads an id a client sends. It must agree with the grammar on
// every string, and refuse every application id.
func FuzzValidFlowID(f *testing.F) {
	for _, tc := range flowIDCases() {
		f.Add(tc.id)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := store.ValidFlowID(s), flowIDGrammar.MatchString(s); got != want {
			t.Fatalf("ValidFlowID(%q) = %v, want %v", s, got, want)
		}
		if id := store.AppFlowID(s); store.ValidFlowID(id) {
			t.Fatalf("ValidFlowID(%q) = true for an application's id", id)
		}
	})
}
