package sqltest

import (
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/meysam81/go-auth/v2/internal/mutant"
)

// variantLists holds, by the name of its test, every list of broken variants. A child of
// mutant.Run looks its variant up here and runs the one subtest that must fail: a whole
// suite waits two seconds for each call that blocks, and there is a child for each
// variant. What the parent asks for stays as it is, that this subtest fails and that
// nothing else ended the child.
var variantLists = map[string]func() []mutant.Mutant{
	"TestVariants_OnSQLite": func() []mutant.Mutant { return slices.Concat(selectThenWrite(onSQLite), wrongText(onSQLite)) },
	"TestVariants_Raced":    func() []mutant.Mutant { return slices.Concat(selectThenWrite(onPostgres), withoutALock()) },
	"TestVariants_Text":     func() []mutant.Mutant { return wrongText(onPostgres) },

	"TestVariants_SessionsOnSQLite":      func() []mutant.Mutant { return sessionVariants(onSQLite) },
	"TestVariants_SessionsOnPostgres":    func() []mutant.Mutant { return sessionVariants(onPostgres) },
	"TestVariants_ChallengesOnSQLite":    func() []mutant.Mutant { return challengeVariants(onSQLite) },
	"TestVariants_ChallengesOnPostgres":  func() []mutant.Mutant { return challengeVariants(onPostgres) },
	"TestVariants_ErasureOnSQLite":       func() []mutant.Mutant { return eraseVariants(onSQLite) },
	"TestVariants_ErasureOnPostgres":     func() []mutant.Mutant { return eraseVariants(onPostgres) },
	"TestVariants_SessionsRaced":         racedSessionVariants,
	"TestVariants_ChallengesRaced":       racedChallengeVariants,
	"TestVariants_ErasureRaced":          racedEraseVariants,
	"TestVariants_CredentialsOnSQLite":   func() []mutant.Mutant { return credentialVariants(onSQLite) },
	"TestVariants_CredentialsOnPostgres": func() []mutant.Mutant { return credentialVariants(onPostgres) },
	"TestVariants_CredentialsRaced":      racedCredentialVariants,
}

// focus narrows the -run flag of a child to its variant, and leaves that of every other
// process alone.
func focus() {
	run := flag.Lookup("test.run").Value
	if err := run.Set(focused(run.String(), os.Getenv("GOAUTH_MUTANT"), variantLists)); err != nil {
		panic(err)
	}
}

// focused returns the pattern of the subtest that must fail for a variant of the test
// that pattern names, or pattern when it knows no such test or variant.
func focused(pattern, variant string, lists map[string]func() []mutant.Mutant) string {
	test := strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$")
	list, ok := lists[test]
	if !ok {
		return pattern
	}
	for _, m := range list() {
		if m.Name == variant {
			return "^" + strings.ReplaceAll(test+"/"+m.Name+"/"+m.Fails, "/", "$/^") + "$"
		}
	}
	return pattern
}

func TestFocus_NamesTheSubtest(t *testing.T) {
	t.Parallel()
	lists := map[string]func() []mutant.Mutant{"T": func() []mutant.Mutant {
		return []mutant.Mutant{{Name: "V", Fails: "A/B"}, {Name: "W", Fails: "A"}}
	}}
	for _, tc := range []struct{ pattern, variant, want string }{
		{"^T$", "V", "^T$/^V$/^A$/^B$"},
		{"^T$", "W", "^T$/^W$/^A$"},
		{"^T$", "X", "^T$"},
		{"^T$", "", "^T$"},
		{"^U$", "V", "^U$"},
		{"", "V", ""},
		{"T|U", "V", "T|U"},
	} {
		if got := focused(tc.pattern, tc.variant, lists); got != tc.want {
			t.Errorf("focused(%q, %q) = %q, want %q", tc.pattern, tc.variant, got, tc.want)
		}
	}
}
