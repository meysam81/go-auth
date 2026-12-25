package challengetest

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/meysam81/go-auth/v2/"

// allowedImports are what the suite may import beside the standard library.
var allowedImports = []string{
	module + "challenge", module + "store", module + "keyring", module + "amr",
	module + "internal/mutant", module + "internal/roundtrip",
}

// checkImports returns why a file of this package may not import what it does.
// A consumer that runs one suite compiles only what that suite tests.
func checkImports(name string, src any) error {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
	if err != nil {
		return err
	}
	for _, spec := range f.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return err
		}
		first, _, _ := strings.Cut(path, "/")
		switch suite := module + "authtest"; {
		case path == suite+"/challengetest" && strings.HasSuffix(name, "_test.go"), !strings.Contains(first, "."):
		case path == suite || strings.HasPrefix(path, suite+"/"):
			return fmt.Errorf("%s imports %s: no suite imports another", name, path)
		case !strings.HasSuffix(name, "_test.go") && !slices.Contains(allowedImports, path):
			return fmt.Errorf("%s imports %s, which the suite does not test", name, path)
		}
	}
	return nil
}

func TestImports_OnlyWhatTheSuiteTests(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go file was read: %v", err)
	}
	for _, name := range files {
		src, err := os.ReadFile(name) //nolint:gosec // G304: a file of this package
		if err != nil {
			t.Fatal(err)
		}
		if err := checkImports(name, src); err != nil {
			t.Error(err)
		}
	}
	for _, tc := range []struct {
		file, path string
		ok         bool
	}{
		{"a.go", "testing", true},
		{"a.go", "crypto/rand", true},
		{"a.go", module + "store", true},
		{"a.go", module + "challenge", true},
		{"a.go", module + "keyring", true},
		{"a.go", module + "amr", true},
		{"a.go", module + "audit", false},
		{"a.go", module + "totp", false},
		{"a.go", module + "recovery", false},
		{"a.go", module + "session", false},
		{"a.go", module + "authtest", false},
		{"a.go", module + "authtest/webauthntest", false},
		{"a.go", module + "webauthn", false},
		{"a.go", "github.com/google/uuid", false},
		{"a_test.go", module + "authtest/challengetest", true},
		{"a_test.go", module + "authtest", false},
		{"a_test.go", module + "authtest/webauthntest", false},
	} {
		if err := checkImports(tc.file, "package p\nimport "+strconv.Quote(tc.path)+"\n"); (err == nil) != tc.ok {
			t.Errorf("%s that imports %s: error = %v, want allowed %v", tc.file, tc.path, err, tc.ok)
		}
	}
}
