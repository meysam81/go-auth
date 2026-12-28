package oidcrptest

import (
	"fmt"
	"go/parser"
	gotoken "go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/meysam81/go-auth/v2/"

// allowedImports are what the mock may import beside the standard library.
var allowedImports = []string{module + "oidcrp", module + "httpx", module + "keyring", "github.com/go-jose/go-jose/v4"}

// checkImports returns why a file of this package may not import what it does.
// A consumer that attacks its callback compiles only what the mock needs.
func checkImports(name string, src any) error {
	f, err := parser.ParseFile(gotoken.NewFileSet(), name, src, parser.ImportsOnly)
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
		case path == suite+"/oidcrptest" && strings.HasSuffix(name, "_test.go"), !strings.Contains(first, "."):
		case path == suite+"/flowtest" && strings.HasSuffix(name, "_test.go"): // the example runs a flow
		case path == suite || strings.HasPrefix(path, suite+"/"):
			return fmt.Errorf("%s imports %s: no suite imports another", name, path)
		case !strings.HasSuffix(name, "_test.go") && !slices.Contains(allowedImports, path):
			return fmt.Errorf("%s imports %s, which the mock does not need", name, path)
		}
	}
	return nil
}

func TestImports_OnlyWhatTheMockNeeds(t *testing.T) {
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
		{"a.go", module + "oidcrp", true},
		{"a.go", module + "httpx", true},
		{"a.go", module + "keyring", true},
		{"a.go", module + "store", false},
		{"a.go", module + "authtest", false},
		{"a.go", module + "authtest/flowtest", false},
		{"a.go", module + "webauthn", false},
		{"a.go", "github.com/google/uuid", false},
		{"a_test.go", module + "authtest/oidcrptest", true},
		{"a_test.go", module + "authtest", false},
		{"a_test.go", module + "authtest/flowtest", true},
		{"a_test.go", module + "authtest/tokentest", false},
	} {
		if err := checkImports(tc.file, "package p\nimport "+strconv.Quote(tc.path)+"\n"); (err == nil) != tc.ok {
			t.Errorf("%s that imports %s: error = %v, want allowed %v", tc.file, tc.path, err, tc.ok)
		}
	}
}
