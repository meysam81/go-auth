package redisstore

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The client is a dependency of this module and never of the library: whoever
// imports the library alone compiles, downloads and audits none.
func TestModule_LibraryHasNoRedisClient(t *testing.T) {
	t.Parallel()
	for _, file := range []string{"../go.mod", "../go.sum"} {
		b, err := os.ReadFile(file) //nolint:gosec // G304: two fixed names
		if errors.Is(err, fs.ErrNotExist) && os.Getenv("CI") != "true" {
			return // the module alone, as in a consumer's module cache: no library beside it
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(b)), "redis") {
			t.Errorf("%s names a Redis client", file)
		}
	}
}

func TestModule_ImportsAreTheStatedOnes(t *testing.T) {
	t.Parallel()
	const library = "github.com/meysam81/go-auth/v2/"
	want := []string{library + "amr", library + "attempt", library + "keyring", library + "session", library + "store", "github.com/redis/go-redis/v9"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range parsed.Imports {
			path, err := strconv.Unquote(i.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(path, ".") {
				got = append(got, path)
			}
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("the package imports %v outside the standard library, want %v", got, want)
	}
}
