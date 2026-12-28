package verdicts_test

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

// A sentinel is what errors.New made it, whatever its name: an exported variable that
// does not start with Err is one too, and no linter here holds the prefix.
func TestModule_EveryExportedErrorValueIsRegistered(t *testing.T) {
	t.Parallel()
	for _, f := range sources(t) {
		if f.test || strings.HasPrefix(f.dir, "internal") || strings.HasPrefix(f.dir, "examples") {
			continue
		}
		for _, decl := range f.file.Decls {
			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.VAR {
				continue
			}
			for _, spec := range group.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range v.Names {
					if !name.IsExported() || i >= len(v.Values) || f.dir+"."+name.Name == notFound {
						continue
					}
					_, plain := calls(v.Values[i], "errors", "New")
					_, formatted := calls(v.Values[i], "fmt", "Errorf")
					if plain || formatted {
						t.Errorf("%s.%s is an error value that verdicts.Register did not declare", f.dir, name.Name)
					}
				}
			}
		}
	}
}
