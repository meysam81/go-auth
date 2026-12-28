package verdicts_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "github.com/meysam81/go-auth/v2/attempt"
	_ "github.com/meysam81/go-auth/v2/audit"
	_ "github.com/meysam81/go-auth/v2/httpx"
	_ "github.com/meysam81/go-auth/v2/hydra"
	"github.com/meysam81/go-auth/v2/internal/verdicts"
	_ "github.com/meysam81/go-auth/v2/jwtx"
	_ "github.com/meysam81/go-auth/v2/oauthrs"
	_ "github.com/meysam81/go-auth/v2/recovery"
	_ "github.com/meysam81/go-auth/v2/token"
	_ "github.com/meysam81/go-auth/v2/totp"
)

// These tests read the source of the module, so that a new sentinel, a new package and
// a new place that judges a store's error are held to the rule without an edit here.

const (
	module   = "github.com/meysam81/go-auth/v2"
	itself   = module + "/internal/verdicts"
	notFound = "store.ErrNotFound"
)

// judging are the packages that call a store, a list, a callback, a reader or an HTTP
// client of the application and answer for it.
var judging = []string{"attempt", "challenge", "hash", "httpx", "hydra", "oauthrs", "oidcrp", "recovery", "session", "token", "totp", "webauthn"}

// The module redisstore is built on this package, session and attempt, and "go mod tidy"
// there reads what their tests import too. An import of webauthn or of oidcrp would put
// go-webauthn or go-oidc into the checksums of that module, so their tests leave both out.
// The sentinels of both are put into the errors of their stores by a test of webauthn,
// which links every package.
var notLinked = []string{"oidcrp", "webauthn"}

var underRedisstore = []string{"attempt", "session"}

type source struct {
	dir  string // from the root of the module
	name string
	test bool
	file *ast.File
}

// sources parses every Go file of the root module.
func sources(t *testing.T) []source {
	t.Helper()
	root := filepath.Join("..", "..")
	var out []source
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if d.IsDir() {
			_, nested := os.Stat(filepath.Join(name, "go.mod"))
			if rel != "." && (nested == nil || strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		out = append(out, source{filepath.ToSlash(filepath.Dir(rel)), d.Name(), strings.HasSuffix(name, "_test.go"), file})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 100 {
		t.Fatalf("%d files of the module were found", len(out))
	}
	return out
}

// calls reports whether e calls function name of package pkg.
func calls(e ast.Expr, pkg, name string) (*ast.CallExpr, bool) {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return nil, false
	}
	return call, selects(call.Fun, pkg, name)
}

func selects(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != name {
		return false
	}
	of, ok := s.X.(*ast.Ident)
	return ok && of.Name == pkg
}

// sentinels returns every exported package-level Err variable outside internal and
// examples, as "package.Name", and whether Register is what initializes it.
func sentinels(files []source) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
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
					if !strings.HasPrefix(name.Name, "Err") {
						continue
					}
					registered := false
					if i < len(v.Values) {
						_, registered = calls(v.Values[i], "verdicts", "Register")
					}
					out[f.dir+"."+name.Name] = registered
				}
			}
		}
	}
	return out
}

func TestModule_EverySentinelIsRegistered(t *testing.T) {
	t.Parallel()
	found := sentinels(sources(t))
	if registered, ok := found[notFound]; !ok || registered {
		t.Errorf("%s: declared %v, registered %v; it is the answer of a store and no verdict", notFound, ok, registered)
	}
	delete(found, notFound)
	linked, elsewhere := 0, map[string]int{}
	for name, registered := range found {
		if !registered {
			t.Errorf("%s is not declared through verdicts.Register: a store's error that carries it reads as an answer", name)
		}
		if dir, _, _ := strings.Cut(name, "."); slices.Contains(notLinked, dir) {
			elsewhere[dir]++
		} else {
			linked++
		}
	}
	if got := len(verdicts.All()); got != linked || got == 0 || len(elsewhere) != len(notLinked) {
		t.Errorf("%d sentinels are registered, the source declares %d, and %v in %v, which are not linked here", got, linked, elsewhere, notLinked)
	}
}

func TestModule_RegistersOnlyAtPackageLevel(t *testing.T) {
	t.Parallel()
	for _, f := range sources(t) {
		atPackageLevel := map[ast.Node]bool{}
		for _, decl := range f.file.Decls {
			if group, ok := decl.(*ast.GenDecl); ok && group.Tok == token.VAR {
				for _, spec := range group.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, value := range v.Values {
							if call, ok := calls(value, "verdicts", "Register"); ok {
								atPackageLevel[call.Fun] = true
							}
						}
					}
				}
			}
		}
		ast.Inspect(f.file, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			if selects(e, "verdicts", "Register") && (f.test || !atPackageLevel[e]) {
				t.Errorf("%s/%s uses verdicts.Register outside the initializer of a package-level variable: the list is read without a lock", f.dir, f.name)
			}
			if selects(e, "verdicts", "All") && !f.test {
				t.Errorf("%s/%s uses verdicts.All: it is for tests", f.dir, f.name)
			}
			return true
		})
	}
}

// A store's error is asked for an answer through Is and wrapped through Outage. What
// asks errors.Is instead takes an outage for an answer.
func TestModule_StoreErrorsAreJudgedByTheHelper(t *testing.T) {
	t.Parallel()
	files := sources(t)
	known := sentinels(files)
	helped := map[string]bool{}
	for _, f := range files {
		if f.test || !slices.Contains(judging, f.dir) {
			continue
		}
		for _, decl := range f.file.Decls {
			// It judges the cause of a refusal of its own, which no store answers.
			if fn, ok := decl.(*ast.FuncDecl); ok && f.dir == "webauthn" && fn.Name.Name == "fail" {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				if _, wraps := calls(e, "verdicts", "Outage"); wraps {
					helped[f.dir] = true
				}
				call, ok := calls(e, "errors", "Is")
				if !ok || len(call.Args) != 2 {
					return true
				}
				name := ""
				switch target := call.Args[1].(type) {
				case *ast.Ident:
					name = f.dir + "." + target.Name
				case *ast.SelectorExpr:
					if of, ok := target.X.(*ast.Ident); ok {
						name = of.Name + "." + target.Sel.Name
					}
				default:
				}
				_, answer := known[name]
				if answer || name == f.dir+".sentinel" { // the variable of a list
					t.Errorf("%s/%s asks errors.Is for %s, want verdicts.Is or verdicts.Outage", f.dir, f.name, name)
				}
				return true
			})
		}
	}
	for _, dir := range judging {
		if !helped[dir] {
			t.Errorf("%s wraps no store's error through verdicts.Outage", dir)
		}
	}
}

// Each table of injected sentinels is made from the list, and the list holds what the
// test binary links. A package that registers one and is not linked would be left out.
// Those that are left out on purpose must be: see notLinked.
func TestModule_TablesLinkEverySentinelPackage(t *testing.T) {
	t.Parallel()
	files := sources(t)
	registering := map[string]bool{}
	for name, registered := range sentinels(files) {
		if registered {
			registering[module+"/"+strings.TrimSuffix(name, path.Ext(name))] = true
		}
	}
	tables := map[string]bool{}
	for _, f := range files {
		if f.name != "sentinel_table_test.go" {
			continue
		}
		tables[f.dir] = true
		linked := map[string]bool{}
		for _, spec := range f.file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			linked[name] = true
		}
		for want := range registering {
			leavesOut := slices.Contains(notLinked, strings.TrimPrefix(want, module+"/")) && slices.Contains(underRedisstore, f.dir)
			if linked[want] == leavesOut {
				t.Errorf("%s/%s imports %s, which declares a sentinel: %v, want %v", f.dir, f.name, want, linked[want], !leavesOut)
			}
		}
	}
	if got := slices.Sorted(maps.Keys(tables)); !slices.Equal(got, judging) {
		t.Errorf("the tables are in %v, want one in each of %v", got, judging)
	}
	// Whatever imports the list either registers in it or asks it.
	for _, f := range files {
		if f.test || registering[module+"/"+f.dir] {
			continue
		}
		for _, spec := range f.file.Imports {
			if spec.Path.Value == strconv.Quote(itself) {
				t.Errorf("%s/%s imports %s and declares no sentinel", f.dir, f.name, itself)
			}
		}
	}
}
