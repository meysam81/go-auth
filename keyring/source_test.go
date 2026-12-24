package keyring_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// source is the parsed non-test code of a package.
type source struct {
	files     []*ast.File
	constants map[string]bool
	functions map[string][]*ast.FuncDecl // by name; methods under their bare name too
	fileOf    map[*ast.FuncDecl]*ast.File
}

func parseSource(texts map[string]string) (*source, error) {
	s := &source{constants: map[string]bool{}, functions: map[string][]*ast.FuncDecl{}, fileOf: map[*ast.FuncDecl]*ast.File{}}
	fset := token.NewFileSet()
	for name, text := range texts {
		file, err := parser.ParseFile(fset, name, text, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, file)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				s.fileOf[d] = file
				s.functions[d.Name.Name] = append(s.functions[d.Name.Name], d)
				if d.Recv != nil {
					full := receiver(d) + "." + d.Name.Name
					s.functions[full] = append(s.functions[full], d)
				}
			case *ast.GenDecl:
				if d.Tok != token.CONST {
					continue
				}
				for _, spec := range d.Specs {
					if values, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range values.Names {
							s.constants[n.Name] = true
						}
					}
				}
			}
		}
	}
	return s, nil
}

func receiver(d *ast.FuncDecl) string {
	typ := d.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if name, ok := typ.(*ast.Ident); ok {
		return name.Name
	}
	return ""
}

// imported returns "path.Name" for a selector on a package file imports, "" for
// any other expression.
func imported(file *ast.File, e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	for _, spec := range file.Imports {
		full, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return ""
		}
		name := path.Base(full)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if x.Name == name {
			return full + "." + sel.Sel.Name
		}
	}
	return ""
}

// reaches reports whether d calls hmac.Equal, directly or through functions and
// methods of the package.
func (s *source) reaches(d *ast.FuncDecl, visited map[*ast.FuncDecl]bool) bool {
	if visited[d] {
		return false
	}
	visited[d] = true
	found := false
	ast.Inspect(d, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || found {
			return !found
		}
		target := imported(s.fileOf[d], call.Fun)
		if target != "" {
			found = target == "crypto/hmac.Equal"
			return !found
		}
		var next []*ast.FuncDecl
		switch f := call.Fun.(type) {
		case *ast.Ident:
			next = s.functions[f.Name]
		case *ast.SelectorExpr:
			next = s.functions[f.Sel.Name]
		}
		found = slices.ContainsFunc(next, func(f *ast.FuncDecl) bool { return s.reaches(f, visited) })
		return !found
	})
	return found
}

// public reports whether comparing with e plainly tells nobody anything: a
// constant, a length or a key id.
func (s *source) public(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return x.Name == "nil" || s.constants[x.Name]
	case *ast.SelectorExpr:
		return x.Sel.Name == "id" || x.Sel.Name == "ID"
	case *ast.CallExpr:
		f, ok := x.Fun.(*ast.Ident)
		return ok && f.Name == "len"
	default:
		return false
	}
}

// timingLeaks lists every place where the code could compare a tag or a secret
// in a time that depends on its content.
func (s *source) timingLeaks() []string {
	var leaks []string
	for _, name := range []string{"Digest.Equal", "Ring.Verify", "Ring.VerifyTag"} {
		methods := s.functions[name]
		if len(methods) != 1 || !s.reaches(methods[0], map[*ast.FuncDecl]bool{}) {
			leaks = append(leaks, name+" never calls hmac.Equal")
		}
	}
	variableTime := []string{
		"slices.Equal", "slices.EqualFunc", "slices.Compare", "slices.CompareFunc",
		"strings.Compare", "strings.EqualFold", "cmp.Compare",
		"slices.Contains", "slices.Index", "slices.BinarySearch",
		"strings.Contains", "strings.HasPrefix", "strings.HasSuffix", "strings.Index",
	}
	for _, file := range s.files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ImportSpec:
				if x.Path.Value == `"bytes"` || x.Path.Value == `"reflect"` {
					leaks = append(leaks, "import "+x.Path.Value)
				}
			case *ast.SelectorExpr:
				if name := imported(file, x); slices.Contains(variableTime, name) {
					leaks = append(leaks, name)
				}
			case *ast.BinaryExpr:
				if (x.Op == token.EQL || x.Op == token.NEQ) && !s.public(x.X) && !s.public(x.Y) {
					leaks = append(leaks, "plain "+x.Op.String())
				}
			case *ast.SwitchStmt:
				if x.Tag != nil && !s.public(x.Tag) {
					for _, clause := range x.Body.List {
						if c, ok := clause.(*ast.CaseClause); ok && !slices.ContainsFunc(c.List, s.public) && c.List != nil {
							leaks = append(leaks, "plain switch")
						}
					}
				}
			}
			return true
		})
	}
	return leaks
}

// Attack: learn a tag byte by byte from the time its comparison takes
// (CWE-208). No test can see that time reliably, so this one reads the source.
func TestSource_TagsComparedInConstantTime(t *testing.T) {
	t.Parallel()

	dir := os.DirFS(".")
	names, err := fs.Glob(dir, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		text, readErr := fs.ReadFile(dir, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		texts[name] = string(text)
	}
	if len(texts) == 0 {
		t.Fatal("no source file found")
	}
	s, err := parseSource(texts)
	if err != nil {
		t.Fatal(err)
	}
	if leaks := s.timingLeaks(); leaks != nil {
		t.Errorf("not constant time: %v", leaks)
	}

	t.Run("control", func(t *testing.T) {
		t.Parallel()
		const (
			correct = "return len(d) == 32 && hmac.Equal(d, o)"
			frame   = `package p
import (%s)
const size = 32
type Digest []byte
type Ring struct{ id string }
func (d Digest) Equal(o Digest) bool { %s }
func (r *Ring) Verify(id string, d Digest) bool { return r.VerifyTag(id, d) }
func (r *Ring) VerifyTag(id string, tag []byte) bool { return r.id == id && same(tag, tag) }
func same(a, b []byte) bool { return len(a) == size && a != nil && hmac.Equal(a, b) }
`
		)
		for _, c := range []struct{ name, imports, body, want string }{
			{"correct", `"crypto/hmac"`, correct, ""},
			{"no comparison", `"crypto/hmac"`, "return true", "Digest.Equal never calls hmac.Equal"},
			{"bytes.Equal", `"crypto/hmac"; "bytes"`, "return bytes.Equal(d, o)", `Digest.Equal never calls hmac.Equal|import "bytes"`},
			{"reflect", `"crypto/hmac"; "reflect"`, "return reflect.DeepEqual(d, o)", `Digest.Equal never calls hmac.Equal|import "reflect"`},
			{"slices.Equal", `"crypto/hmac"; "slices"`, "return slices.Equal(d, o)", "Digest.Equal never calls hmac.Equal|slices.Equal"},
			{"strings", `"crypto/hmac"; s "strings"`, "return s.Compare(string(d), string(o)) == 0", "Digest.Equal never calls hmac.Equal|strings.Compare"},
			{"string conversion", `"crypto/hmac"`, "return string(d) == string(o)", "Digest.Equal never calls hmac.Equal|plain =="},
			{"array conversion", `"crypto/hmac"`, "return [32]byte(d) == [32]byte(o)", "Digest.Equal never calls hmac.Equal|plain =="},
			{"byte loop", `"crypto/hmac"`, "for i := range d { if d[i] != o[i] { return false } }; return true", "Digest.Equal never calls hmac.Equal|plain !="},
			{"switch", `"crypto/hmac"`, "switch string(d) { case string(o): return true; default: return false }", "Digest.Equal never calls hmac.Equal|plain switch"},
			{"prefix", `"crypto/hmac"; "strings"`, "return strings.HasPrefix(string(d), string(o)) && hmac.Equal(d, o)", "strings.HasPrefix"},
			{"a variable named like an id", `"crypto/hmac"`, "if id := string(d); id == string(o) { return true }; return hmac.Equal(d, o)", "plain =="},
			{"beside a correct one", `"crypto/hmac"`, "return string(d) == string(o) || hmac.Equal(d, o)", "plain =="},
		} {
			s, err := parseSource(map[string]string{"p.go": fmt.Sprintf(frame, c.imports, c.body)})
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if got := strings.Join(s.timingLeaks(), "|"); got != c.want {
				t.Errorf("%s: found %q, want %q", c.name, got, c.want)
			}
		}
	})
}
