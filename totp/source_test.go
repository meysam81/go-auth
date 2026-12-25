package totp_test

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

const constantTimeCompare = "crypto/subtle.ConstantTimeCompare"

// sourceFile is a parsed file and the constants of its package.
type sourceFile struct {
	*ast.File
	constants map[string]bool
}

// imported returns "path.Name" for a selector on a package the file imports, ""
// for any other expression.
func (f *sourceFile) imported(e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	for _, spec := range f.Imports {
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

// watched returns the name of what computes or compares a code, "" for any
// other expression.
func (f *sourceFile) watched(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok && id.Name == "hotp" {
		return "hotp"
	}
	if f.imported(e) == constantTimeCompare {
		return "ConstantTimeCompare"
	}
	return ""
}

// public reports whether comparing with e plainly tells nobody anything.
func (f *sourceFile) public(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return x.Name == "nil" || f.constants[x.Name]
	case *ast.CallExpr:
		fn, ok := x.Fun.(*ast.Ident)
		return ok && fn.Name == "len"
	default:
		return false
	}
}

// breaches lists every way in which the package could tell a code, or which
// step matched, by the time a comparison takes.
func breaches(texts map[string]string) ([]string, error) {
	var found []string
	constants := map[string]bool{}
	files := make([]*sourceFile, 0, len(texts))
	fset := token.NewFileSet()
	for name, text := range texts {
		file, err := parser.ParseFile(fset, name, text, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files = append(files, &sourceFile{file, constants})
		for _, decl := range file.Decls {
			if d, ok := decl.(*ast.GenDecl); ok && d.Tok == token.CONST {
				for _, spec := range d.Specs {
					if values, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range values.Names {
							constants[n.Name] = true
						}
					}
				}
			}
		}
	}
	matches := 0
	for _, f := range files {
		for _, decl := range f.Decls {
			d, isFunc := decl.(*ast.FuncDecl)
			if isFunc && d.Recv == nil && d.Name.Name == "match" {
				matches++
				found = append(found, f.matchBreaches(d)...)
				continue
			}
			var body ast.Node = decl
			if isFunc {
				if d.Body == nil {
					continue
				}
				body = d.Body
			}
			ast.Inspect(body, func(n ast.Node) bool {
				if e, ok := n.(ast.Expr); ok && f.watched(e) != "" {
					found = append(found, f.watched(e)+" outside match")
				}
				return true
			})
		}
	}
	if matches != 1 {
		found = append(found, fmt.Sprintf("%d functions match", matches))
	}
	return found, nil
}

// matchBreaches is breaches for the one function that may compare.
func (f *sourceFile) matchBreaches(d *ast.FuncDecl) []string {
	var found []string
	var loops []ast.Node
	total := map[string]int{}
	ast.Inspect(d.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			loops = append(loops, n)
		case *ast.BinaryExpr:
			if (x.Op == token.EQL || x.Op == token.NEQ) && !f.public(x.X) && !f.public(x.Y) {
				found = append(found, "plain "+x.Op.String())
			}
		case *ast.SwitchStmt:
			if x.Tag != nil && !f.public(x.Tag) && !f.publicCases(x) {
				found = append(found, "plain switch")
			}
		case *ast.CallExpr:
			total[f.watched(x.Fun)]++
			name := f.imported(x.Fun)
			if pkg, _, _ := strings.Cut(name, "."); slices.Contains([]string{"bytes", "reflect", "slices", "strings"}, pkg) {
				found = append(found, name)
			}
		}
		return true
	})
	if len(loops) != 1 {
		return append(found, fmt.Sprintf("%d loops", len(loops)))
	}
	inEveryPass, inLoop := map[string]int{}, map[string]int{}
	body, problems := f.loop(loops[0])
	found = append(found, problems...)
	f.calls(body, false, func(name string, conditional bool) {
		inLoop[name]++
		if !conditional {
			inEveryPass[name]++
		}
	})
	for _, name := range []string{"hotp", "ConstantTimeCompare"} {
		switch {
		case inLoop[name] != total[name]:
			found = append(found, name+" outside the loop")
		case inLoop[name] != 1:
			found = append(found, fmt.Sprintf("%d calls of %s", inLoop[name], name))
		case inEveryPass[name] != 1:
			found = append(found, name+" not in every pass")
		}
	}
	return found
}

func (f *sourceFile) publicCases(s *ast.SwitchStmt) bool {
	for _, clause := range s.Body.List {
		if c, ok := clause.(*ast.CaseClause); ok && slices.ContainsFunc(c.List, func(e ast.Expr) bool { return !f.public(e) }) {
			return false
		}
	}
	return true
}

// loop returns the body of the loop and what could end it, or a pass of it,
// early.
func (f *sourceFile) loop(loop ast.Node) (*ast.BlockStmt, []string) {
	var found []string
	var body *ast.BlockStmt
	variables := map[string]bool{}
	assigned := func(exprs ...ast.Expr) {
		for _, e := range exprs {
			if id, ok := e.(*ast.Ident); ok {
				variables[id.Name] = true
			}
		}
	}
	switch l := loop.(type) {
	case *ast.RangeStmt:
		body = l.Body
		assigned(l.Key, l.Value)
	case *ast.ForStmt:
		body = l.Body
		if init, ok := l.Init.(*ast.AssignStmt); ok {
			assigned(init.Lhs...)
		}
		if l.Cond != nil && !orderedComparison(l.Cond) {
			found = append(found, "loop condition")
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			found = append(found, "return in the loop")
		case *ast.BranchStmt:
			found = append(found, x.Tok.String()+" in the loop")
		case *ast.AssignStmt:
			for _, e := range x.Lhs {
				if id, ok := e.(*ast.Ident); ok && variables[id.Name] {
					found = append(found, "loop variable assigned")
				}
			}
		case *ast.IncDecStmt:
			if id, ok := x.X.(*ast.Ident); ok && variables[id.Name] {
				found = append(found, "loop variable assigned")
			}
		}
		return true
	})
	return body, found
}

// orderedComparison reports whether e is one of <, <=, > and >= over operands
// that hold no condition.
func orderedComparison(e ast.Expr) bool {
	b, ok := e.(*ast.BinaryExpr)
	if !ok || !slices.Contains([]token.Token{token.LSS, token.LEQ, token.GTR, token.GEQ}, b.Op) {
		return false
	}
	simple := true
	for _, side := range []ast.Expr{b.X, b.Y} {
		ast.Inspect(side, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				simple = simple && slices.Contains([]token.Token{token.ADD, token.SUB}, x.Op)
			case *ast.UnaryExpr, *ast.CallExpr, *ast.FuncLit:
				simple = false
			}
			return simple
		})
	}
	return simple
}

// calls reports each watched call below n, and whether a pass can leave it out.
func (f *sourceFile) calls(n ast.Node, conditional bool, report func(name string, conditional bool)) {
	ast.Inspect(n, func(child ast.Node) bool {
		if child == nil {
			return false
		}
		below := func(always []ast.Node, sometimes ...ast.Node) bool {
			for _, c := range always {
				f.calls(c, conditional, report)
			}
			for _, c := range sometimes {
				f.calls(c, true, report)
			}
			return false
		}
		switch x := child.(type) {
		case *ast.CallExpr:
			if name := f.watched(x.Fun); name != "" {
				report(name, conditional)
			}
		case *ast.IfStmt:
			if !conditional {
				always := []ast.Node{x.Cond}
				if x.Init != nil {
					always = append(always, x.Init)
				}
				sometimes := []ast.Node{x.Body}
				if x.Else != nil {
					sometimes = append(sometimes, x.Else)
				}
				return below(always, sometimes...)
			}
		case *ast.BinaryExpr:
			if !conditional && (x.Op == token.LAND || x.Op == token.LOR) {
				return below([]ast.Node{x.X}, x.Y)
			}
		case *ast.CaseClause, *ast.CommClause, *ast.FuncLit:
			if !conditional {
				return below(nil, x)
			}
		}
		return true
	})
}

// Attack: learn a code, or which step matched, from the time the comparison
// takes (CWE-208). No test sees that time reliably, so this one reads the
// source.
func TestSource_CandidatesComparedInConstantTime(t *testing.T) {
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
	found, err := breaches(texts)
	if err != nil {
		t.Fatal(err)
	}
	if found != nil {
		t.Errorf("not constant time: %v", found)
	}

	t.Run("control", func(t *testing.T) {
		t.Parallel()
		const (
			frame = `package p
import (%s)
const digits = 6
func hotp(secret []byte, counter uint64, digits int) string { return "" }
func match(secret []byte, code string, now uint64) (step uint64, ok bool) {
%s
return step, ok
}
%s`
			compare = `subtle.ConstantTimeCompare([]byte(hotp(secret, s, digits)), []byte(code)) == 1`
			hit     = `if ` + compare + ` { step, ok = s, true }`
			rising  = `for s := now - 1; s <= now+1; s++ { %s }`
		)
		loop := func(body string) string { return fmt.Sprintf(rising, body) }
		subtle := `"crypto/subtle"`
		for _, c := range []struct{ name, imports, body, more, want string }{
			{name: "rising", body: loop(hit)},
			{name: "falling", body: `for s := now + 1; s >= now-1; s-- { ` + hit + ` }`},
			{name: "range", body: `for i := range 3 { s := now + uint64(i); ` + hit + ` }`},
			{name: "a guard before it", body: `if len(code) != digits { return 0, false }; ` + loop(hit)},
			{name: "a public switch", body: `switch digits { case 6: }; ` + loop(hit)},
			{name: "no comparison", body: loop(`if hotp(secret, s, digits) != "" { step, ok = s, true }`), want: "0 calls of ConstantTimeCompare"},
			{name: "==", body: loop(`if hotp(secret, s, digits) == code { step, ok = s, true }`), want: "plain ==|0 calls of ConstantTimeCompare"},
			{name: "== beside a correct one", body: loop(`c := hotp(secret, s, digits); if c == code || subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 { step, ok = s, true }`), want: "plain ==|ConstantTimeCompare not in every pass"},
			{name: "== after a correct one", body: loop(`c := hotp(secret, s, digits); if subtle.ConstantTimeCompare([]byte(c), []byte(code)) == 1 { step, ok = s, true }; ok = ok || c == code`), want: "plain =="},
			{name: "a byte loop", body: loop(`c := hotp(secret, s, digits); for i := range c { if c[i] != code[i] { ok = false } }; ` + strings.Replace(hit, "hotp(secret, s, digits)", "c", 1)), want: "plain !=|2 loops"},
			{name: "!= over bytes", body: loop(`c := hotp(secret, s, digits); if c[0] != code[0] { ok = false }; ` + strings.Replace(hit, "hotp(secret, s, digits)", "c", 1)), want: "plain !="},
			{name: "switch", body: loop(`switch code { case hotp(secret, s, digits): step, ok = s, true }`), want: "plain switch|hotp not in every pass|0 calls of ConstantTimeCompare"},
			{name: "bytes.Equal", imports: `; "bytes"`, body: loop(`if bytes.Equal([]byte(hotp(secret, s, digits)), []byte(code)) { step, ok = s, true }`), want: "bytes.Equal|0 calls of ConstantTimeCompare"},
			{name: "strings under an alias", imports: `; x "strings"`, body: loop(`if x.Compare(hotp(secret, s, digits), code) == 0 { step, ok = s, true }`), want: "strings.Compare|0 calls of ConstantTimeCompare"},
			{name: "return on a match", body: loop(`if ` + compare + ` { return s, true }`), want: "return in the loop"},
			{name: "break on a match", body: loop(`if ` + compare + ` { step, ok = s, true; break }`), want: "break in the loop"},
			{name: "goto on a match", body: loop(`if `+compare+` { step, ok = s, true; goto end }`) + "\nend:", want: "goto in the loop"},
			{name: "continue before the comparison", body: loop(`if ok { continue }; ` + hit), want: "continue in the loop"},
			{name: "a comparison on the right of ||", body: loop(`ok = ok || ` + compare), want: "hotp not in every pass|ConstantTimeCompare not in every pass"},
			{name: "a comparison on the right of &&", body: loop(`ok = !ok && ` + compare), want: "hotp not in every pass|ConstantTimeCompare not in every pass"},
			{name: "a comparison in a branch", body: loop(`if !ok { ` + hit + ` }`), want: "hotp not in every pass|ConstantTimeCompare not in every pass"},
			{name: "a comparison in an else", body: loop(`if ok { step++ } else { ` + hit + ` }`), want: "hotp not in every pass|ConstantTimeCompare not in every pass"},
			{name: "a comparison in a case", body: loop(`switch { case !ok: ` + hit + ` }`), want: "hotp not in every pass|ConstantTimeCompare not in every pass"},
			{name: "a comparison in a closure", body: loop(`f := func() bool { return ` + strings.Replace(compare, "hotp(secret, s, digits)", "c", 1) + ` }; c := hotp(secret, s, digits); if c != "" { ok = f() }`), want: "return in the loop|ConstantTimeCompare not in every pass"},
			{name: "a condition that stops", body: `for s := now - 1; s <= now+1 && !ok; s++ { ` + hit + ` }`, want: "loop condition"},
			{name: "a condition that is a flag", body: `for s := now - 1; !ok; s++ { ` + hit + ` }`, want: "loop condition"},
			{name: "a condition that calls", body: `for s := now - 1; s <= end(ok); s++ { ` + hit + ` }`, more: `func end(bool) uint64 { return 0 }`, want: "loop condition"},
			{name: "the variable set to its end", body: loop(`if ` + compare + ` { step, ok = s, true; s = now + 1 }`), want: "loop variable assigned"},
			{name: "the variable moved on", body: loop(`if ` + compare + ` { step, ok = s, true; s++ }`), want: "loop variable assigned"},
			{name: "the last candidate after the loop", body: loop(hit) + `; s := now + 1; ` + hit, want: "hotp outside the loop|ConstantTimeCompare outside the loop"},
			{name: "two loops", body: loop(hit) + "; " + loop(`step = s`), want: "2 loops"},
			{name: "two comparisons in a pass", body: loop(hit + "; " + hit), want: "2 calls of hotp|2 calls of ConstantTimeCompare"},
			{name: "a second function", body: loop(hit), more: `func same(secret []byte, code string) bool { return hotp(secret, 1, digits) == code }`, want: "hotp outside match"},
			{name: "a second constant-time function", body: loop(hit), more: `func same(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }`, want: "ConstantTimeCompare outside match"},
			{name: "a function under another name", body: loop(hit), more: `var other = hotp`, want: "hotp outside match"},
			{name: "a method named match", body: loop(hit), more: `type m struct{}; func (m) match(secret []byte) string { return hotp(secret, 1, digits) }`, want: "hotp outside match"},
		} {
			got, err := breaches(map[string]string{"p.go": fmt.Sprintf(frame, subtle+c.imports, c.body, c.more)})
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if joined := strings.Join(got, "|"); joined != c.want {
				t.Errorf("%s: found %q, want %q", c.name, joined, c.want)
			}
		}
		if got, err := breaches(map[string]string{"p.go": "package p"}); err != nil || len(got) != 1 || got[0] != "0 functions match" {
			t.Errorf("a package without match: found %q, %v", got, err)
		}
	})
}
