package proof

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The limits a function in production code stays within. CONTRIBUTING.md
// states them; this test keeps them true. A function over a limit is
// doing more than one job: split it into steps that are each named for
// what they do.
const (
	maxComplexity = 15 // decision points, plus one
	maxNesting    = 3  // an if inside a for inside an if is three
	maxLines      = 80
)

// Claim: no function in production code is over a limit.
func TestEveryFunctionIsSmallEnoughToReadAtOnce(t *testing.T) {
	var over []string
	seen := 0
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !productionGo(path) {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				seen++
				m := measure(fn.Body)
				lines := fset.Position(fn.End()).Line - fset.Position(fn.Pos()).Line + 1
				if m.complexity > maxComplexity || m.nesting > maxNesting || lines > maxLines {
					over = append(over, fmt.Sprintf("%s:%d %s: complexity %d, nesting %d, %d lines",
						strings.TrimPrefix(path, "../../"), fset.Position(fn.Pos()).Line, fn.Name.Name, m.complexity, m.nesting, lines))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Fatalf("only %d functions were found; the test would prove nothing", seen)
	}
	sort.Strings(over)
	for _, line := range over {
		t.Error(line)
	}
	if len(over) > 0 {
		t.Errorf("the limits are complexity %d, nesting %d and %d lines", maxComplexity, maxNesting, maxLines)
	}
}

// productionGo reports whether a file is Go code that ships: not a test,
// and not a package of stand-ins for tests.
func productionGo(path string) bool {
	if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(path)), "/") {
		if part == "testdata" || part == "proof" || strings.HasSuffix(part, "test") {
			return false
		}
	}
	return true
}

type measured struct{ complexity, nesting int }

// measure counts a function body's decision points and its deepest
// nesting. A function literal counts as part of the function it is in, so
// moving code into a closure does not make a function simpler.
func measure(body *ast.BlockStmt) measured {
	m := measured{complexity: 1}
	var walk func(n ast.Node, depth int)
	walk = func(n ast.Node, depth int) {
		ast.Inspect(n, func(c ast.Node) bool {
			if c == n {
				return true
			}
			switch x := c.(type) {
			case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
				m.complexity++
				m.nesting = max(m.nesting, depth+1)
				walk(c, depth+1)
				return false
			case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
				// Each case counts below; the switch itself does not.
				m.nesting = max(m.nesting, depth+1)
				walk(c, depth+1)
				return false
			case *ast.CaseClause:
				if x.List != nil {
					m.complexity++
				}
			case *ast.CommClause:
				if x.Comm != nil {
					m.complexity++
				}
			case *ast.BinaryExpr:
				if x.Op == token.LAND || x.Op == token.LOR {
					m.complexity++
				}
			}
			return true
		})
	}
	walk(body, 0)
	return m
}
