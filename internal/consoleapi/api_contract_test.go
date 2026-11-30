package consoleapi_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/consoleapi"
)

// TestHandlerLayerHasNoDomainImports is the structural half of "no business
// logic in the handler layer" (item J3). The API may import the read model and
// the standard library and nothing else: no state, no engagement, no evidence,
// no guard, no store. If a handler needs one of those, the projection it wants
// belongs in internal/readmodel where both transports can share it.
func TestHandlerLayerHasNoDomainImports(t *testing.T) {
	allowed := map[string]bool{
		"github.com/dukotah/tyto/internal/readmodel": true,
	}

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if allowed[path] {
				continue
			}
			if !strings.Contains(strings.SplitN(path, "/", 2)[0], ".") {
				continue // stdlib
			}
			t.Errorf("%s imports %s: the handler layer is stdlib + internal/readmodel only", name, path)
		}
	}
	if checked == 0 {
		t.Fatal("no non-test source files found to check")
	}
}

// TestNoHandlerComputesDerivedState keeps the handlers mechanical: a handler
// body may call the Source and a writer, but must not range/loop over data or
// sort it — that is read-model work and would be a second, divergent copy of it.
func TestNoHandlerComputesDerivedState(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "consoleapi.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Only the handler closures registered on the mux inside New are checked.
	var newFn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "New" {
			newFn = fd
		}
	}
	if newFn == nil {
		t.Fatal("func New not found")
	}
	ast.Inspect(newFn, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.RangeStmt, *ast.ForStmt:
			t.Errorf("handler at %s loops over data; move the computation into internal/readmodel", fset.Position(n.Pos()))
		}
		return true
	})
}

// TestDocsMatchRouteTable makes docs/API-V1.md non-optional: the route table in
// the doc is generated from Routes(), so a new endpoint without documentation
// fails the build. "Every console view maps to a documented endpoint" is the
// item's done-when, and this is the check behind it.
func TestDocsMatchRouteTable(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "API-V1.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	doc := string(raw)
	if !strings.Contains(doc, consoleapi.RouteTable()) {
		t.Errorf("docs/API-V1.md does not contain the current route table; regenerate it:\n%s", consoleapi.RouteTable())
	}
	for _, rt := range consoleapi.Routes() {
		if !strings.Contains(doc, "`"+rt.Path+"`") {
			t.Errorf("docs/API-V1.md does not document %s", rt.Path)
		}
	}
}
