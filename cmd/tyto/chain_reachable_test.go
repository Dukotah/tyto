package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/mcpsrv"
)

// THE DEFECT THIS TEST EXISTS FOR
// ===============================
// arsenal_reachable_test.go next door catches an ADAPTER that nothing
// dispatches. This one catches the same defect one level up, at the SUBSYSTEM —
// and it is worse there, because a subsystem is bigger and looks healthier.
//
// internal/chain was a complete, tested stage engine: declared preconditions, a
// guard verdict per stage, proof regexps, carry rules, capability grants, depth
// computation, persistence, markdown rendering, replay. Its tests were green.
// Its executor had NO caller outside those tests: no CLI subcommand, no MCP
// tool, nothing. So the whole thing found nothing, proved nothing and moved no
// number for as long as it existed, and not one test went red — because every
// test of a subsystem is its own caller, which is exactly the thing that cannot
// be used as evidence that the subsystem is reachable.
//
// WHAT IT CHECKS, AND WHY IN THIS SHAPE
//
// An execution entry point is taken to be an exported method that accepts a
// context.Context: in this codebase that is what "this does work, possibly slow,
// possibly cancellable" is spelled as. The list is derived by parsing the
// package, never written down here — a hardcoded list of entry points is a list
// that goes stale the moment someone adds the next one, and a hardcoded COUNT in
// a totality test is not a totality test at all.
//
// A production caller must both IMPORT the package and call the method. The
// import gate matters: `Execute` is a popular name (every tool adapter has one),
// so a bare selector search finds `tool.Execute` in the engine and concludes the
// chain engine is driven, which is the precise false negative that let this
// defect live.
//
// Finally, a caller that nothing can reach is not a caller. So the two doors are
// checked LIVE against the real command tree and the real MCP manifest, by the
// package's own name, rather than asserted in prose.

const chainSubsystem = "internal/chain"

const modulePath = "github.com/dukotah/tyto"

// repoRoot is the module root as seen from cmd/tyto.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", root, err)
	}
	return root
}

// entryPoints parses pkgDir and returns its exported context-taking methods,
// each as "Type.Method", sorted. Derived from the source, so a new entry point
// is covered the day it is written.
func entryPoints(t *testing.T, pkgDir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	if err != nil {
		t.Fatalf("glob %s: %v", pkgDir, err)
	}
	var out []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || !fd.Name.IsExported() || fd.Type.Params == nil {
				continue
			}
			if !takesContext(fd) {
				continue
			}
			out = append(out, recvName(fd)+"."+fd.Name.Name)
		}
	}
	sort.Strings(out)
	return out
}

func takesContext(fd *ast.FuncDecl) bool {
	for _, p := range fd.Type.Params.List {
		sel, ok := p.Type.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "context" && sel.Sel.Name == "Context" {
			return true
		}
	}
	return false
}

func recvName(fd *ast.FuncDecl) string {
	if len(fd.Recv.List) == 0 {
		return "?"
	}
	switch rt := fd.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := rt.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.Ident:
		return rt.Name
	}
	return "?"
}

// productionCallers returns, for each entry point, the non-test files outside
// pkgDir that both import the package and call the method.
func productionCallers(t *testing.T, root, pkgRel string, entries []string) map[string][]string {
	t.Helper()
	pkgDir := filepath.Join(root, filepath.FromSlash(pkgRel))
	importLine := `"` + modulePath + "/" + pkgRel + `"`

	callRe := map[string]*regexp.Regexp{}
	for _, e := range entries {
		method := e[strings.LastIndex(e, ".")+1:]
		callRe[e] = regexp.MustCompile(`\.` + regexp.QuoteMeta(method) + `\(`)
	}

	found := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// Skip the subsystem's own directory: a package driving itself is
			// not a driver, and its tests are not production.
			if path == pkgDir || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		src := string(b)
		if !strings.Contains(src, importLine) {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for e, re := range callRe {
			if re.MatchString(src) {
				found[e] = append(found[e], filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for e := range found {
		sort.Strings(found[e])
	}
	return found
}

// The headline test: every execution entry point internal/chain exposes must be
// called from production code outside the package.
func TestChainEngineHasAProductionCaller(t *testing.T) {
	root := repoRoot(t)
	entries := entryPoints(t, filepath.Join(root, filepath.FromSlash(chainSubsystem)))
	if len(entries) == 0 {
		t.Fatalf("no execution entry point found in %s — either the package lost its "+
			"executor, or the convention this test reads (an exported method taking a "+
			"context.Context) changed. Both need a human.", chainSubsystem)
	}
	callers := productionCallers(t, root, chainSubsystem, entries)

	for _, e := range entries {
		if len(callers[e]) > 0 {
			t.Logf("%s.%s is driven by: %s", filepath.Base(chainSubsystem), e,
				strings.Join(callers[e], ", "))
			continue
		}
		t.Errorf("%s exposes %s and NOTHING outside the package calls it: no CLI "+
			"subcommand, no MCP tool, no other subsystem.\n\n"+
			"A complete, tested subsystem that nothing can dispatch finds nothing and "+
			"moves no number, and its own tests stay green the whole time — they are "+
			"its only caller. That is how the chain engine shipped undriveable.\n\n"+
			"Fix it by giving it a driver, not by deleting this test:\n"+
			"  cmd/tyto/chain.go              (the operator's door)\n"+
			"  internal/mcpsrv/chain.go       (the agent's door, + the dispatch map\n"+
			"                                  in server.go and the schema in tools.go)\n\n"+
			"A caller must IMPORT %s and call the method: the import is the gate that\n"+
			"stops an unrelated .%s() somewhere else being mistaken for a driver.",
			chainSubsystem, e, modulePath+"/"+chainSubsystem,
			e[strings.LastIndex(e, ".")+1:])
	}
}

// A driver nothing can reach is not a driver. Both doors are checked against the
// live command tree and the live MCP manifest, and the thing looked for is the
// subsystem's own package name, so this does not go stale on a rename.
func TestChainDriverIsReachableByBothDoors(t *testing.T) {
	pkg := filepath.Base(chainSubsystem)

	// The LIVE tree, built by newRootCmd. A command that exists in a file but is
	// never added to the tree is as unreachable as no command at all, and that
	// is only visible from the tree the binary actually serves.
	var cliPaths []string
	var walk func(*cobra.Command, string)
	walk = func(c *cobra.Command, prefix string) {
		for _, sub := range c.Commands() {
			path := strings.TrimSpace(prefix + " " + sub.Name())
			cliPaths = append(cliPaths, path)
			walk(sub, path)
		}
	}
	walk(newRootCmd(), "")
	cliFound := false
	for _, p := range cliPaths {
		if strings.Contains(p, pkg) {
			cliFound = true
			t.Logf("CLI door: tyto %s", p)
		}
	}
	if !cliFound {
		t.Errorf("no command in the live `tyto` tree names %q, so an operator has no "+
			"door to the %s subsystem. Register it in cmd/tyto/root.go — a command "+
			"that exists in a file but is never added to the tree is as unreachable "+
			"as no command at all. Tree: %v", pkg, chainSubsystem, cliPaths)
	}

	// The MCP door: a tool in the published manifest AND a handler for it. Either
	// half alone is a dead end — a manifest entry with no handler is a tool the
	// driver is told to call and cannot, and a handler with no manifest entry is
	// a tool the driver never learns exists.
	handlers := (&mcpsrv.Server{}).Handlers()
	mcpFound := false
	for _, m := range mcpsrv.ToolManifest() {
		name, _ := m["name"].(string)
		if !strings.Contains(name, pkg) {
			continue
		}
		if _, ok := handlers[name]; !ok {
			t.Errorf("MCP tool %q is published in ToolManifest but has no handler in "+
				"Server.Handlers: the driver is told to call a tool that does not "+
				"dispatch.", name)
			continue
		}
		mcpFound = true
		t.Logf("MCP door: %s", name)
	}
	if !mcpFound {
		t.Errorf("no MCP tool names %q in both ToolManifest and Server.Handlers, so an "+
			"agent-driven operator has no door to the %s subsystem. tyto's whole "+
			"premise is that an external model drives it; a subsystem it cannot call "+
			"is a subsystem that does not exist for the operator who matters most.",
			pkg, chainSubsystem)
	}
}

// WHY THIS IS SCOPED TO ONE SUBSYSTEM AND NOT SWEPT OVER internal/
//
// The sweep was written and measured first. It produces no signal: 65 of the
// hits are tool adapters, which are dispatched through the tool.Tool interface
// out of a registry, so no name-and-import scan can ever see their caller — and
// their reachability is arsenal_reachable_test.go's job, done properly. The rest
// are library seams (Server.Serve, Governor.Begin, Ollama.Chat) whose callers
// hold them as interfaces for the same reason. A check that logs 70 lines nobody
// reads is worse than no check: it teaches the next person to skip the output.
//
// So this file guards the subsystem the defect actually happened in. The next
// subsystem to grow an executor should add itself here, by changing
// chainSubsystem into a list — the machinery above is already general over a
// package path and derives everything else from the source.
