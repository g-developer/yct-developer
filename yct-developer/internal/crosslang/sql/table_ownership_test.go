package sql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/protocol"
)

func TestBuildTableOwnershipIndexFromFiles_PackageLevelFuncLitMutations(t *testing.T) {
	files := []protocol.WorkspaceSourceFile{
		ownershipFile("internal/alpha/var_funclit.go", `
var captured int

var pkgVarFunc = func() {
	captured = 42
	q := "UPDATE priv_samplevault.records SET state = 1"
	_ = q
}

type route struct {
	run func()
}

var compositeRoutes = []route{
	{
		run: func() {
			local := "INSERT INTO priv_samplevault.audit_log"
			local += " VALUES (1)"
			_ = local
			captured++
		},
	},
}

func withGotoAndClosure(flag bool) {
	n := 0
	fn := func() {
		n = 1
		_ = "DELETE FROM priv_samplevault.goto_targets"
	}
	if flag {
		goto done
	}
	fn()
done:
	_ = n
}
`),
	}

	idx := BuildTableOwnershipIndexFromFiles(files)
	if !idx.RepoScoped {
		t.Fatalf("expected RepoScoped=true, got false")
	}
	for _, table := range []string{
		"priv_samplevault.records",
		"priv_samplevault.audit_log",
		"priv_samplevault.goto_targets",
	} {
		if !idx.WritersByTable[table]["alpha"] {
			t.Fatalf("expected alpha writer for %s, got %+v", table, idx.WritersByTable)
		}
	}
}

func TestSQLFoldWalker_NilMapsSafety(t *testing.T) {
	src := `package adapter

func example(items []int) {
	var a string
	var b = "SELECT 1"
	var c = "UPDATE priv_samplevault.decl_writes"
	_ = a + b + c
	x := "INSERT INTO priv_samplevault.assign_writes"
	x += " VALUES (1)"
	x = "DELETE FROM priv_samplevault.reassign_writes"
	_ = x
	if len(items) > 0 {
		y := "UPDATE priv_samplevault.branch_writes"
		_ = y
	}
	for i := 0; i < 1; i++ {
		_ = i
	}
	for _, v := range items {
		_ = v
	}
	switch len(items) {
	case 0:
		z := "UPDATE priv_samplevault.switch_writes"
		_ = z
	}
	fn := func() {
		a = "mutated"
	}
	fn()
}
`
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, "example.go", src, 0)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	info := protocol.CheckGoFileTypes(fset, pf)
	pkgSQL := CollectGoFileSQLBindings(pf, info, fset)

	var seen []string
	w := &SQLFoldWalker{
		Fset:   fset,
		Info:   info,
		PkgSQL: pkgSQL,
		OnStatic: func(_ ast.Node, raw string, _, _ int) {
			seen = append(seen, raw)
		},
	}

	fnDecl := pf.Decls[0].(*ast.FuncDecl)
	mutated := collectMutatedObjects(fnDecl.Body, info)
	if len(mutated) == 0 {
		t.Fatal("expected non-empty mutated objects for test coverage")
	}

	// None of these calls with nil maps may panic.
	w.invalidateMutated(mutated, nil)
	w.walkBlock(fnDecl.Body, nil)
	for _, stmt := range fnDecl.Body.List {
		w.walkStmt(stmt, nil, nil)
	}
	w.walkDeclStmt(nil, nil, nil)
	w.walkAssignStmt(nil, nil, nil)
	w.invalidateMutated(map[types.Object]bool{nil: true}, nil)
	InspectGoSQLStrings(fset, nil, info, pkgSQL, func(string, int, int) {})

	if len(seen) == 0 {
		t.Fatal("expected static SQL strings to still be collected when walking with nil locals")
	}
}

func ownershipFile(rel, body string) protocol.WorkspaceSourceFile {
	return protocol.WorkspaceSourceFile{RelPath: rel, LangKind: "go", Content: []byte("package adapter\n" + body + "\n")}
}
