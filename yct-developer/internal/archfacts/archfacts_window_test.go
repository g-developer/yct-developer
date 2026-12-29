package archfacts

import (
	"go/ast"
	"go/token"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/archfacts/arch"
)

func TestConcreteBranchEntrySkipsLeadingEmptyDeclsWithoutMutatingInput(t *testing.T) {
	empty := &ast.EmptyStmt{Semicolon: token.Pos(1)}
	decl := &ast.DeclStmt{Decl: &ast.GenDecl{Tok: token.VAR, Specs: []ast.Spec{&ast.ValueSpec{Names: []*ast.Ident{ast.NewIdent("x")}}}}}
	ret := &ast.ReturnStmt{}
	orig := []ast.Stmt{empty, decl, ret}

	trimmed := arch.ConcreteBranchEntry(orig)
	if len(trimmed) != 1 || trimmed[0] != ret {
		t.Fatalf("expected only trailing ReturnStmt, got %d stmts", len(trimmed))
	}
	if len(orig) != 3 || orig[0] != empty {
		t.Fatalf("expected original slice header/elements to remain intact")
	}
}
