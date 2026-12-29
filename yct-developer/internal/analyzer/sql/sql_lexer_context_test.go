package sql

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
)

func TestSQLTokenizeAndExtractCallSQLTextExecContext(t *testing.T) {
	src := `SELECT 'a; b'; /* nested /* ; */ comment */ DO $$ BEGIN INSERT INTO t VALUES (1); END $$;`
	stmts := SplitSQLStatements(TokenizeSQL(src))
	if len(stmts) != 2 {
		t.Fatalf("expected 2 top-level statements (; inside quotes/comments/$$ ignored), got %d", len(stmts))
	}

	goSrc := `package sample
import (
	"context"
	"database/sql"
)
func query(ctx context.Context, db *sql.DB) {
	_, _ = db.ExecContext(ctx, "SELECT * FROM users", "WHERE id = 1")
}
`
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, "sample.go", goSrc, 0)
	if err != nil {
		t.Fatal(err)
	}
	var call *ast.CallExpr
	ast.Inspect(pf, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			call = c
			return false
		}
		return true
	})
	got := astcore.ExtractCallSQLText(call, nil)
	if strings.Contains(strings.ToLower(got), "where") {
		t.Fatalf("bind parameter after SQL arg leaked into extractCallSQLText: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "select * from users") {
		t.Fatalf("expected SQL arg from call.Args[1], got %q", got)
	}
}
