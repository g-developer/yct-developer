package crosslang

import (
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/perf"
)

func inspectGoSQLPoolSettings(
	fset *token.FileSet,
	fn *ast.FuncDecl,
	sym string,
	imports map[string]string,
	add func(string, Domain, string, int, int, string, string, string, string),
	decorate func(func(*HighLevelSignal)),
) {
	perf.InspectGoSQLPoolSettings(fset, fn, sym, imports, add, decorate)
}
