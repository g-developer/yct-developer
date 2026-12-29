package golang

import (
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/golang/astutil"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer"
)

// goFileHTTPBodyHelpers records per-file helper parameter field-path ownership
// for closing and bounded-draining HTTP response bodies across function boundaries.
type goFileHTTPBodyHelpers struct {
	summary analyzer.ResourceHelperSummary
}

func collectGoFileHTTPBodyHelpers(pf *ast.File, imports map[string]string) *goFileHTTPBodyHelpers {
	return &goFileHTTPBodyHelpers{
		summary: analyzer.CollectFileResourceHelperSummary(pf, func(call *ast.CallExpr) bool {
			return isBoundedHTTPDrainCall(call, imports)
		}),
	}
}

func applyHTTPBodyOwnership(
	fset *token.FileSet,
	pf *ast.File,
	fn *ast.FuncDecl,
	helpersAny any,
	imports map[string]string,
	responses map[*ast.Object]*astutil.GoHTTPResponseFact,
) map[*ast.Object]bool {
	helpers, _ := helpersAny.(*goFileHTTPBodyHelpers)
	returned := make(map[*ast.Object]bool, len(responses))
	if len(responses) == 0 {
		return returned
	}
	origins := make([]analyzer.ResourceOriginSpec, 0, len(responses))
	byPos := make(map[token.Pos]*astutil.GoHTTPResponseFact, len(responses))
	for obj, fact := range responses {
		if fact == nil || fact.Response == nil {
			continue
		}
		pos := fact.Response.Pos()
		origins = append(origins, analyzer.ResourceOriginSpec{Pos: pos, Obj: obj, Name: obj.Name})
		byPos[pos] = fact
	}
	var sum analyzer.ResourceHelperSummary
	if helpers != nil {
		sum = helpers.summary
	} else {
		sum = analyzer.ResourceHelperSummary{
			IsBoundedDrain: func(call *ast.CallExpr) bool { return isBoundedHTTPDrainCall(call, imports) },
		}
	}
	outcomes := analyzer.AnalyzeFuncResourceOwnership(pf, fn, sum, origins)
	for pos, fact := range byPos {
		out := outcomes[pos]
		if out == nil {
			continue
		}
		if out.Returned {
			returned[fact.Obj] = true
		}
		if out.Closed && out.ClosePos.IsValid() {
			fact.CloseLine = fset.Position(out.ClosePos).Line
		}
		if out.Bounded {
			fact.Bounded = true
			if out.DrainPos.IsValid() {
				fact.DrainLine = fset.Position(out.DrainPos).Line
			}
		}
	}
	return returned
}
