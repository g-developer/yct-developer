package analyzer

import (
	"context"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotypes"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// gotx wrappers.

func FindDependentGoFiles(reader GoSourceReader, allGoFiles, changedGoFiles []string, hintRel string) []string {
	return gotx.FindDependentGoFiles(reader, allGoFiles, changedGoFiles, hintRel)
}

func NewDiskGoSourceReader(root string, overlay map[string][]byte, deletes map[string]bool) *DiskGoSourceReader {
	return gotx.NewDiskGoSourceReader(root, overlay, deletes)
}

func NewTreeGoSourceReader(files []string, readFn func(string) ([]byte, error)) *TreeGoSourceReader {
	return gotx.NewTreeGoSourceReader(files, readFn)
}

func NewTxPackageResolver(reader GoSourceReader, hintRelPath string) *TxPackageResolver {
	return gotx.NewTxPackageResolver(reader, hintRelPath)
}

func AnalyzeGoFuncTxRollback(fset *token.FileSet, file *ast.File, fn *ast.FuncDecl, sym string, resolver *TxPackageResolver) []GoTxIssue {
	return gotx.AnalyzeGoFuncTxRollback(fset, file, fn, sym, resolver)
}

func AnalyzeGoFileTxRollbackOnly(path string, src []byte, cls FileClassification, txResolver *TxPackageResolver) (FileAnalysis, error) {
	return gotx.AnalyzeGoFileTxRollbackOnly(path, src, cls, txResolver)
}

// goflow wrappers.

func IsGoSyncOnceDo(sel *ast.SelectorExpr, imports map[string]string) bool {
	return goflow.IsGoSyncOnceDo(sel, imports)
}

func IsGoHTTPBlocking(sel *ast.SelectorExpr, imports map[string]string, remoteOnly bool) bool {
	return goflow.IsGoHTTPBlocking(sel, imports, remoteOnly)
}

func ExtractExprParamFieldPath(e ast.Expr, paramIdx map[string]int, paramPaths map[string]string) (int, string, bool) {
	return goflow.ExtractExprParamFieldPath(e, paramIdx, paramPaths)
}

func CollectFileResourceHelperSummary(pf *ast.File, isBoundedDrain func(*ast.CallExpr) bool) ResourceHelperSummary {
	return goflow.CollectFileResourceHelperSummary(pf, isBoundedDrain)
}

func CollectFilesResourceHelperSummary(files []*ast.File, isBoundedDrain func(*ast.CallExpr) bool) ResourceHelperSummary {
	return goflow.CollectFilesResourceHelperSummary(files, isBoundedDrain)
}

func AnalyzeFuncResourceOwnership(file *ast.File, fn *ast.FuncDecl, helpers ResourceHelperSummary, origins []ResourceOriginSpec) map[token.Pos]*ResourceOwnershipOutcome {
	return goflow.AnalyzeFuncResourceOwnership(file, fn, helpers, origins)
}

// gotypes wrappers.

func NewGoLoads(ctx context.Context) *GoLoads {
	return gotypes.NewGoLoads(ctx)
}

func AnalyzeGoPackageSemantics(ctx context.Context, pkgDir string, rt policy.RuntimeConfig) ([]Finding, error) {
	return gotypes.AnalyzeGoPackageSemantics(ctx, pkgDir, rt)
}

func AnalyzeGoPackageSemanticsDetailed(ctx context.Context, pkgDir string, rt policy.RuntimeConfig) ([]Finding, []string, error) {
	return gotypes.AnalyzeGoPackageSemanticsDetailed(ctx, pkgDir, rt)
}

func CheckSemanticFilePatterns(path string, fset *token.FileSet, f *ast.File, rt policy.RuntimeConfig, addTag func(string), addFinding func(string, token.Pos, string, string, string)) {
	gotypes.CheckSemanticFilePatterns(path, fset, f, rt, addTag, addFinding)
}
