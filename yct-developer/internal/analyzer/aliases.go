// Package analyzer provides deterministic multi-language static analysis and Go AST/type-checked audits.
package analyzer

import (
	"context"
	"go/ast"
	"go/token"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotypes"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/multilang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/sql"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

// Type aliases preserving 100% of exported symbols across subpackages.
type (
	FileClass          = classifier.FileClass
	FileProvenance     = classifier.FileProvenance
	FileClassification = classifier.FileClassification
	SkippedFileRecord  = classifier.SkippedFileRecord
	RepoFileClassifier = classifier.RepoFileClassifier

	RelatedLocation       = astcore.RelatedLocation
	Finding               = astcore.Finding
	FileAnalysis          = astcore.FileAnalysis
	PatternEvidence       = astcore.PatternEvidence
	ComplexityAttribution = astcore.ComplexityAttribution
	ComplexityMeasures    = astcore.ComplexityMeasures
	ComplexityComparison  = astcore.ComplexityComparison

	SQLTokKind                 = sql.SQLTokKind
	SQLToken                   = sql.SQLToken
	TemporalHistoryMutationHit = sql.TemporalHistoryMutationHit

	GoSourceReader     = gotx.GoSourceReader
	DiskGoSourceReader = gotx.DiskGoSourceReader
	TreeGoSourceReader = gotx.TreeGoSourceReader
	ResolvedTxTarget   = gotx.ResolvedTxTarget
	TxPackageResolver  = gotx.TxPackageResolver
	GoTxIssue          = gotx.GoTxIssue
	TxWrapperSummary   = gotx.TxWrapperSummary

	ResourceHelperSummary    = goflow.ResourceHelperSummary
	ResourceOriginSpec       = goflow.ResourceOriginSpec
	ResourceOwnershipOutcome = goflow.ResourceOwnershipOutcome
	SiblingSummary           = goflow.SiblingSummary

	GoLoads     = gotypes.GoLoads
	GoWorkspace = gotypes.GoWorkspace

	ChangedWorkspace = diff.ChangedWorkspace
	SignatureBreak   = diff.SignatureBreak
	GoWireShape      = diff.GoWireShape
	GoWireFieldShape = diff.GoWireFieldShape
)

// Exported constants preserved from classifier.
const (
	FileClassFirstParty  = classifier.FileClassFirstParty
	FileClassVendored    = classifier.FileClassVendored
	FileClassMinified    = classifier.FileClassMinified
	FileClassGenerated   = classifier.FileClassGenerated
	FileClassTestFixture = classifier.FileClassTestFixture
	FileClassDocsOnly    = classifier.FileClassDocsOnly

	ProvenanceFirstParty        = classifier.ProvenanceFirstParty
	ProvenanceThirdParty        = classifier.ProvenanceThirdParty
	ProvenanceThirdPartyPatched = classifier.ProvenanceThirdPartyPatched
	ProvenanceGenerated         = classifier.ProvenanceGenerated
	ProvenanceUnknown           = classifier.ProvenanceUnknown
)

// Exported constants preserved from astcore.
const (
	ComplexityExisting       = astcore.ComplexityExisting
	ComplexityNewOrWorsened  = astcore.ComplexityNewOrWorsened
	ComplexityUnattributable = astcore.ComplexityUnattributable
)

// Exported constants preserved from sql.
const (
	SQLTokWord        = sql.SQLTokWord
	SQLTokQuotedIdent = sql.SQLTokQuotedIdent
	SQLTokString      = sql.SQLTokString
	SQLTokDollarBlock = sql.SQLTokDollarBlock
	SQLTokLParen      = sql.SQLTokLParen
	SQLTokRParen      = sql.SQLTokRParen
	SQLTokComma       = sql.SQLTokComma
	SQLTokSemi        = sql.SQLTokSemi
	SQLTokDot         = sql.SQLTokDot
	SQLTokNumber      = sql.SQLTokNumber
	SQLTokOp          = sql.SQLTokOp
)

// classifier wrappers.

func NewRepoFileClassifier(repoRoot string, rt policy.RuntimeConfig) *RepoFileClassifier {
	return classifier.NewRepoFileClassifier(repoRoot, rt)
}

func NewRepoFileClassifierContext(ctx context.Context, repoRoot string, rt policy.RuntimeConfig) *RepoFileClassifier {
	return classifier.NewRepoFileClassifierContext(ctx, repoRoot, rt)
}

func IsRecognizedTestFile(repoRoot, rel string) bool {
	return classifier.IsRecognizedTestFile(repoRoot, rel)
}

func IsStandardTestFileName(rel string) bool {
	return classifier.IsStandardTestFileName(rel)
}

func HasGeneratedHeader(src []byte) bool {
	return classifier.HasGeneratedHeader(src)
}

func DetectDiffIntroducedWaivers(currSrc, baseSrc []byte) ([]int, []string) {
	return classifier.DetectDiffIntroducedWaivers(currSrc, baseSrc)
}

func SummarizeSkippedByClass(skipped []SkippedFileRecord) map[string]int {
	return classifier.SummarizeSkippedByClass(skipped)
}

func FormatSkippedSummary(counts map[string]int) string {
	return classifier.FormatSkippedSummary(counts)
}

func IsContractOrConfigFile(rel string) bool {
	return classifier.IsContractOrConfigFile(rel)
}

// astcore wrappers.

func IsFinancialFloatParameter(field *ast.Field, name *ast.Ident) bool {
	return astcore.IsFinancialFloatParameter(field, name)
}

func IsSimpleUnboundedSelect(sqlText string) bool {
	return astcore.IsSimpleUnboundedSelect(sqlText)
}

func IsSingleKeyDelete(sqlText string) bool {
	return astcore.IsSingleKeyDelete(sqlText)
}

func ComputeGoCyclomatic(body *ast.BlockStmt) int {
	return astcore.ComputeGoCyclomatic(body)
}

func IsSQLCallWithArgs(callee string, argCount int) bool {
	return astcore.IsSQLCallWithArgs(callee, argCount)
}

func GoModuleRoot(dir string) string {
	return astcore.GoModuleRoot(dir)
}

func GoFileImports(file *ast.File) map[string]string {
	return astcore.GoFileImports(file)
}

// sql wrappers.

func TokenizeSQL(src string) []SQLToken {
	return sql.TokenizeSQL(src)
}

func TokenizeSQLWithLineOffset(src string, startLine int) []SQLToken {
	return sql.TokenizeSQLWithLineOffset(src, startLine)
}

func SplitSQLStatements(tokens []SQLToken) [][]SQLToken {
	return sql.SplitSQLStatements(tokens)
}

func SplitSQLTopLevelComma(tokens []SQLToken) [][]SQLToken {
	return sql.SplitSQLTopLevelComma(tokens)
}

func ExtractSQLParenGroup(tokens []SQLToken, lparenIdx int) ([]SQLToken, int, bool) {
	return sql.ExtractSQLParenGroup(tokens, lparenIdx)
}

func AnalyzeSQLDDL(rel string, src []byte) []Finding {
	return sql.AnalyzeSQLDDL(rel, src)
}

func AnalyzeSQLMigrationsAndGo(root string, changedSQLFiles, changedGoFiles []string) []Finding {
	return sql.AnalyzeSQLMigrationsAndGo(root, changedSQLFiles, changedGoFiles)
}

func IsTemporalHistoryTableName(table string) bool {
	return sql.IsTemporalHistoryTableName(table)
}

func DetectTemporalHistoryMutations(file string, src []byte, ddlTables map[string]map[string]bool) []TemporalHistoryMutationHit {
	return sql.DetectTemporalHistoryMutations(file, src, ddlTables)
}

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

// design wrappers.

func BehavioralFieldCount(name string, st *ast.StructType, methodCount int) int {
	return design.BehavioralFieldCount(name, st, methodCount)
}

func NonContextParamCount(file *ast.File, fn *ast.FuncDecl) int {
	return design.NonContextParamCount(file, fn)
}

// diff wrappers.

func IsExternallyImportablePackage(pkgRelDir, pkgName string) bool {
	return diff.IsExternallyImportablePackage(pkgRelDir, pkgName)
}

func RepoIdentity(ctx context.Context, root string) (isGit bool, branch, headSHA string) {
	return diff.RepoIdentity(ctx, root)
}

func IsGitAncestor(ctx context.Context, root, ancestor, descendant string) bool {
	return diff.IsGitAncestor(ctx, root, ancestor, descendant)
}

func CollectDiffChangedLines(ctx context.Context, root, baseRef string) map[string]map[int]bool {
	return diff.CollectDiffChangedLines(ctx, root, baseRef)
}

func CollectDiffLineChanges(ctx context.Context, root, baseRef string) (lines, deletedAfter map[string]map[int]bool, err error) {
	return diff.CollectDiffLineChanges(ctx, root, baseRef)
}

func CollectChangedWorkspace(ctx context.Context, root, baseRef string) ChangedWorkspace {
	return diff.CollectChangedWorkspace(ctx, root, baseRef)
}

func GitHeadIsUnborn(ctx context.Context, root string) bool {
	return diff.GitHeadIsUnborn(ctx, root)
}

func DetectExportedSignatureBreaks(ctx context.Context, root, filePath string, currSrc []byte) []SignatureBreak {
	return diff.DetectExportedSignatureBreaks(ctx, root, filePath, currSrc)
}

func DetectExportedSignatureBreaksAtBase(ctx context.Context, root, baseRef, filePath, oldRel string, currSrc []byte) []SignatureBreak {
	return diff.DetectExportedSignatureBreaksAtBase(ctx, root, baseRef, filePath, oldRel, currSrc)
}

func DetectPackageSignatureBreaks(ctx context.Context, root, baseRef, pkgRelDir string, currFiles map[string][]byte) []SignatureBreak {
	return diff.DetectPackageSignatureBreaks(ctx, root, baseRef, pkgRelDir, currFiles)
}

func ExtractGoWireShape(rel string, fset *token.FileSet, f *ast.File) *GoWireShape {
	return diff.ExtractGoWireShape(rel, fset, f)
}

func ChangedGoWireFields(before, after *GoWireShape) []string {
	return diff.ChangedGoWireFields(before, after)
}

// multilang wrappers.

func AnalyzeNonGoFile(path string, src []byte) (FileAnalysis, error) {
	return multilang.AnalyzeNonGoFile(path, src)
}

func AnalyzeNonGoFileInRepo(repoRoot, path string, src []byte, rt policy.RuntimeConfig) (FileAnalysis, error) {
	return multilang.AnalyzeNonGoFileInRepo(repoRoot, path, src, rt)
}

func AnalyzeNonGoFileInRepoContext(ctx context.Context, repoRoot, path string, src []byte, rt policy.RuntimeConfig) (FileAnalysis, error) {
	return multilang.AnalyzeNonGoFileInRepoContext(ctx, repoRoot, path, src, rt)
}

func AnalyzeNonGoFileWithClassification(path string, src []byte, cls FileClassification) (FileAnalysis, error) {
	return multilang.AnalyzeNonGoFileWithClassification(path, src, cls)
}

func AnalyzeNonGoFileWithClassificationContext(ctx context.Context, path string, src []byte, cls FileClassification) (FileAnalysis, error) {
	return multilang.AnalyzeNonGoFileWithClassificationContext(ctx, path, src, cls)
}

func IsSupportedMultiLang(path string) bool {
	return multilang.IsSupportedMultiLang(path)
}

func AnalyzeCrossEndHTTPContracts(root string, scopeFiles []string) []Finding {
	return multilang.AnalyzeCrossEndHTTPContracts(root, scopeFiles)
}
