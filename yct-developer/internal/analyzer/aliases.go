// Package analyzer provides deterministic multi-language static analysis and Go AST/type-checked audits.
package analyzer

import (
	"context"
	"go/ast"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/astcore"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/classifier"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/design"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/diff"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/goflow"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotx"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/gotypes"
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

// design wrappers.

func BehavioralFieldCount(name string, st *ast.StructType, methodCount int) int {
	return design.BehavioralFieldCount(name, st, methodCount)
}

func NonContextParamCount(file *ast.File, fn *ast.FuncDecl) int {
	return design.NonContextParamCount(file, fn)
}
