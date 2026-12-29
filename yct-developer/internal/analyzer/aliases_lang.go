package analyzer

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/multilang"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/analyzer/sql"
	"github.com/g-developer/yct-developer/yct-developer/v2/internal/policy"
)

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
