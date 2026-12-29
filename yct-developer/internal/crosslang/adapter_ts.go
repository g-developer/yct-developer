package crosslang

import "github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/ts"

// AnalyzeTypeScriptFile extracts cross-language signals from TypeScript/JavaScript source using structural heuristics.
func AnalyzeTypeScriptFile(relPath string, src []byte) []HighLevelSignal {
	return ts.AnalyzeTypeScriptFile(relPath, src)
}
