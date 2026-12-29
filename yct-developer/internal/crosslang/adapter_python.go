package crosslang

import (
	"context"

	"github.com/g-developer/yct-developer/yct-developer/v2/internal/crosslang/adapters/python"
)

// AnalyzePythonFile extracts cross-language signals from Python source using structural heuristics.
func AnalyzePythonFile(relPath string, src []byte, contexts ...context.Context) []HighLevelSignal {
	return python.AnalyzePythonFile(relPath, src, contexts...)
}
